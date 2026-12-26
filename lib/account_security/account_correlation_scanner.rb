# frozen_string_literal: true

require "json"
require "set"

module ::AccountSecurity
  module AccountCorrelationScanner
    module_function

    STATUS_KEY = "account_security:correlation_scan:status"
    LAST_SUCCESS_KEY = "account_security:correlation_scan:last_success_at"
    LAST_FAILURE_KEY = "account_security:correlation_scan:last_failure_at"
    STATUS_TTL = 30.days.to_i
    HISTORY_TTL = 400.days.to_i
    MAX_GROUP_USERS = 20
    MAX_PAIR_CANDIDATES = 20_000
    SCAN_MUTEX_VALIDITY = 6.hours.to_i
    STALE_STATUS_AFTER = SCAN_MUTEX_VALIDITY + 15.minutes.to_i
    STATUS_BATCH_SIZE = 250

    COUNTER_KEYS = %i[
      pairs_processed
      existing_pairs_processed
      discovery_pairs_processed
      new_candidates
      existing_candidates_updated
      existing_candidates_below_threshold
      new_candidates_below_threshold
      pairs_skipped
      pairs_failed
    ].freeze

    def enqueue!(requested_by_id: nil, source: "manual")
      return { success: false, error_code: "correlation_disabled", scan: status } unless enabled?

      DistributedMutex.synchronize("account-security-correlation-enqueue", validity: 10) do
        current = status
        if current[:state] == "running" || current[:state] == "queued"
          next { success: false, error_code: "scan_already_running", scan: current }
        end

        write_status(
          state: "queued",
          requested_by_id: requested_by_id,
          source: safe_source(source),
          queued_at: Time.zone.now.iso8601,
          stale_recovered: false,
          error_code: nil,
        )
        begin
          Jobs.enqueue(
            :account_security_rebuild_correlations,
            requested_by_id: requested_by_id,
            source: safe_source(source),
          )
        rescue StandardError => e
          # Do not keep staff locked out by a stale queued flag after a
          # synchronous queue failure. The run mutex still guards execution.
          failed_at = Time.zone.now
          write_status(state: "failed", requested_by_id: requested_by_id, source: safe_source(source),
                       completed_at: failed_at.iso8601, error_code: "scan_failed")
          write_history_timestamp(LAST_FAILURE_KEY, failed_at)
          Rails.logger.warn("[account_security] correlation enqueue failed class=#{e.class}")
          next { success: false, error_code: "scan_failed", scan: status }
        end
        { success: true, scan: status }
      end
    end

    def run!(requested_by_id: nil, source: "manual")
      unless enabled?
        write_status(
          state: "disabled",
          requested_by_id: requested_by_id,
          source: safe_source(source),
          completed_at: Time.zone.now.iso8601,
          error_code: "correlation_disabled",
        )
        return status
      end

      DistributedMutex.synchronize("account-security-correlation-scan", validity: SCAN_MUTEX_VALIDITY) do
        started_at = Time.zone.now
        scan_source = safe_source(source)
        counters = empty_counters
        write_status(
          state: "running",
          requested_by_id: requested_by_id,
          source: scan_source,
          started_at: started_at.iso8601,
          completed_at: nil,
          heartbeat_at: started_at.iso8601,
          candidates_found: 0,
          token_signatures_backfilled: 0,
          truncated: false,
          diagnostics: {},
          stale_recovered: false,
          error_code: nil,
          **counters,
        )

        signature_count = SessionSignatureRecorder.backfill_active_tokens!
        discovery_pairs, truncated, exact_index, scan_context, temporal_index, diagnostics = build_discovery_context
        diagnostics[:existing_pairs_total] = AccountCorrelation.count
        diagnostics.merge!(scores_lower: 0, scores_higher: 0, lost_strong: 0)
        diagnostics[:discovery_pairs_selected] = 0
        diagnostics[:discovery_pairs_deduplicated_against_existing] = 0
        diagnostics[:discovery_truncated] = truncated

        processed_since_status = 0
        scan_record_scope.select(:id, :user_a_id, :user_b_id, :score).find_each(batch_size: STATUS_BATCH_SIZE) do |correlation|
          pair = [correlation.user_a_id.to_i, correlation.user_b_id.to_i].sort
          result = process_pair!(
            pair,
            counters: counters,
            source_kind: :existing,
            exact_index: exact_index,
            scan_context: scan_context,
            temporal_index: temporal_index,
            observed_at: started_at,
            scan_source: scan_source,
          )
          if result&.correlation
            before = correlation.score
            after = result.correlation.score
            diagnostics[:scores_lower] += 1 if after < before
            diagnostics[:scores_higher] += 1 if after > before
            threshold = ScoringCalibration::DEFAULT_PROFILE.fetch("strong_threshold")
            diagnostics[:lost_strong] += 1 if before >= threshold && after < threshold
          end
          processed_since_status += 1
          if processed_since_status >= STATUS_BATCH_SIZE
            write_running_status!(
              requested_by_id: requested_by_id,
              source: scan_source,
              started_at: started_at,
              signature_count: signature_count,
              truncated: truncated,
              diagnostics: diagnostics,
              counters: counters,
            )
            processed_since_status = 0
          end
        end

        discovery_pairs.each_slice(STATUS_BATCH_SIZE) do |batch|
          diagnostics[:discovery_pairs_selected] += batch.length
          # Match exact tuples instead of fetching the Cartesian product of both columns.
          placeholders = Array.new(batch.length, "(?, ?)").join(", ")
          known = AccountCorrelation
            .where("(user_a_id, user_b_id) IN (#{placeholders})", *batch.flatten)
            .pluck(:user_a_id, :user_b_id).to_set
          diagnostics[:discovery_pairs_deduplicated_against_existing] += known.size
          batch.each do |pair|
            next if known.include?(pair)
            process_pair!(
              pair,
              counters: counters,
              source_kind: :discovery,
              exact_index: exact_index,
              scan_context: scan_context,
              temporal_index: temporal_index,
              observed_at: started_at,
              scan_source: scan_source,
            )
          end
          write_running_status!(
            requested_by_id: requested_by_id,
            source: scan_source,
            started_at: started_at,
            signature_count: signature_count,
            truncated: truncated,
            diagnostics: diagnostics,
            counters: counters,
          )
        end

        diagnostics[:existing_pairs_processed] = counters[:existing_pairs_processed]
        diagnostics[:discovery_pairs_processed] = counters[:discovery_pairs_processed]
        diagnostics[:total_pairs_processed] = counters[:pairs_processed]
        diagnostics[:total_candidate_pairs] =
          counters[:existing_pairs_processed] + diagnostics[:discovery_pairs_selected].to_i -
            diagnostics[:discovery_pairs_deduplicated_against_existing].to_i

        Statistics.increment!(correlation_scans: 1)
        completed_at = Time.zone.now
        write_status(
          state: "completed",
          requested_by_id: requested_by_id,
          source: scan_source,
          started_at: started_at.iso8601,
          completed_at: completed_at.iso8601,
          heartbeat_at: completed_at.iso8601,
          candidates_found: legacy_candidates_found(counters),
          token_signatures_backfilled: signature_count,
          truncated: truncated,
          diagnostics: diagnostics,
          stale_recovered: false,
          error_code: nil,
          **counters,
        )
        write_history_timestamp(LAST_SUCCESS_KEY, completed_at)
      end
      status
    rescue StandardError => e
      Rails.logger.warn("[account_security] account correlation scan failed class=#{e.class}")
      failed_at = Time.zone.now
      write_status(
        state: "failed",
        requested_by_id: requested_by_id,
        source: safe_source(source),
        completed_at: failed_at.iso8601,
        heartbeat_at: failed_at.iso8601,
        error_code: "scan_failed",
      )
      write_history_timestamp(LAST_FAILURE_KEY, failed_at)
      status
    end

    def status
      current = read_status
      return current unless stale_status?(current)

      recovered_at = Time.zone.now
      recovered = current.merge(
        state: "failed",
        completed_at: recovered_at.iso8601,
        error_code: "scan_stale",
        stale_recovered: true,
      )
      persist_status(recovered)
      write_history_timestamp(LAST_FAILURE_KEY, recovered_at)
      recovered
    end

    def health_history
      {
        last_success_at: read_history_timestamp(LAST_SUCCESS_KEY),
        last_failure_at: read_history_timestamp(LAST_FAILURE_KEY),
      }.compact
    end

    # Bounded preview only. run! consumes the full stream.
    def candidate_pairs
      pairs, truncated, exact_index, scan_context, temporal_index, diagnostics = build_discovery_context
      preview = Set.new(pairs.take(MAX_PAIR_CANDIDATES + 1))
      if preview.size > MAX_PAIR_CANDIDATES
        truncated = true
        preview.delete(preview.to_a.last)
      end
      existing_pairs_added = 0
      existing_pairs_total = AccountCorrelation.count

      AccountCorrelation.select(:id, :user_a_id, :user_b_id).find_each do |record|
        user_a_id, user_b_id = record.user_a_id, record.user_b_id
        pair = [user_a_id.to_i, user_b_id.to_i].sort
        next if pair.first <= 0 || pair.first == pair.last || preview.include?(pair)

        if preview.length >= MAX_PAIR_CANDIDATES
          truncated = true
          break
        end
        preview << pair
        existing_pairs_added += 1
      end

      diagnostics = diagnostics.merge(
        existing_pairs_total: existing_pairs_total,
        existing_pairs_added: existing_pairs_added,
        discovery_pair_limit: MAX_PAIR_CANDIDATES,
        discovery_truncated: truncated,
        discovery_pairs_selected: preview.size - existing_pairs_added,
        total_candidate_pairs: preview.length,
      )
      [preview.to_a.sort, truncated, exact_index, scan_context, temporal_index, diagnostics]
    end

    def build_discovery_context
      exact_index = CoreIpEvidence.build_scan_index
      exact_index.prepare_discovery!(MAX_GROUP_USERS)
      temporal_index = TemporalCorrelationEvidence.build_scan_index
      scan_context = AccountCorrelationScanContext.new
      diagnostics = exact_index.diagnostics.merge(temporal_index.diagnostics).merge(scan_context.diagnostics)
      pairs = discovery_stream(exact_index, scan_context, diagnostics)
      [pairs, false, exact_index, scan_context, temporal_index, diagnostics]
    end

    def discovery_stream(exact_index, scan_context, diagnostics)
      ids = (exact_index.discovery_user_ids | scan_context.discovery_user_ids).sort
      diagnostics[:indexed_users] = ids.length
      Enumerator.new do |stream|
        ids.each do |id|
          peers = exact_index.peers_for(id, MAX_GROUP_USERS)
          diagnostics[:exact_ip_pairs_generated] += peers.size
          scan_context.append_peers!(peers, id, exact_index, MAX_GROUP_USERS, diagnostics)
          peers.to_a.sort.each { |other| stream << [id, other] }
        end
      end
    end

    def process_pair!(pair, counters:, source_kind:, exact_index:, scan_context:, temporal_index:, observed_at:, scan_source:)
      user_a_id, user_b_id = pair
      counters[:pairs_processed] += 1
      if source_kind == :existing
        counters[:existing_pairs_processed] += 1
      else
        counters[:discovery_pairs_processed] += 1
      end

      exact_details = exact_index.shared_details(user_a_id, user_b_id)
      supplemental = scan_context.evidence_for_pair(user_a_id, user_b_id)
      core_auth_complete = exact_index.diagnostics[:auth_log_truncated] != true
      session_observation_complete = exact_index.diagnostics[:session_observation_truncated] != true
      supplemental["core_auth_history_complete"] = core_auth_complete
      supplemental["exact_ip_population_complete"] = core_auth_complete && session_observation_complete
      supplemental["temporal_evidence"] = temporal_index.evidence_for_pair(
        user_a_id,
        user_b_id,
        shared_ips: exact_details.map { |detail| detail["ip_address"] },
      )
      result = AccountCorrelationService.recalculate_pair_with_result!(
        user_a_id,
        user_b_id,
        observed_at: observed_at,
        source: scan_source == "scheduled" ? "scheduled_scan" : "backfill_scan",
        precomputed_ip_details: exact_details,
        precomputed_supplemental: supplemental,
      )
      count_outcome!(counters, result.outcome)
      result
    rescue StandardError => e
      counters[:pairs_failed] += 1
      Rails.logger.warn("[account_security] correlation scan pair failed class=#{e.class}")
      nil
    end

    def count_outcome!(counters, outcome)
      case outcome.to_s
      when "created"
        counters[:new_candidates] += 1
      when "updated"
        counters[:existing_candidates_updated] += 1
      when "retained_below_threshold"
        counters[:existing_candidates_below_threshold] += 1
      when "not_candidate"
        counters[:new_candidates_below_threshold] += 1
      when "error"
        counters[:pairs_failed] += 1
      else
        counters[:pairs_skipped] += 1
      end
    end

    def write_running_status!(requested_by_id:, source:, started_at:, signature_count:, truncated:, diagnostics:, counters:)
      write_status(
        state: "running",
        requested_by_id: requested_by_id,
        source: source,
        started_at: started_at.iso8601,
        heartbeat_at: Time.zone.now.iso8601,
        candidates_found: legacy_candidates_found(counters),
        token_signatures_backfilled: signature_count,
        truncated: truncated,
        diagnostics: diagnostics.merge(
          existing_pairs_processed: counters[:existing_pairs_processed],
          discovery_pairs_processed: counters[:discovery_pairs_processed],
          total_pairs_processed: counters[:pairs_processed],
        ),
        **counters,
      )
    end

    def legacy_candidates_found(counters)
      counters[:new_candidates].to_i +
        counters[:existing_candidates_updated].to_i +
        counters[:existing_candidates_below_threshold].to_i
    end

    def empty_counters
      COUNTER_KEYS.index_with { 0 }
    end

    def scan_record_scope
      AccountCorrelation.all
    end

    def read_status
      raw = Discourse.redis.get(STATUS_KEY)
      return { state: "never" } if raw.blank?

      JSON.parse(raw, symbolize_names: true).slice(
        :state,
        :requested_by_id,
        :source,
        :queued_at,
        :started_at,
        :completed_at,
        :heartbeat_at,
        :pairs_processed,
        :existing_pairs_processed,
        :discovery_pairs_processed,
        :new_candidates,
        :existing_candidates_updated,
        :existing_candidates_below_threshold,
        :new_candidates_below_threshold,
        :pairs_skipped,
        :pairs_failed,
        :candidates_found,
        :token_signatures_backfilled,
        :truncated,
        :diagnostics,
        :stale_recovered,
        :error_code,
      )
    rescue JSON::ParserError, TypeError
      { state: "unknown" }
    end

    def stale_status?(current)
      state = current[:state].to_s
      return false unless %w[queued running].include?(state)

      timestamp =
        if state == "running"
          current[:heartbeat_at].presence || current[:started_at].presence
        else
          current[:queued_at].presence
        end
      parsed = parse_status_time(timestamp)
      parsed.blank? || parsed < STALE_STATUS_AFTER.seconds.ago || parsed > Time.zone.now + 5.minutes
    end

    def parse_status_time(value)
      return nil if value.blank?
      Time.zone.parse(value.to_s)
    rescue ArgumentError, TypeError
      nil
    end

    def write_status(**values)
      payload = read_status.merge(values)
      payload.delete_if { |_key, value| value.nil? }
      persist_status(payload)
    end

    def persist_status(payload)
      Discourse.redis.set(STATUS_KEY, payload.to_json, ex: STATUS_TTL)
    end

    def write_history_timestamp(key, time)
      Discourse.redis.set(key, time.utc.iso8601, ex: HISTORY_TTL)
    rescue StandardError => e
      Rails.logger.warn("[account_security] correlation scan health history write failed class=#{e.class}")
    end

    def read_history_timestamp(key)
      value = Discourse.redis.get(key)
      parsed = parse_status_time(value)
      parsed&.iso8601
    rescue StandardError
      nil
    end

    def safe_source(value)
      token = value.to_s
      %w[manual scheduled].include?(token) ? token : "manual"
    end

    def enabled?
      SiteSetting.account_security_enabled && SiteSetting.account_security_account_correlation_enabled
    end
  end
end
