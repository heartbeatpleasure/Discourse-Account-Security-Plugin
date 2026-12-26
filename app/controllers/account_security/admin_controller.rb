# frozen_string_literal: true

require "set"

module ::AccountSecurity
  class AdminController < ::Admin::AdminController
    requires_plugin ::AccountSecurity::PLUGIN_NAME
    before_action :disable_response_caching
    before_action :ensure_direct_admin!
    before_action :validate_admin_parameters!

    ADMIN_LIMIT = 30
    CORRELATION_GROUPS_PER_PAGE = 20
    SHARED_IP_GROUPS_PER_PAGE = 20
    GROUP_PAIR_PREVIEW_LIMIT = 20

    def overview
      health = Health.payload
      render_json_dump(
        enabled: SiteSetting.account_security_enabled,
        health: health,
        today: Statistics.today_payload,
        open_events: RiskEvent.where(status: "open").count,
        high_critical_events: RiskEvent.where(status: "open", severity: %w[high critical]).count,
        cached_addresses: IpIntelligence.count,
        trusted_networks: TrustedNetwork.active.count,
        active_temporary_ip_blocks: TemporaryIpBlock.active.count,
        open_correlations: AccountCorrelation.unresolved.count,
        strong_correlations: AccountCorrelation.unresolved.where(confidence: %w[strong very_strong]).count,
        correlation_enabled: SiteSetting.account_security_account_correlation_enabled,
        reporting_enabled: SiteSetting.account_security_abuse_reporting_enabled,
      )
    end

    def events
      page = positive_integer_value(params[:page]) || 1
      per_page = 50
      status = params[:status].to_s
      severity = params[:severity].to_s
      raise Discourse::InvalidParameters.new(:status) if status.present? && !RiskEvent::STATUSES.include?(status)
      raise Discourse::InvalidParameters.new(:severity) if severity.present? && !RiskEvent::SEVERITIES.include?(severity)

      scope = RiskEvent.includes(:user, :reviewed_by).order(last_seen_at: :desc, id: :desc)
      scope = scope.where(status: status) if status.present?
      scope = scope.where(severity: severity) if severity.present?
      total = scope.count
      max_page = [(total.to_f / per_page).ceil, 1].max
      page = [page, max_page].min
      items = scope.offset((page - 1) * per_page).limit(per_page)
      render_json_dump(page: page, per_page: per_page, total: total, items: items.map { |event| serialize_event(event) })
    end

    def show_event
      event = find_event!
      render_json_dump(event_detail_payload(event))
    end

    def update_event
      rate_limit!("event-update")
      event = find_event!
      status = params.require(:status).to_s
      raise Discourse::InvalidParameters.new(:status) unless RiskEvent::STATUSES.include?(status)
      reason = clean_optional(params[:resolution_reason], 240)
      previous_status = event.status.to_s
      event.update!(
        status: status,
        reviewed_by_id: current_user.id,
        reviewed_at: Time.zone.now,
        resolution_reason: reason,
      )
      StaffAudit.log!(actor: current_user, action: "event_review_changed", details: { event_id: event.id, status: status })
      RiskEventAuditTrail.record!(
        event: event,
        action: "review_changed",
        actor: current_user,
        from_status: previous_status,
        to_status: status,
        details: { resolution_reason: reason },
      )
      render_json_dump(success: true, event: serialize_event(event.reload, detail: true))
    end

    def refresh_event
      rate_limit!("event-refresh", 10)
      event = find_event!
      raise Discourse::InvalidParameters.new(:event_id) if event.ip_anonymized?
      original_ip = event.ip_address
      result = AssessmentService.call(
        ip: event.ip_address.to_s,
        user: nil,
        trigger: "manual",
        force_remote: true,
        allow_remote: true,
      )

      previous_risk = event.risk_level.to_s
      previous_severity = event.severity.to_s
      previous_evidence = event.evidence_strength.to_s
      if result.intelligence
        refreshed_evidence =
          if event.event_type.in?(%w[auth_failure_cluster registration_abuse_cluster])
            trigger = event.event_type == "registration_abuse_cluster" ? "registration_abuse" : "auth_failure"
            EventRecorder.event_evidence_strength(result.intelligence, trigger, event.context || {})
          else
            result.intelligence.evidence_strength
          end
        event.with_lock do
          if event.ip_anonymized? || event.ip_address != original_ip
            raise Discourse::InvalidParameters.new(:event_id)
          end
          event.update!(
            risk_level: result.intelligence.risk_level,
            severity: EventRecorder.severity_for(result.intelligence.risk_level),
            evidence_strength: refreshed_evidence,
            ip_intelligence_id: result.intelligence.id,
          )
        end
        IncidentNotifier.notify_if_needed!(event)
      end

      StaffAudit.log!(actor: current_user, action: "event_refreshed", details: { event_id: event.id, result: result.source || result.reason })
      RiskEventAuditTrail.record!(
        event: event,
        action: "intelligence_refreshed",
        actor: current_user,
        details: {
          risk_level_from: previous_risk,
          risk_level_to: event.risk_level.to_s,
          severity_from: previous_severity,
          severity_to: event.severity.to_s,
          evidence_from: previous_evidence,
          evidence_to: event.evidence_strength.to_s,
          source: result.source || result.reason,
          result: result.success ? "success" : "failed",
        },
      )
      render_json_dump(
        success: result.success,
        reason: result.reason,
        source: result.source,
        event: serialize_event(event.reload, detail: true),
      )
    end

    def add_user_note
      rate_limit!("event-user-note", 10)
      require_confirmation!
      event = find_event!
      unless UserNoteWriter.record!(event: event, actor: current_user)
        return render_json_error(I18n.t("admin.account_security.events.user_note_unavailable"), status: :unprocessable_entity)
      end

      render_json_dump(success: true, event: serialize_event(event.reload, detail: true))
    end

    def create_temporary_block
      rate_limit!("event-temp-block", 10)
      require_confirmation!
      event = find_event!
      block = TemporaryIpBlockManager.create!(
        event: event,
        actor: current_user,
        duration_minutes: params.require(:duration_minutes),
      )
      render_json_dump(success: true, temporary_block: serialize_temporary_block(block))
    rescue TemporaryIpBlockManager::ExistingScreening
      render_json_error(I18n.t("admin.account_security.events.existing_ip_screening"), status: :unprocessable_entity)
    rescue TemporaryIpBlockManager::NotEligible
      render_json_error(I18n.t("admin.account_security.events.temporary_block_not_eligible"), status: :unprocessable_entity)
    end

    def release_temporary_block
      rate_limit!("event-temp-block-release", 10)
      event = find_event!
      block = TemporaryIpBlockManager.release_for_event!(event: event, actor: current_user)
      render_json_dump(success: true, temporary_block: serialize_temporary_block(block.reload, redact: event.ip_anonymized?))
    end

    def create_notification_suppression
      rate_limit!("notification-suppression-create", 10)
      require_confirmation!
      event = find_event!
      suppression = NotificationSuppressionManager.create!(
        event: event,
        actor: current_user,
        duration_hours: params.require(:duration_hours),
      )
      render_json_dump(success: true, notification_suppression: serialize_notification_suppression(suppression))
    rescue NotificationSuppressionManager::NotEligible
      render_json_error(I18n.t("admin.account_security.events.notification_suppression_not_eligible"), status: :unprocessable_entity)
    end

    def release_notification_suppression
      rate_limit!("notification-suppression-release", 10)
      event = find_event!
      suppression = NotificationSuppressionManager.release!(event: event, actor: current_user)
      render_json_dump(success: true, notification_suppression: serialize_notification_suppression(suppression))
    rescue NotificationSuppressionManager::NotEligible
      render_json_error(I18n.t("admin.account_security.events.notification_suppression_not_eligible"), status: :unprocessable_entity)
    end

    def lookup
      rate_limit!("lookup", 20)
      ip = params.require(:account_security_ip).to_s
      normalized = IpNormalizer.normalize_public(ip)
      raise Discourse::InvalidParameters.new(:account_security_ip) if normalized.blank?
      force = params[:refresh] == true || params[:refresh].to_s == "true"
      result = AssessmentService.call(ip: normalized, user: nil, trigger: "manual", force_remote: force, allow_remote: force)
      render_json_dump(
        success: result.success,
        reason: result.reason,
        source: result.source,
        intelligence: serialize_intelligence(result.intelligence),
        network_context: serialize_network_context(NetworkContext.for_ip(normalized, locale: I18n.locale)),
        recent_users: recent_users_for(normalized),
      )
    end

    def network_classifications
      rate_limit!("networks-list", 30)
      scope = NetworkClassification.includes(:created_by).order(id: :desc)
      search = clean_optional(params[:search], 80)
      if search.present?
        pattern = "%#{ActiveRecord::Base.sanitize_sql_like(search)}%"
        scope = scope.where("ip_address ILIKE ? OR description ILIKE ?", pattern, pattern)
      end
      total = scope.count
      page = (positive_integer_value(params[:page]) || 1).clamp(1, [(total / 20.0).ceil, 1].max)
      items = scope.offset((page - 1) * 20).limit(20).map do |record|
        {
          id: record.id, ip_address: record.ip_address, kind: record.kind,
          description: record.description, actor: record.created_by&.username,
          expires_at: record.expires_at&.iso8601, expired: record.expires_at && record.expires_at <= Time.zone.now,
        }
      end
      render_json_dump(items: items, page: page, total: total, more: total > page * 20)
    end

    def create_network_classification
      rate_limit!("network-create", 20)
      require_confirmation!
      raw = params.require(:ip_address).to_s
      ip = IpNormalizer.normalize_public(raw) unless raw.include?("%")
      raise Discourse::InvalidParameters.new(:ip_address) unless ip
      kind = params.require(:kind).to_s
      raise Discourse::InvalidParameters.new(:kind) unless NetworkClassification::KINDS.include?(kind)
      days = positive_integer_param!(:days)
      raise Discourse::InvalidParameters.new(:days) unless NetworkClassification::DURATIONS.include?(days)
      description = clean_required(params.require(:description), 240, :description)
      item = NetworkClassification.create!(
        ip_address: ip, description: description, kind: kind, created_by_id: current_user.id,
        expires_at: days.days.from_now,
      )
      StaffAudit.log!(actor: current_user, action: "network_classified", details: { classification_id: item.id })
      render_json_dump(success: true)
    rescue ActiveRecord::RecordNotUnique
      render_json_error(I18n.t("admin.account_security.correlations.network_exists"), status: :unprocessable_entity)
    end

    def delete_network_classification
      rate_limit!("network-delete", 20)
      require_confirmation!
      item = NetworkClassification.find(positive_integer_param!(:id))
      item.destroy!
      StaffAudit.log!(actor: current_user, action: "network_classification_removed", details: { classification_id: item.id })
      render_json_dump(success: true)
    end

    def evasion
      raise Discourse::InvalidAccess unless current_user&.admin? && !IdentityEvidence.impersonating?(current_user)
      return render_json_dump(enabled: false) unless EvasionDetection.enabled?
      check_investigation!("evasion")
      render_json_dump(EvasionDetection.page(params))
    end

    def update_evasion
      check_investigation!("evasion-save")
      raise Discourse::InvalidAccess unless EvasionDetection.enabled?
      require_confirmation!
      EvasionDetection.review!(current_user, params)
      render_json_dump(success: true)
    end

    def suspension_registry
      check_investigation!("suspensions")
      render_json_dump(SuspensionRegistry.page(params[:q].to_s.first(100), positive_integer_value(params[:before_id])))
    end

    def update_suspension_registry
      check_investigation!("suspensions-save")
      require_confirmation!
      render_json_dump(SuspensionRegistry.save!(current_user, params))
    end

    def evidence_review
      check_investigation!("evidence")
      render_json_dump(EvidenceReview.page(positive_integer_value(params[:event_id]), positive_integer_value(params[:before_id])))
    end

    def update_evidence_review
      check_investigation!("evidence-save")
      require_confirmation!
      EvidenceReview.change!(current_user, positive_integer_value(params[:observation_id]),
                             positive_integer_value(params[:event_id]), params[:operation],
                             positive_integer_value(params[:exclusion_id]))
      render_json_dump(success: true)
    end

    def impersonation_audit
      rate_limit!("impersonation-audit", 10)
      raise Discourse::InvalidAccess unless SiteSetting.account_security_account_correlation_enabled
      render_json_dump(ImpersonationAudit.page(before_id: positive_integer_value(params[:before_id])))
    end

    def correlations
      rate_limit!("correlations-read", 60)
      page = positive_integer_value(params[:page]) || 1
      per_page = 50
      status = params[:status].to_s
      confidence = params[:confidence].to_s
      search = clean_optional(params[:search], 60)

      raise Discourse::InvalidParameters.new(:status) if status.present? && !(AccountCorrelation::STATUSES + %w[unresolved network_context reopened]).include?(status)
      if confidence.present? && !AccountCorrelation::CONFIDENCES.include?(confidence)
        raise Discourse::InvalidParameters.new(:confidence)
      end

      focus_pair_id = positive_integer_value(params[:pair_id])
      scope = correlation_scope(status: status, confidence: confidence, search: search)
      scope = AccountCorrelation.includes(:user_a, :user_b, :reviewed_by, :primary_user).where(id: focus_pair_id) if focus_pair_id

      total = scope.count
      scoring_refresh_required = AccountCorrelation.where(
        "COALESCE((evidence ->> 'scoring_version')::integer, 0) < :version OR " \
          "(COALESCE((evidence ->> 'scoring_version')::integer, 0) = :version AND " \
          "COALESCE((evidence ->> 'scoring_revision')::integer, 0) < :revision)",
        version: AccountCorrelationPolicy::SCORING_VERSION,
        revision: AccountCorrelationPolicy::SCORING_REVISION,
      ).exists?
      temporal_refresh_required = AccountCorrelation.where(
        "COALESCE((evidence ->> 'temporal_evidence_version')::integer, 0) < ?",
        TemporalCorrelationEvidence::EVIDENCE_VERSION,
      ).exists?
      max_page = [(total.to_f / per_page).ceil, 1].max
      page = [page, max_page].min
      items = scope.offset((page - 1) * per_page).limit(per_page).to_a
      @intelligence_sources = NetworkIntelligence.sources
      addresses = items.flat_map do |item|
        next [] unless item.evidence.is_a?(Hash)
        Array(item.evidence["shared_ip_details"]).first(AccountCorrelationService::MAX_SHARED_IPS_IN_PAYLOAD)
          .filter_map { |row| row["ip_address"] if row.is_a?(Hash) }
      end
      @privacy_matches = NetworkIntelligence.lookup(addresses, feeds: @intelligence_sources)
      review_history = CorrelationInvestigationService.history_for(items.map(&:id))
      policy_action_state = CorrelationPolicyActions.state_for(items.map(&:id))
      include_group_context = params[:include_group_context].to_s != "false"
      group_index = include_group_context ? AccountGroupBuilder.build_index : nil
      serialized_items = items.map do |item|
        payload = serialize_correlation(
          item,
          review_history: review_history[item.id],
          policy_action_state: policy_action_state.fetch(item.id, []),
        )
        include_group_context ? payload.merge(account_group_key: group_index[:pair_to_group][item.id]) : payload
      end
      relevant_groups = []
      group_users = {}
      if include_group_context
        relevant_group_keys = serialized_items.filter_map { |item| item[:account_group_key] }.uniq
        relevant_groups = relevant_group_keys.filter_map { |key| group_index[:groups_by_key][key] }
        group_user_ids = relevant_groups.flat_map { |group| group[:user_ids] }.uniq
        group_users = User.where(id: group_user_ids).index_by(&:id)
      end

      render_json_dump(
        enabled: SiteSetting.account_security_account_correlation_enabled,
        page: page,
        per_page: per_page,
        total: total,
        open_count: AccountCorrelation.where(status: "open").count,
        intelligence_sources: @intelligence_sources,
        work_count: AccountCorrelation.unresolved.count,
        reopened_count: AccountCorrelation.reopened.count,
        classified_count: AccountCorrelation.network_context.count,
        strong_open_count: AccountCorrelation.where(status: %w[open monitor], confidence: %w[strong very_strong]).count,
        scoring_refresh_required: scoring_refresh_required,
        temporal_refresh_required: temporal_refresh_required,
        scan: serialize_correlation_scan(AccountCorrelationScanner.status),
        schedule: AccountCorrelationScheduler.schedule_status.slice(:enabled, :next_run_at),
        account_groups: relevant_groups.map { |group| serialize_account_group(group, group_users) },
        account_groups_truncated: include_group_context && group_index[:source_pair_limit_reached] == true,
        items: serialized_items,
      )
    end


    def correlation_groups
      rate_limit!("correlation-groups-read", 20)
      page = positive_integer_value(params[:page]) || 1
      status, confidence, search = correlation_filter_values

      # Derive the account graph from the complete bounded pair source first. A
      # search or status/confidence filter may decide whether a group is shown,
      # but must not change the membership or identity of that derived group.
      group_index = AccountGroupBuilder.build_index
      groups = group_index[:groups]
      if status.present? || confidence.present? || search.present?
        source_pair_ids = groups.flat_map { |group| Array(group[:pair_ids]) }.uniq
        matching_pair_ids =
          if source_pair_ids.empty?
            Set.new
          else
            correlation_scope(
              status: status,
              confidence: confidence,
              search: search,
              include_users: false,
            ).where(id: source_pair_ids).pluck(:id).map(&:to_i).to_set
          end
        groups = groups.filter_map do |group|
          matching, others = Array(group[:pair_ids]).partition { |id| matching_pair_ids.include?(id.to_i) }
          group.merge(pair_ids: matching + others) if matching.any?
        end
      end

      total = groups.length
      max_page = [(total.to_f / CORRELATION_GROUPS_PER_PAGE).ceil, 1].max
      page = [page, max_page].min
      selected = groups.slice((page - 1) * CORRELATION_GROUPS_PER_PAGE, CORRELATION_GROUPS_PER_PAGE) || []

      user_ids = selected.flat_map { |group| group[:user_ids] }.uniq
      users_by_id = User.where(id: user_ids).index_by(&:id)
      preview_ids = selected.flat_map { |group| Array(group[:pair_ids]).first(GROUP_PAIR_PREVIEW_LIMIT) }.uniq
      preview_pairs =
        AccountCorrelation
          .includes(:user_a, :user_b)
          .where(id: preview_ids)
          .index_by(&:id)

      render_json_dump(
        page: page,
        per_page: CORRELATION_GROUPS_PER_PAGE,
        total: total,
        account_groups_truncated: group_index[:source_pair_limit_reached] == true,
        account_groups: selected.map do |group|
          serialize_account_group(group, users_by_id).merge(
            pairs: Array(group[:pair_ids]).first(GROUP_PAIR_PREVIEW_LIMIT).filter_map do |pair_id|
              pair = preview_pairs[pair_id.to_i]
              serialize_compact_correlation(pair) if pair
            end,
            pairs_truncated: Array(group[:pair_ids]).length > GROUP_PAIR_PREVIEW_LIMIT,
          )
        end,
      )
    end

    def correlation_shared_ips
      # This view intentionally scans several bounded local IP evidence sources
      # to remain independent from stored pair rows. Bound repeated admin calls
      # so accidental rapid tab switching cannot create unbounded concurrent work.
      rate_limit!("correlation-shared-ips-read", 20)
      page = positive_integer_value(params[:page]) || 1
      status, confidence, search = correlation_filter_values
      scope = correlation_scope(status: status, confidence: confidence, search: search, include_users: false)
      search_user_ids = search.present? ? matching_correlation_user_ids(search) : nil
      privacy_filter = params[:privacy_network].to_s
      if privacy_filter.present? && !NetworkIntelligence::FILTERS.include?(privacy_filter)
        raise Discourse::InvalidParameters.new(:privacy_network)
      end
      result = SharedIpGroupBuilder.build(
        privacy_filter: privacy_filter,
        page: page,
        per_page: SHARED_IP_GROUPS_PER_PAGE,
        correlation_scope: scope,
        search_user_ids: search_user_ids,
        pair_filters_applied: status.present? || confidence.present?,
      )

      pair_user_ids = result[:groups].flat_map do |group|
        Array(group[:pairs]).flat_map { |pair| [pair[:user_a_id], pair[:user_b_id]] }
      end.uniq
      pair_users = User.where(id: pair_user_ids).index_by(&:id)

      render_json_dump(
        page: result[:page],
        per_page: result[:per_page],
        total: result[:total],
        source_complete: result[:source_complete],
        diagnostics: result[:diagnostics],
        filter_truncated: result[:filter_truncated],
        pair_preview_truncated: result[:pair_preview_truncated],
        shared_ip_groups: result[:groups].map { |group| serialize_shared_ip_group(group, pair_users) },
      )
    end


    def correlation_scan_status
      # The frontend polls this while a scan is active (normally every two
      # seconds). Keep the allowance comfortably above normal polling while
      # still bounding runaway clients or abandoned tabs.
      rate_limit!("correlation-scan-status-read", 60)
      render_json_dump(scan: serialize_correlation_scan_poll(AccountCorrelationScanner.status))
    end

    def scoring_calibration
      render_json_dump(scoring_calibration_payload)
    end

    def update_scoring_calibration
      rate_limit!("scoring-calibration-save", 10)
      profile = ScoringCalibration.save_draft!(calibration_profile_params)
      StaffAudit.log!(
        actor: current_user,
        action: "scoring_calibration_draft_saved",
        details: { scoring_version: AccountCorrelationPolicy::SCORING_VERSION, scoring_revision: AccountCorrelationPolicy::SCORING_REVISION },
      )
      render_json_dump(scoring_calibration_payload.merge(draft_profile: profile))
    end

    def reset_scoring_calibration
      rate_limit!("scoring-calibration-reset", 5)
      profile = ScoringCalibration.reset_draft!
      StaffAudit.log!(
        actor: current_user,
        action: "scoring_calibration_draft_reset",
        details: { scoring_version: AccountCorrelationPolicy::SCORING_VERSION, scoring_revision: AccountCorrelationPolicy::SCORING_REVISION },
      )
      render_json_dump(scoring_calibration_payload.merge(draft_profile: profile))
    end

    def preview_scoring_calibration
      rate_limit!("scoring-calibration-preview", 6)
      submitted = params[:profile].present? ? calibration_profile_params : ScoringCalibration.draft
      profile = ScoringCalibration.validated_profile(submitted)
      requested_limit = positive_integer_value(params[:limit]) || ScoringCalibration::DEFAULT_PREVIEW_ROWS
      limit = [requested_limit, ScoringCalibration::MAX_PREVIEW_ROWS].min
      total = AccountCorrelation.count
      items =
        AccountCorrelation
          .includes(:user_a, :user_b)
          .order(last_seen_at: :desc, id: :desc)
          .limit(limit)
          .to_a

      simulation = NetworkPreview.new(items) if params[:network_preview].to_s == "true"
      current_distribution = Hash.new(0)
      preview_distribution = Hash.new(0)
      review_matrix = Hash.new { |hash, status| hash[status] = Hash.new(0) }
      changed_count = 0
      confidence_changed_count = 0
      context_only_count = 0
      changes = []

      items.each do |item|
        evidence = item.evidence.is_a?(Hash) ? item.evidence : {}
        if simulation
          preview_result, evidence = simulation.evaluate(evidence, profile, item.status)
        else
          preview_result = AccountCorrelationPolicy.score_with_breakdown(evidence, profile: profile)
        end
        preview_score = preview_result[:score]
        preview_confidence = AccountCorrelationPolicy.confidence(preview_score, profile: profile)
        current_confidence = AccountCorrelation::CONFIDENCES.include?(item.confidence.to_s) ? item.confidence.to_s : "weak"
        current_distribution[current_confidence] += 1
        preview_distribution[preview_confidence] += 1
        review_matrix[item.status.to_s][preview_confidence] += 1
        delta = preview_score.to_i - item.score.to_i
        changed_count += 1 unless delta.zero?
        confidence_changed_count += 1 if current_confidence != preview_confidence
        context_only = if simulation
          evidence["shared_exact_ip_count"].to_i.positive? && preview_score.zero?
        else
          AccountCorrelationPolicy.context_only?(evidence, profile: profile)
        end
        context_only_count += 1 if context_only

        if !delta.zero? || current_confidence != preview_confidence
          changes << {
            id: item.id,
            user_a: item.user_a && { id: item.user_a.id, username: item.user_a.username },
            user_b: item.user_b && { id: item.user_b.id, username: item.user_b.username },
            status: item.status,
            current_score: item.score.to_i,
            preview_score: preview_score.to_i,
            delta: delta,
            current_confidence: current_confidence,
            preview_confidence: preview_confidence,
            context_only: context_only,
            preview_breakdown: preview_result[:breakdown],
          }
        end
      end

      render_json_dump(
        preview_only: true,
        network_preview: simulation&.stats,
        profile: profile,
        processed: items.length,
        total: total,
        truncated: total > items.length,
        limit: limit,
        changed_count: changed_count,
        confidence_changed_count: confidence_changed_count,
        context_only_count: context_only_count,
        current_distribution: ordered_confidence_distribution(current_distribution),
        preview_distribution: ordered_confidence_distribution(preview_distribution),
        review_matrix: review_matrix.transform_values { |counts| ordered_confidence_distribution(counts) },
        largest_changes: changes.sort_by { |row| [-row[:delta].abs, row[:id].to_i] }.first(50),
      )
    end

    def update_correlation
      rate_limit!("correlation-update", 20)
      correlation = find_correlation!
      status = params.require(:status).to_s
      raise Discourse::InvalidParameters.new(:status) unless AccountCorrelation::STATUSES.include?(status)

      note = clean_optional(params[:review_note].presence || params[:resolution_reason], 1_000)
      if status != correlation.status && CorrelationInvestigationService.required_note_for?(status) && note.blank?
        return render_json_error(
          I18n.t("admin.account_security.correlations.review_note_required"),
          status: :unprocessable_entity,
        )
      end

      correlation = CorrelationInvestigationService.review!(
        correlation: correlation,
        actor: current_user,
        status: status,
        note: note,
        primary_user_id: params[:primary_user_id],
        confirmed: params[:confirmed] == true || params[:confirmed].to_s == "true",
      )
      StaffAudit.log!(
        actor: current_user,
        action: "account_correlation_review_changed",
        details: { correlation_id: correlation.id, status: status },
      )
      history = CorrelationInvestigationService.history_for([correlation.id])[correlation.id]
      policy_action_state = CorrelationPolicyActions.state_for([correlation.id]).fetch(correlation.id, [])
      render_json_dump(
        success: true,
        item: serialize_correlation(
          correlation,
          review_history: history,
          policy_action_state: policy_action_state,
        ),
      )
    end

    def add_correlation_duplicate_user_note
      rate_limit!("correlation-user-note", 10)
      require_confirmation!
      correlation = find_correlation!
      result = CorrelationPolicyActions.add_duplicate_user_note!(correlation: correlation, actor: current_user)
      unless result
        return render_json_error(
          I18n.t("admin.account_security.correlations.policy_user_note_failed"),
          status: :unprocessable_entity,
        )
      end

      correlation.reload
      history = CorrelationInvestigationService.history_for([correlation.id])[correlation.id]
      policy_action_state = CorrelationPolicyActions.state_for([correlation.id]).fetch(correlation.id, [])
      render_json_dump(
        success: true,
        item: serialize_correlation(
          correlation,
          review_history: history,
          policy_action_state: policy_action_state,
        ),
      )
    rescue CorrelationPolicyActions::NotEligible
      render_json_error(
        I18n.t("admin.account_security.correlations.policy_user_note_unavailable"),
        status: :unprocessable_entity,
      )
    end

    def rebuild_correlations
      rate_limit!("correlation-rebuild", 1, 30.minutes)
      unless SiteSetting.account_security_account_correlation_enabled
        return render_json_error(I18n.t("admin.account_security.correlations.disabled"), status: :unprocessable_entity)
      end

      result = AccountCorrelationScanner.enqueue!(requested_by_id: current_user.id, source: "manual")
      if result[:success]
        StaffAudit.log!(actor: current_user, action: "account_correlation_scan_started")
        render_json_dump(result)
      else
        render json: result, status: :unprocessable_entity
      end
    end

    def trusted_networks
      page = positive_integer_value(params[:page]) || 1
      per_page = 50
      search = clean_optional(params[:search], 80)
      scope = TrustedNetwork.includes(:created_by).order(id: :desc)
      if search.present?
        pattern = "%#{ActiveRecord::Base.sanitize_sql_like(search.downcase)}%"
        scope = scope.where(
          "LOWER(account_security_trusted_networks.network::text) LIKE :pattern OR " \
            "LOWER(account_security_trusted_networks.label) LIKE :pattern OR " \
            "LOWER(account_security_trusted_networks.reason) LIKE :pattern",
          pattern: pattern,
        )
      end
      total = scope.count
      max_page = [(total.to_f / per_page).ceil, 1].max
      page = [page, max_page].min
      items = scope.offset((page - 1) * per_page).limit(per_page).to_a
      render_json_dump(page: page, per_page: per_page, total: total, items: items.map { |item| serialize_trusted_network(item) })
    end

    def create_trusted_network
      rate_limit!("trusted-create", 20)
      network = IpNormalizer.parse_network(params.require(:account_security_network))
      raise Discourse::InvalidParameters.new(:account_security_network) if network.blank? || network.in?(["0.0.0.0/0", "::/0"])
      if IpNormalizer.broad_network?(network) && !(params[:confirm_broad] == true || params[:confirm_broad].to_s == "true")
        return render_json_error(I18n.t("admin.account_security.trusted.broad_confirmation_required"), status: :unprocessable_entity)
      end
      label = clean_required(params.require(:label), 120, :label)
      reason = clean_required(params.require(:reason), 240, :reason)
      scope = params[:scope].presence || "bypass_lookup_and_enforcement"
      raise Discourse::InvalidParameters.new(:scope) unless TrustedNetwork::SCOPES.include?(scope)
      expires_at = parse_optional_time(params[:expires_at])
      item = TrustedNetwork.create!(network: network, label: label, reason: reason, scope: scope, created_by_id: current_user.id, expires_at: expires_at)
      StaffAudit.log!(actor: current_user, action: "trusted_network_created", details: { trusted_network_id: item.id })
      render_json_dump(success: true, item: serialize_trusted_network(item))
    rescue ActiveRecord::RecordNotUnique
      render_json_error(I18n.t("admin.account_security.trusted.duplicate"), status: :unprocessable_entity)
    end

    def delete_trusted_network
      rate_limit!("trusted-delete", 20)
      item = TrustedNetwork.find(positive_integer_param!(:id))
      item_id = item.id
      item.destroy!
      StaffAudit.log!(actor: current_user, action: "trusted_network_deleted", details: { trusted_network_id: item_id })
      render_json_dump(success: true)
    end

    def health
      render_health(Health.payload)
    end

    def health_test
      rate_limit!("health-test", 2, 10.minutes)
      render_health(Health.test!)
    end

    def reset_circuit
      rate_limit!("reset-circuit", 5)
      CircuitBreaker.reset!
      StaffAudit.log!(actor: current_user, action: "circuit_reset")
      render_json_dump(success: true, circuit_breaker: CircuitBreaker.state)
    end

    def sync_feed
      source = params.require(:source).to_s
      case source
      when "tor"
        rate_limit!("sync-tor-feed", 4, 1.hour)
      when "abuseipdb_blacklist"
        rate_limit!("sync-blacklist-feed", 2, 1.day)
      else
        raise Discourse::InvalidParameters.new(:source)
      end

      result = Health.sync_feed!(source)
      StaffAudit.log!(
        actor: current_user,
        action: "feed_synced",
        details: { feed: source, result: result.dig(:feed_sync, :success) == true ? "success" : "failed" },
      )
      render_health(result)
    end

    def statistics
      period = positive_integer_value(params[:period])
      period = 30 unless [7, 30, 90, 365].include?(period)
      render_json_dump(Statistics.period_payload(period))
    end

    def report_abuse
      rate_limit!("report-abuse", 5)
      require_confirmation!
      result = AbuseReporter.report_event!(event_id: params.require(:event_id), actor: current_user)
      if result[:success]
        StaffAudit.log!(
          actor: current_user,
          action: "abuse_reported",
          details: { event_id: result[:risk_event_id], report_id: result[:report_id] },
        )
      end
      render_json_dump(result)
    end

    private

    # Include the same read-only diagnostics after refresh, provider test and sync.
    def render_health(payload)
      if payload[:feeds]
        payload = payload.merge(intelligence_sources: NetworkIntelligence.sources)
      end
      render_json_dump(payload)
    end

    def disable_response_caching
      response.headers["Cache-Control"] = "no-store, private"
      response.headers["Pragma"] = "no-cache"
    end

    def ensure_direct_admin!
      raise Discourse::InvalidAccess unless current_user&.admin? && !IdentityEvidence.impersonating?(current_user)
    end

    # These endpoints accept scalar fields except for the calibration profile.
    # Validate before coercion, including IDs used in optional actions.
    def validate_admin_parameters!
      %i[id user_id pair_id event_id primary_user_id observation_id exclusion_id before_id
         duration_hours duration_minutes days].each do |key|
        value = params[key]
        next if value.nil? || value == ""
        positive_integer_param!(key)
      end
      %i[note reason review_note resolution_reason description label search q account_security_network
         account_security_ip ip_address expires_at kind source status scope decision filter
         confidence severity privacy_network operation fingerprint].each do |key|
        value = params[key]
        next if value.nil?
        unless value.is_a?(String) && value.valid_encoding? && value.bytesize <= 8192 && !value.include?("\0")
          raise Discourse::InvalidParameters.new(key)
        end
      end
    end

    def rate_limit!(suffix, limit = ADMIN_LIMIT, period = 1.minute)
      RateLimiter.new(current_user, "account-security-admin-#{suffix}", limit, period).performed!
    end

    def check_investigation!(key)
      unless current_user&.admin? && !IdentityEvidence.impersonating?(current_user) &&
             SiteSetting.account_security_enabled && SiteSetting.account_security_account_correlation_enabled
        raise Discourse::InvalidAccess
      end
      rate_limit!(key, 20)
    end

    def require_confirmation!
      confirmed = params[:confirmed] == true || params[:confirmed].to_s == "true"
      raise Discourse::InvalidParameters.new(:confirmed) unless confirmed
    end

    def scoring_calibration_payload
      {
        preview_only: true,
        scoring_version: AccountCorrelationPolicy::SCORING_VERSION,
        scoring_revision: AccountCorrelationPolicy::SCORING_REVISION,
        profile_schema_version: ScoringCalibration::PROFILE_SCHEMA_VERSION,
        live_profile: ScoringCalibration::DEFAULT_PROFILE,
        draft_profile: ScoringCalibration.draft,
        descriptors: ScoringCalibration.descriptors,
        default_preview_rows: ScoringCalibration::DEFAULT_PREVIEW_ROWS,
        max_preview_rows: ScoringCalibration::MAX_PREVIEW_ROWS,
      }
    end

    def calibration_profile_params
      value = params.require(:profile)
      value = value.to_unsafe_h if value.respond_to?(:to_unsafe_h)
      unless value.is_a?(Hash) && value.size <= ScoringCalibration::DEFAULT_PROFILE.size &&
             value.values.all? { |v| v.is_a?(Numeric) || (v.is_a?(String) && v.bytesize <= 64) }
        raise Discourse::InvalidParameters.new(:profile)
      end
      value
    end

    def ordered_confidence_distribution(counts)
      %w[weak moderate strong very_strong].index_with { |key| counts[key].to_i }
    end

    def find_event!
      RiskEvent.includes(:user, :reviewed_by, :ip_intelligence).find(positive_integer_param!(:id))
    end
    def find_correlation!
      AccountCorrelation.includes(:user_a, :user_b, :reviewed_by, :primary_user).find(positive_integer_param!(:id))
    end


    def positive_integer_param!(name)
      positive_integer_value(params[name]) || raise(Discourse::InvalidParameters.new(name))
    end

    def positive_integer_value(value)
      return unless value.is_a?(Integer) || (value.is_a?(String) && value.match?(/\A[1-9][0-9]{0,18}\z/))
      number = value.to_i
      number if number.between?(1, 9_223_372_036_854_775_807)
    end

    def clean_required(value, max, name)
      cleaned = clean_optional(value, max)
      raise Discourse::InvalidParameters.new(name) if cleaned.blank?
      cleaned
    end

    def clean_optional(value, max)
      SafeText.plain(value, max_chars: max)
    end

    def correlation_filter_values
      status = params[:status].to_s
      confidence = params[:confidence].to_s
      search = clean_optional(params[:search], 60)
      raise Discourse::InvalidParameters.new(:status) if status.present? && !(AccountCorrelation::STATUSES + %w[unresolved network_context reopened]).include?(status)
      if confidence.present? && !AccountCorrelation::CONFIDENCES.include?(confidence)
        raise Discourse::InvalidParameters.new(:confidence)
      end
      [status, confidence, search]
    end

    def correlation_scope(status:, confidence:, search:, include_users: true)
      scope = AccountCorrelation.all
      scope = scope.includes(:user_a, :user_b, :reviewed_by, :primary_user) if include_users
      scope =
        case status
        when "unresolved" then scope.unresolved
        when "network_context" then scope.network_context
        when "reopened" then scope.reopened
        else status.present? ? scope.where(status: status) : scope
        end
      scope = scope.where(confidence: confidence) if confidence.present?
      if search.present?
        pattern = "%#{ActiveRecord::Base.sanitize_sql_like(search.downcase)}%"
        scope = scope.where(
          "user_a_id IN (SELECT id FROM users WHERE username_lower LIKE :pattern) OR " \
            "user_b_id IN (SELECT id FROM users WHERE username_lower LIKE :pattern)",
          pattern: pattern,
        )
      end
      scope.order(score: :desc, last_seen_at: :desc, id: :desc)
    end

    def matching_correlation_user_ids(search)
      pattern = "%#{ActiveRecord::Base.sanitize_sql_like(search.to_s.downcase)}%"
      User.where("username_lower LIKE ?", pattern).pluck(:id).map(&:to_i).select(&:positive?)
    end

    def parse_optional_time(value)
      return nil if value.blank?
      parsed = Time.zone.parse(value.to_s)
      raise Discourse::InvalidParameters.new(:expires_at) unless parsed && parsed > Time.zone.now
      parsed
    rescue ArgumentError, TypeError
      raise Discourse::InvalidParameters.new(:expires_at)
    end

    def event_detail_payload(event)
      report = ProviderReport.find_by(risk_event_id: event.id)
      temporary_block = TemporaryIpBlock.unreleased.where(risk_event_id: event.id).order(id: :desc).first
      notification_suppression = NotificationSuppressionManager.active_for(event)
      {
        event: serialize_event(event, detail: true),
        intelligence: serialize_intelligence(event.ip_intelligence),
        intelligence_snapshot: serialize_event_intelligence_snapshot(event.intelligence_snapshot),
        audit_history: RiskEventAuditTrail.history_for(event.id).map { |audit| serialize_risk_event_audit(audit) },
        network_context: event.ip_anonymized? ? nil : serialize_network_context(NetworkContext.for_ip(event.ip_address, locale: I18n.locale)),
        temporary_block: serialize_temporary_block(temporary_block, redact: event.ip_anonymized?),
        notification_suppression: serialize_notification_suppression(notification_suppression),
        provider_report: report && {
          id: report.id,
          status: report.status,
          provider_status: report.provider_status,
          reported_at: report.reported_at&.iso8601,
        },
        capabilities: {
          user_notes_enabled: SiteSetting.account_security_user_notes_enabled,
          user_note_available: UserNoteWriter.eligible?(event),
          temporary_ip_blocks_enabled: SiteSetting.account_security_temporary_ip_blocks_enabled,
          temporary_block_eligible: TemporaryIpBlockManager.eligible_event?(event),
          staff_notifications_enabled: SiteSetting.account_security_staff_notifications_enabled,
          notification_suppression_eligible:
            SiteSetting.account_security_staff_notifications_enabled &&
              event.user_id.present? &&
              NotificationSuppressionManager.network_key(event).present?,
          abuse_reporting_enabled: SiteSetting.account_security_abuse_reporting_enabled,
          abuse_reportable: AbuseReporter.reportable_event?(event),
        },
        temporary_block_durations: TemporaryIpBlockManager::ALLOWED_DURATIONS,
        notification_suppression_durations: NotificationSuppressionManager::ALLOWED_HOURS,
      }
    end

    def serialize_event(event, detail: false)
      payload = {
        id: event.id,
        event_type: event.event_type,
        severity: event.severity,
        risk_level: event.risk_level,
        evidence_strength: event.evidence_strength,
        ip_anonymized: event.ip_anonymized?,
        ip_address: event.ip_anonymized? ? "—" : event.ip_address.to_s,
        status: event.status,
        occurrence_count: event.occurrence_count.to_i,
        created_at: event.created_at&.iso8601,
        last_seen_at: event.last_seen_at&.iso8601,
        reviewed_at: event.reviewed_at&.iso8601,
        resolution_reason: event.resolution_reason,
        user_note_created_at: event.user_note_created_at&.iso8601,
        notified_at: event.notified_at&.iso8601,
        notification_kind: event.notification_kind,
        context: event.context,
        user: event.user && { id: event.user.id, username: event.user.username },
        reviewed_by: event.reviewed_by && { id: event.reviewed_by.id, username: event.reviewed_by.username },
      }
      payload
    end

    def serialize_event_intelligence_snapshot(value)
      snapshot = value.is_a?(Hash) ? value : {}
      return nil if snapshot.blank?

      {
        version: snapshot["version"].to_i,
        captured_at: clean_optional(snapshot["captured_at"], 40),
        risk_level: clean_optional(snapshot["risk_level"], 20),
        evidence_strength: clean_optional(snapshot["evidence_strength"], 20),
        provider_data_available: snapshot["provider_data_available"] == true,
        primary_score: nonnegative_integer_or_nil(snapshot["primary_score"]),
        total_reports: nonnegative_integer_or_nil(snapshot["total_reports"]),
        distinct_reporters: nonnegative_integer_or_nil(snapshot["distinct_reporters"]),
        last_reported_at: clean_optional(snapshot["last_reported_at"], 40),
        usage_type: clean_optional(snapshot["usage_type"], 120),
        isp: clean_optional(snapshot["isp"], 160),
        domain: clean_optional(snapshot["domain"], 160),
        country_code: clean_optional(snapshot["country_code"], 2),
        is_tor: snapshot["is_tor"] == true,
        local_blacklist_match: snapshot["local_blacklist_match"] == true,
        provider_checked_at: clean_optional(snapshot["provider_checked_at"], 40),
      }.compact
    end

    def serialize_risk_event_audit(audit)
      {
        id: audit.id,
        action: audit.action,
        from_status: audit.from_status,
        to_status: audit.to_status,
        details: audit.details.is_a?(Hash) ? audit.details : {},
        created_at: audit.created_at&.iso8601,
        actor: audit.actor_user && { id: audit.actor_user.id, username: audit.actor_user.username },
      }
    end

    def serialize_intelligence(record)
      return nil unless record
      {
        ip_address: record.ip_address.to_s,
        risk_level: record.risk_level,
        evidence_strength: record.evidence_strength,
        primary_score: record.primary_score,
        total_reports: record.total_reports,
        distinct_reporters: record.distinct_reporters,
        last_reported_at: record.last_reported_at&.iso8601,
        usage_type: record.usage_type,
        isp: record.isp,
        domain: record.domain,
        country_code: record.country_code,
        is_tor: record.is_tor,
        local_blacklist_match: record.local_blacklist_match,
        provider_checked_at: record.provider_checked_at&.iso8601,
        next_check_after: record.next_check_after&.iso8601,
        last_seen_at: record.last_seen_at&.iso8601,
      }
    end

    def serialize_temporary_block(block, redact: false)
      return nil unless block
      {
        id: block.id,
        ip_address: redact ? "—" : block.ip_address.to_s,
        expires_at: block.expires_at&.iso8601,
        released_at: block.released_at&.iso8601,
        release_reason: block.release_reason,
        active: block.released_at.blank? && block.expires_at.present? && block.expires_at > Time.zone.now,
      }
    end

    def serialize_notification_suppression(record)
      return nil unless record
      {
        id: record.id,
        network_key: record.network_key,
        expires_at: record.expires_at&.iso8601,
        active: record.expires_at.present? && record.expires_at > Time.zone.now,
      }
    end

    def serialize_account_group(group, users_by_id)
      anchors = Array(group[:anchors]).first(AccountGroupBuilder::MAX_ANCHORS).filter_map do |anchor|
        ip = IpNormalizer.normalize(anchor[:ip_address])
        next if ip.blank?

        context = NetworkContext.for_ip(ip, locale: I18n.locale)
        {
          ip_address: ip,
          account_count: anchor[:account_count].to_i,
          pair_count: anchor[:pair_count].to_i,
          public: anchor[:public] == true,
          network_kind: anchor[:network_kind],
          trusted: anchor[:trusted] == true,
          tor: anchor[:tor] == true,
          hosting: anchor[:hosting] == true,
          mobile: anchor[:mobile] == true,
          network_context: serialize_network_context(context),
        }
      end

      {
        key: group[:key],
        account_count: group[:account_count].to_i,
        relation_count: group[:relation_count].to_i,
        active_relation_count: group[:active_relation_count].to_i,
        pair_record_count: group[:pair_record_count].to_i,
        possible_relation_count: group[:possible_relation_count].to_i,
        coverage_percent: group[:coverage_percent].to_i.clamp(0, 100),
        min_score: group[:min_score].to_i.clamp(0, 100),
        max_score: group[:max_score].to_i.clamp(0, 100),
        strongest_confidence: AccountCorrelation::CONFIDENCES.include?(group[:strongest_confidence]) ? group[:strongest_confidence] : "weak",
        work_count: group[:work_count].to_i,
        status_counts: AccountCorrelation::STATUSES.index_with { |status| group.dig(:status_counts, status).to_i },
        evidence_counts: {
          public_ip_pairs: group.dig(:evidence_counts, :public_ip_pairs).to_i,
          registration_ip_pairs: group.dig(:evidence_counts, :registration_ip_pairs).to_i,
          authentication_ip_pairs: group.dig(:evidence_counts, :authentication_ip_pairs).to_i,
          browser_continuity_pairs: group.dig(:evidence_counts, :browser_continuity_pairs).to_i,
          browser_continuity_repeated_pairs: group.dig(:evidence_counts, :browser_continuity_repeated_pairs).to_i,
          session_signature_pairs: group.dig(:evidence_counts, :session_signature_pairs).to_i,
          repeated_session_signature_pairs: group.dig(:evidence_counts, :repeated_session_signature_pairs).to_i,
          temporal_24h_pairs: group.dig(:evidence_counts, :temporal_24h_pairs).to_i,
          auth_proximity_pairs: group.dig(:evidence_counts, :auth_proximity_pairs).to_i,
          auth_same_client_proximity_pairs: group.dig(:evidence_counts, :auth_same_client_proximity_pairs).to_i,
          public_transition_pairs: group.dig(:evidence_counts, :public_transition_pairs).to_i,
        },
        shared_anchor_count: group[:shared_anchor_count].to_i,
        anchors: anchors,
        accounts: Array(group[:user_ids]).filter_map do |user_id|
          user = users_by_id[user_id.to_i]
          next if user.blank?

          serialize_correlation_user(user).merge(
            direct_relation_count: group.dig(:account_degrees, user.id).to_i,
          )
        end,
      }
    end

    def serialize_compact_correlation(item)
      return nil unless item
      evidence = item.evidence.is_a?(Hash) ? item.evidence : {}
      {
        id: item.id,
        score: item.score.to_i,
        confidence: item.confidence,
        status: item.status,
        context_only: AccountCorrelationPolicy.context_only?(evidence),
        context_only_reason: AccountCorrelationPolicy.context_only?(evidence) ? AccountCorrelationPolicy.context_only_reason(evidence) : nil,
        user_a: serialize_correlation_user(item.user_a),
        user_b: serialize_correlation_user(item.user_b),
      }
    end

    def serialize_shared_ip_group(group, pair_users)
      ip = IpNormalizer.normalize(group[:ip_address])
      context = NetworkContext.for_ip(ip, locale: I18n.locale)
      {
        ip_address: ip,
        privacy_matches: group[:privacy_matches],
        network_kind: group[:network_kind],
        total_accounts: group[:account_count].to_i,
        accounts_truncated: group[:accounts_truncated] == true,
        accounts: Array(group[:accounts]).filter_map do |row|
          user = row[:user]
          next unless user
          serialize_correlation_user(user).merge(
            sources: Array(row[:sources]).map(&:to_s) & CoreIpEvidence::SOURCES,
          )
        end,
        pair_count: group[:pair_count].to_i,
        pairs_truncated: group[:pairs_truncated] == true,
        pairs: Array(group[:pairs]).filter_map do |row|
          user_a = pair_users[row[:user_a_id].to_i]
          user_b = pair_users[row[:user_b_id].to_i]
          next unless user_a && user_b
          evidence = row[:evidence].is_a?(Hash) ? row[:evidence] : {}
          {
            id: row[:id].to_i,
            score: row[:score].to_i,
            confidence: row[:confidence],
            status: row[:status],
            context_only: AccountCorrelationPolicy.context_only?(evidence),
            context_only_reason: AccountCorrelationPolicy.context_only?(evidence) ? AccountCorrelationPolicy.context_only_reason(evidence) : nil,
            user_a: serialize_correlation_user(user_a),
            user_b: serialize_correlation_user(user_b),
          }
        end,
        max_score: group[:max_score].to_i,
        registration_account_count: group[:registration_account_count].to_i,
        auth_account_count: group[:auth_account_count].to_i,
        temporal_aligned_pair_count: group[:temporal_aligned_pair_count].to_i,
        public: group[:public] == true,
        trusted: group[:trusted] == true,
        tor: group[:tor] == true,
        local_blacklist: group[:local_blacklist] == true,
        hosting: group[:hosting] == true,
        mobile: group[:mobile] == true,
        usage_type: clean_optional(group[:usage_type], 80),
        isp: clean_optional(group[:isp], 160),
        network_context: serialize_network_context(context),
      }
    end

    def serialize_correlation(item, review_history: nil, policy_action_state: nil)
      evidence = item.evidence.is_a?(Hash) ? item.evidence : {}
      @privacy_matches ||= NetworkIntelligence.lookup(
        Array(evidence["shared_ip_details"]).first(AccountCorrelationService::MAX_SHARED_IPS_IN_PAYLOAD)
          .filter_map { |row| row["ip_address"] if row.is_a?(Hash) },
      )
      shared_ip_details = serialize_shared_ip_details(evidence["shared_ip_details"])
      {
        id: item.id,
        score: item.score.to_i,
        confidence: item.confidence,
        status: item.status,
        context_only: AccountCorrelationPolicy.context_only?(evidence),
        context_only_reason: AccountCorrelationPolicy.context_only?(evidence) ? AccountCorrelationPolicy.context_only_reason(evidence) : nil,
        first_seen_at: item.first_seen_at&.iso8601,
        last_seen_at: item.last_seen_at&.iso8601,
        reviewed_at: item.reviewed_at&.iso8601,
        resolution_reason: item.resolution_reason,
        user_a: serialize_correlation_user(item.user_a),
        user_b: serialize_correlation_user(item.user_b),
        reviewed_by: item.reviewed_by && { id: item.reviewed_by.id, username: item.reviewed_by.username },
        primary_user: item.primary_user && serialize_correlation_user(item.primary_user),
        review_history: Array(review_history).map { |review| serialize_correlation_review(review) },
        policy_actions: CorrelationPolicyActions.payload(item, note_actions: policy_action_state),
        evidence: {
          reopened_reason: evidence["reopened_reason"],
          classified_context: evidence["classified_context"] == true && item.status == "open" && !item.reviewed_at,
          scoring_version: evidence["scoring_version"].to_i,
          scoring_revision: evidence["scoring_revision"].to_i,
          observed_days_a: nonnegative_integer_or_nil(evidence["observed_days_a"]),
          observed_days_b: nonnegative_integer_or_nil(evidence["observed_days_b"]),
          prior_revision_score: nonnegative_integer_or_nil(evidence["prior_revision_score"]),
          last_scan_score: nonnegative_integer_or_nil(evidence["last_scan_score"]),
          from_scan: %w[scheduled_scan backfill_scan].include?(evidence["last_source"]),
          shared_registration_ip: evidence["shared_registration_ip"] == true,
          shared_registration_ip_public: evidence["shared_registration_ip_public"] == true,
          shared_registration_ip_nonpublic: evidence["shared_registration_ip_nonpublic"] == true,
          same_current_ip: evidence["same_current_ip"] == true,
          same_current_ip_public: evidence["same_current_ip_public"] == true,
          same_current_ip_nonpublic: evidence["same_current_ip_nonpublic"] == true,
          shared_exact_ip_count: evidence["shared_exact_ip_count"].to_i,
          shared_public_ip_count: evidence["shared_public_ip_count"].to_i,
          untrusted_public_ip_count: evidence["untrusted_public_ip_count"].to_i,
          shared_nonpublic_ip_count: evidence["shared_nonpublic_ip_count"].to_i,
          shared_history_ip_count: evidence["shared_history_ip_count"].to_i,
          shared_core_history_ip_count: evidence["shared_core_history_ip_count"].to_i,
          shared_auth_ip_count: evidence["shared_auth_ip_count"].to_i,
          core_auth_history_complete: evidence["core_auth_history_complete"] == true,
          exact_ip_population_complete: evidence["exact_ip_population_complete"] == true,
          trusted_shared_ip_count: evidence["trusted_shared_ip_count"].to_i,
          tor_shared_ip_count: evidence["tor_shared_ip_count"].to_i,
          hosting_shared_ip_count: evidence["hosting_shared_ip_count"].to_i,
          mobile_shared_ip_count: evidence["mobile_shared_ip_count"].to_i,
          local_blacklist_shared_ip_count: evidence["local_blacklist_shared_ip_count"].to_i,
          shared_ip_details: shared_ip_details,
          network_context_summary: NetworkContext.context_summary(shared_ip_details),
          shared_network_count: evidence["shared_network_count"].to_i,
          shared_networks: Array(evidence["shared_networks"]).map(&:to_s).first(AccountCorrelationService::MAX_SHARED_NETWORKS_IN_PAYLOAD),
          shared_independent_network_count: evidence["shared_independent_network_count"].to_i,
          shared_exact_ip_network_overlap_count: evidence["shared_exact_ip_network_overlap_count"].to_i,
          shared_independent_networks: Array(evidence["shared_independent_networks"]).map(&:to_s).first(AccountCorrelationService::MAX_SHARED_NETWORKS_IN_PAYLOAD),
          max_independent_shared_network_users: evidence["max_independent_shared_network_users"].to_i,
          shared_session_signature_count: evidence["shared_session_signature_count"].to_i,
          shared_session_client_signature_count: evidence["shared_session_client_signature_count"].to_i,
          repeated_shared_session_signature_count: evidence["repeated_shared_session_signature_count"].to_i,
          repeated_shared_session_client_signature_count: evidence["repeated_shared_session_client_signature_count"].to_i,
          max_shared_session_client_signature_users: nonnegative_integer_or_nil(evidence["max_shared_session_client_signature_users"]),
          session_client_signature_population_complete: evidence["session_client_signature_population_complete"] == true,
          client_signature_group_count: evidence["client_signature_group_count"].to_i,
          repeated_client_signature_group_count: evidence["repeated_client_signature_group_count"].to_i,
          client_signature_evidence_source_count: evidence["client_signature_evidence_source_count"].to_i.clamp(0, 2),
          max_client_signature_group_users: nonnegative_integer_or_nil(evidence["max_client_signature_group_users"]),
          client_signature_population_complete: evidence["client_signature_population_complete"] == true,
          client_signature_group_paired_observations: evidence["client_signature_group_paired_observations"].to_i,
          shared_session_signature_paired_observations: evidence["shared_session_signature_paired_observations"].to_i,
          shared_session_signature_span_days: evidence["shared_session_signature_span_days"].to_i,
          browser_continuity_count: evidence["browser_continuity_count"].to_i,
          max_browser_continuity_users: evidence["max_browser_continuity_users"].to_i,
          repeated_browser_continuity_count: evidence["repeated_browser_continuity_count"].to_i,
          browser_continuity_paired_observations: evidence["browser_continuity_paired_observations"].to_i,
          browser_continuity_span_days: evidence["browser_continuity_span_days"].to_i,
          browser_account_switch_count: evidence["browser_account_switch_count"].to_i,
          browser_account_switch_rapid_count: evidence["browser_account_switch_rapid_count"].to_i,
          browser_account_switch_rapid_days: evidence["browser_account_switch_rapid_days"].to_i,
          browser_account_switch_rapid_gap: evidence["browser_account_switch_rapid_gap"].to_i,
          browser_account_switch_closest_gap_seconds: nonnegative_integer_or_nil(evidence["browser_account_switch_closest_gap_seconds"]),
          browser_account_switch_within_1h_count: evidence["browser_account_switch_within_1h_count"].to_i,
          browser_account_switch_within_6h_count: evidence["browser_account_switch_within_6h_count"].to_i,
          browser_account_switch_within_24h_count: evidence["browser_account_switch_within_24h_count"].to_i,
          browser_account_switch_within_7d_count: evidence["browser_account_switch_within_7d_count"].to_i,
          browser_account_switch_history_complete: evidence["browser_account_switch_history_complete"] == true,
          browser_continuity_positive_only: evidence["browser_continuity_positive_only"] == true,
          registration_delta_minutes: evidence["registration_delta_minutes"].to_i,
          max_shared_network_users: evidence["max_shared_network_users"].to_i,
          max_shared_exact_ip_users: evidence["max_shared_exact_ip_users"].to_i,
          large_shared_network: evidence["large_shared_network"] == true,
          score_breakdown: serialize_score_breakdown(evidence["score_breakdown"]),
          temporal_evidence_version: evidence["temporal_evidence_version"].to_i,
          temporal_auth_history_complete: evidence["temporal_auth_history_complete"] == true,
          session_observation_history_complete: evidence["session_observation_history_complete"] == true,
          combined_session_login_history_complete: evidence["combined_session_login_history_complete"] == true,
          session_observation_evidence_horizon_days: evidence["session_observation_evidence_horizon_days"].to_i,
          temporal_ip_population_complete: evidence["temporal_ip_population_complete"] == true,
          temporal_population_window_basis: evidence["temporal_population_window_basis"] == "closest_pair_midpoint" ? "closest_pair_midpoint" : nil,
          timed_shared_ip_count: evidence["timed_shared_ip_count"].to_i,
          temporal_within_15m_count: evidence["temporal_within_15m_count"].to_i,
          temporal_within_1h_count: evidence["temporal_within_1h_count"].to_i,
          temporal_within_6h_count: evidence["temporal_within_6h_count"].to_i,
          temporal_within_24h_count: evidence["temporal_within_24h_count"].to_i,
          temporal_within_72h_count: evidence["temporal_within_72h_count"].to_i,
          temporal_within_7d_count: evidence["temporal_within_7d_count"].to_i,
          temporal_public_within_24h_count: evidence["temporal_public_within_24h_count"].to_i,
          temporal_public_within_7d_count: evidence["temporal_public_within_7d_count"].to_i,
          temporal_repeated_public_alignment: evidence["temporal_repeated_public_alignment"] == true,
          closest_shared_ip_gap_seconds: nonnegative_integer_or_nil(evidence["closest_shared_ip_gap_seconds"]),
          max_temporal_ip_users_24h: nonnegative_integer_or_nil(evidence["max_temporal_ip_users_24h"]),
          max_temporal_ip_users_7d: nonnegative_integer_or_nil(evidence["max_temporal_ip_users_7d"]),
          max_temporal_ip_users_30d: nonnegative_integer_or_nil(evidence["max_temporal_ip_users_30d"]),
          temporal_ip_details: serialize_temporal_ip_details(evidence["temporal_ip_details"]),
          temporal_ip_details_truncated: evidence["temporal_ip_details_truncated"] == true,
          temporal_score_effect: %w[none weighted_v3].include?(evidence["temporal_score_effect"]) ? evidence["temporal_score_effect"] : nil,
          auth_pattern_evidence_version: evidence["auth_pattern_evidence_version"].to_i,
          auth_pattern_history_complete: evidence["auth_pattern_history_complete"] == true,
          auth_proximity_closest_gap_seconds: nonnegative_integer_or_nil(evidence["auth_proximity_closest_gap_seconds"]),
          auth_proximity_within_5m_count: evidence["auth_proximity_within_5m_count"].to_i,
          auth_proximity_within_30m_count: evidence["auth_proximity_within_30m_count"].to_i,
          auth_proximity_within_1h_count: evidence["auth_proximity_within_1h_count"].to_i,
          auth_proximity_within_6h_count: evidence["auth_proximity_within_6h_count"].to_i,
          auth_proximity_within_24h_count: evidence["auth_proximity_within_24h_count"].to_i,
          auth_proximity_within_72h_count: evidence["auth_proximity_within_72h_count"].to_i,
          auth_proximity_within_7d_count: evidence["auth_proximity_within_7d_count"].to_i,
          auth_proximity_same_client_within_30m_count: evidence["auth_proximity_same_client_within_30m_count"].to_i,
          auth_proximity_public_ip_count: evidence["auth_proximity_public_ip_count"].to_i,
          auth_proximity_public_ip_within_24h_count: evidence["auth_proximity_public_ip_within_24h_count"].to_i,
          auth_proximity_public_ip_within_7d_count: evidence["auth_proximity_public_ip_within_7d_count"].to_i,
          auth_proximity_details: serialize_auth_proximity_details(evidence["auth_proximity_details"]),
          auth_proximity_details_truncated: evidence["auth_proximity_details_truncated"] == true,
          shared_auth_client_signature_count: evidence["shared_auth_client_signature_count"].to_i,
          repeated_shared_auth_client_signature_count: evidence["repeated_shared_auth_client_signature_count"].to_i,
          shared_auth_client_signature_paired_observations: evidence["shared_auth_client_signature_paired_observations"].to_i,
          max_shared_auth_client_signature_users: nonnegative_integer_or_nil(evidence["max_shared_auth_client_signature_users"]),
          auth_client_signature_population_complete: evidence["auth_client_signature_population_complete"] == true,
          public_ip_transition_match_count: evidence["public_ip_transition_match_count"].to_i,
          public_ip_transition_pattern_count: evidence["public_ip_transition_pattern_count"].to_i,
          public_ip_transition_closest_gap_seconds: nonnegative_integer_or_nil(evidence["public_ip_transition_closest_gap_seconds"]),
          aligned_public_ip_transition_1h_count: evidence["aligned_public_ip_transition_1h_count"].to_i,
          aligned_public_ip_transition_6h_count: evidence["aligned_public_ip_transition_6h_count"].to_i,
          aligned_public_ip_transition_24h_count: evidence["aligned_public_ip_transition_24h_count"].to_i,
          aligned_public_ip_transition_3d_count: evidence["aligned_public_ip_transition_3d_count"].to_i,
          aligned_public_ip_transition_7d_count: evidence["aligned_public_ip_transition_7d_count"].to_i,
          aligned_public_ip_transition_30d_count: evidence["aligned_public_ip_transition_30d_count"].to_i,
          aligned_public_ip_transition_90d_count: evidence["aligned_public_ip_transition_90d_count"].to_i,
          aligned_public_ip_transition_180d_count: evidence["aligned_public_ip_transition_180d_count"].to_i,
          public_ip_transition_beyond_180d_count: evidence["public_ip_transition_beyond_180d_count"].to_i,
          public_ip_transition_unaligned_count: evidence["public_ip_transition_unaligned_count"].to_i,
          public_ip_transition_population_complete: evidence["public_ip_transition_population_complete"] == true,
          max_public_ip_transition_users: nonnegative_integer_or_nil(evidence["max_public_ip_transition_users"]),
          max_public_ip_transition_users_24h: nonnegative_integer_or_nil(evidence["max_public_ip_transition_users_24h"]),
          max_public_ip_transition_users_7d: nonnegative_integer_or_nil(evidence["max_public_ip_transition_users_7d"]),
          public_ip_transition_details: serialize_public_ip_transition_details(evidence["public_ip_transition_details"]),
          public_ip_transition_details_truncated: evidence["public_ip_transition_details_truncated"] == true,
          auth_pattern_score_effect: %w[none weighted_v3].include?(evidence["auth_pattern_score_effect"]) ? evidence["auth_pattern_score_effect"] : nil,
          raw_user_agent_stored: false,
        },
      }
    end


    def serialize_correlation_review(review)
      {
        id: review.id,
        action: review.action,
        from_status: review.from_status,
        to_status: review.to_status,
        note: review.note,
        created_at: review.created_at&.iso8601,
        actor: review.actor_user && { id: review.actor_user.id, username: review.actor_user.username },
        primary_user: review.primary_user && { id: review.primary_user.id, username: review.primary_user.username },
      }
    end

    def serialize_correlation_user(user)
      return nil if user.blank?
      {
        id: user.id,
        username: user.username,
        created_at: user.created_at&.iso8601,
        last_seen_at: user.last_seen_at&.iso8601,
        active: user.active? == true,
        suspended: user.suspended? == true,
      }
    end

    def serialize_shared_ip_details(value)
      Array(value).first(AccountCorrelationService::MAX_SHARED_IPS_IN_PAYLOAD).filter_map do |raw|
        next unless raw.is_a?(Hash)
        ip = IpNormalizer.normalize(raw["ip_address"])
        next if ip.blank?

        maxmind = NetworkContext.maxmind_for_ip(ip, locale: I18n.locale)
        {
          ip_address: ip,
          privacy_matches: @privacy_matches&.fetch(ip, []) || [],
          sources_a: Array(raw["sources_a"]).map(&:to_s) & CoreIpEvidence::SOURCES,
          sources_b: Array(raw["sources_b"]).map(&:to_s) & CoreIpEvidence::SOURCES,
          user_count: raw["user_count"].to_i,
          public: raw["public"] == true,
          network_kind: raw["network_kind"],
          trusted: raw["trusted"] == true,
          tor: raw["tor"] == true,
          local_blacklist: raw["local_blacklist"] == true,
          usage_type: clean_optional(raw["usage_type"], 80),
          isp: clean_optional(raw["isp"], 160),
          hosting: raw["hosting"] == true,
          mobile: raw["mobile"] == true,
          network_context: {
            maxmind: serialize_maxmind_context(maxmind),
            score_effect: "none",
          },
        }
      end
    end

    def serialize_correlation_scan_poll(scan)
      return scan unless scan.is_a?(Hash)

      diagnostics = scan[:diagnostics] || scan["diagnostics"]
      return scan unless diagnostics.is_a?(Hash)

      # Polling happens while a potentially large scan is active. Keep this
      # endpoint intentionally lightweight: counters and coverage diagnostics
      # are useful live, while expensive/enriched shared-IP summaries are
      # loaded once from the normal correlations endpoint after completion.
      trimmed = diagnostics.except(:large_ip_group_summaries, "large_ip_group_summaries")
      scan.merge(diagnostics: trimmed)
    end

    def serialize_correlation_scan(scan)
      return scan unless scan.is_a?(Hash)

      diagnostics = scan[:diagnostics] || scan["diagnostics"]
      return scan unless diagnostics.is_a?(Hash)

      summaries = diagnostics[:large_ip_group_summaries] || diagnostics["large_ip_group_summaries"]
      enriched_summaries = Array(summaries).first(CoreIpEvidence::MAX_LARGE_GROUP_SUMMARIES).filter_map do |raw|
        next unless raw.is_a?(Hash)
        ip = IpNormalizer.normalize(raw["ip_address"] || raw[:ip_address])
        next if ip.blank?

        {
          ip_address: ip,
          user_count: (raw["user_count"] || raw[:user_count]).to_i,
          public: raw["public"] == true || raw[:public] == true,
          network_kind: raw["network_kind"] || raw[:network_kind],
          trusted: raw["trusted"] == true || raw[:trusted] == true,
          tor: raw["tor"] == true || raw[:tor] == true,
          hosting: raw["hosting"] == true || raw[:hosting] == true,
          mobile: raw["mobile"] == true || raw[:mobile] == true,
          local_blacklist: raw["local_blacklist"] == true || raw[:local_blacklist] == true,
          usage_type: clean_optional(raw["usage_type"] || raw[:usage_type], 80),
          isp: clean_optional(raw["isp"] || raw[:isp], 160),
          network_context: {
            maxmind: serialize_maxmind_context(NetworkContext.maxmind_for_ip(ip, locale: I18n.locale)),
            score_effect: "none",
          },
        }
      end

      scan.merge(diagnostics: diagnostics.merge(large_ip_group_summaries: enriched_summaries))
    end

    def serialize_network_context(context)
      return nil unless context.is_a?(Hash)

      {
        ip_address: IpNormalizer.normalize(context[:ip_address] || context["ip_address"]),
        public: context[:public] == true || context["public"] == true,
        trusted: context[:trusted] == true || context["trusted"] == true,
        tor: context[:tor] == true || context["tor"] == true,
        local_blacklist: context[:local_blacklist] == true || context["local_blacklist"] == true,
        hosting: context[:hosting] == true || context["hosting"] == true,
        mobile: context[:mobile] == true || context["mobile"] == true,
        usage_type: clean_optional(context[:usage_type] || context["usage_type"], 120),
        isp: clean_optional(context[:isp] || context["isp"], 160),
        provider_country_code: clean_optional(context[:provider_country_code] || context["provider_country_code"], 2),
        maxmind_country_code: clean_optional(context[:maxmind_country_code] || context["maxmind_country_code"], 2),
        country_mismatch: context[:country_mismatch] == true || context["country_mismatch"] == true,
        maxmind: serialize_maxmind_context(context[:maxmind] || context["maxmind"]),
        sources: Array(context[:sources] || context["sources"]).map(&:to_s).first(8),
      }.compact
    end

    def serialize_maxmind_context(value)
      return {} unless value.is_a?(Hash)

      {
        source: value[:source] || value["source"],
        asn: positive_integer_value(value[:asn] || value["asn"]),
        organization: clean_optional(value[:organization] || value["organization"], 160),
        country: clean_optional(value[:country] || value["country"], 160),
        country_code: clean_optional(value[:country_code] || value["country_code"], 2),
        region: clean_optional(value[:region] || value["region"], 160),
        city: clean_optional(value[:city] || value["city"], 160),
        location: clean_optional(value[:location] || value["location"], 240),
        location_is_approximate: value[:location_is_approximate] == true || value["location_is_approximate"] == true,
      }.compact
    end

    def serialize_score_breakdown(value)
      Array(value).first(20).filter_map do |raw|
        next unless raw.is_a?(Hash)
        key = raw["key"].to_s
        next unless key.match?(/\A[a-z0-9_]{1,40}\z/)
        { key: key, points: raw["points"].to_i, count: raw["count"].to_i }
      end
    end

    def serialize_temporal_ip_details(value)
      Array(value).first(TemporalCorrelationEvidence::MAX_DETAILS).filter_map do |raw|
        next unless raw.is_a?(Hash)
        ip = IpNormalizer.normalize(raw["ip_address"])
        next if ip.blank?

        {
          ip_address: ip,
          public: raw["public"] == true,
          closest_gap_seconds: nonnegative_integer_or_nil(raw["closest_gap_seconds"]),
          observations_a: raw["observations_a"].to_i.clamp(0, 1_000_000),
          observations_b: raw["observations_b"].to_i.clamp(0, 1_000_000),
          temporal_population_complete: raw["temporal_population_complete"] == true,
          temporal_population_users_24h: nonnegative_integer_or_nil(raw["temporal_population_users_24h"]),
          temporal_population_users_7d: nonnegative_integer_or_nil(raw["temporal_population_users_7d"]),
          temporal_population_users_30d: nonnegative_integer_or_nil(raw["temporal_population_users_30d"]),
        }
      end
    end

    def serialize_auth_proximity_details(value)
      Array(value).first(TemporalCorrelationEvidence::MAX_AUTH_PROXIMITY_DETAILS).filter_map do |raw|
        next unless raw.is_a?(Hash)
        ip = IpNormalizer.normalize(raw["ip_address"])
        next if ip.blank?

        {
          ip_address: ip,
          public: raw["public"] == true,
          closest_gap_seconds: nonnegative_integer_or_nil(raw["closest_gap_seconds"]),
          within_5m_count: raw["within_5m_count"].to_i.clamp(0, 100_000),
          within_30m_count: raw["within_30m_count"].to_i.clamp(0, 100_000),
          within_1h_count: raw["within_1h_count"].to_i.clamp(0, 100_000),
          within_6h_count: raw["within_6h_count"].to_i.clamp(0, 100_000),
          within_24h_count: raw["within_24h_count"].to_i.clamp(0, 100_000),
          within_72h_count: raw["within_72h_count"].to_i.clamp(0, 100_000),
          within_7d_count: raw["within_7d_count"].to_i.clamp(0, 100_000),
          same_client_within_30m_count: raw["same_client_within_30m_count"].to_i.clamp(0, 100_000),
        }
      end
    end

    def serialize_public_ip_transition_details(value)
      Array(value).first(TemporalCorrelationEvidence::MAX_TRANSITION_DETAILS).filter_map do |raw|
        next unless raw.is_a?(Hash)
        from_ip = IpNormalizer.normalize_public(raw["from_ip"])
        to_ip = IpNormalizer.normalize_public(raw["to_ip"])
        next if from_ip.blank? || to_ip.blank? || from_ip == to_ip

        {
          from_ip: from_ip,
          to_ip: to_ip,
          closest_transition_gap_seconds: nonnegative_integer_or_nil(raw["closest_transition_gap_seconds"]),
          transition_population_complete: raw["transition_population_complete"] == true,
          transition_user_count: nonnegative_integer_or_nil(raw["transition_user_count"]),
          transition_user_count_24h: nonnegative_integer_or_nil(raw["transition_user_count_24h"]),
          transition_user_count_7d: nonnegative_integer_or_nil(raw["transition_user_count_7d"]),
        }
      end
    end

    def nonnegative_integer_or_nil(value)
      number = Integer(value, exception: false)
      number && number >= 0 ? number : nil
    end

    def serialize_trusted_network(item)
      {
        id: item.id,
        network: item.network.to_s,
        label: item.label,
        reason: item.reason,
        scope: item.scope,
        expires_at: item.expires_at&.iso8601,
        created_at: item.created_at&.iso8601,
        active: item.expires_at.blank? || item.expires_at > Time.zone.now,
        created_by: item.created_by && { id: item.created_by.id, username: item.created_by.username },
      }
    end

    def recent_users_for(ip)
      key = IpNormalizer.familiarity_network(ip)
      return [] if key.blank?
      UserNetwork.includes(:user).where(network_key: key).order(last_seen_at: :desc).limit(20).filter_map do |row|
        next unless row.user
        { id: row.user.id, username: row.user.username, last_seen_at: row.last_seen_at&.iso8601 }
      end
    end
  end
end
