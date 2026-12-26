# frozen_string_literal: true

require "digest"

module ::AccountSecurity
  # Read existing pairs in one direction only. No expansion through groups,
  # no writes on GET, no inference from the wording of a suspension.
  module EvasionDetection
    module_function

    PAGE_SIZE = 25
    PAIRS = "account_security_account_correlations"
    SAMPLES = "account_security_session_observations"
    JOIN = <<~SQL.freeze
      JOIN users restricted_account ON restricted_account.id IN (#{PAIRS}.user_a_id, #{PAIRS}.user_b_id)
      JOIN users candidate ON candidate.id = CASE WHEN restricted_account.id = #{PAIRS}.user_a_id
        THEN #{PAIRS}.user_b_id ELSE #{PAIRS}.user_a_id END
      LEFT JOIN account_security_evasion_reviews er ON er.correlation_id = #{PAIRS}.id
        AND er.restricted_id = restricted_account.id AND er.started_at = restricted_account.suspended_at
        AND er.ends_at = restricted_account.suspended_till
    SQL

    def enabled?
      SiteSetting.account_security_enabled && SiteSetting.account_security_account_correlation_enabled &&
        SiteSetting.account_security_evasion_enabled
    end

    def relations(now)
      eligible = AccountSecurity.eligible_correlation_users.where(admin: false, moderator: false).select(:id)
      scope = AccountCorrelation.joins(JOIN)
        .where("restricted_account.suspended_at <= ? AND restricted_account.suspended_till > ?", now, now)
        .where("candidate.suspended_till IS NULL OR candidate.suspended_till <= ?", now)
        .where("restricted_account.id IN (?) AND candidate.id IN (?)", eligible, eligible)
        .where("candidate.created_at <= ?", now)
      newer = "candidate.created_at > restricted_account.suspended_at"
      return scope.where(newer) unless SiteSetting.account_security_session_observation_enabled
      observations = SessionObservation.for_correlation
        .where("#{SAMPLES}.user_id = candidate.id AND observed_at > restricted_account.suspended_at")
        .where(observed_at: SessionObservationRecorder.retention_cutoff..now).select("1")
      scope.where("#{newer} OR EXISTS (#{observations.to_sql})")
    end

    def page(params)
      now = Time.zone.now
      filter = params[:filter].to_s
      query = relations(now)
      if filter != "all"
        query = query.where(status: %w[open monitor]).where("er.decision IS NULL OR er.decision <> 'dismissed'")
      end
      query = query.where("candidate.created_at > restricted_account.suspended_at") if filter == "new"
      query = query.where("candidate.created_at <= restricted_account.suspended_at") if filter == "existing"
      query = query.where(confidence: %w[strong very_strong]) if filter == "strong"
      query = query.where("er.decision = 'monitor'") if filter == "monitor"
      if params[:q].present?
        term = ActiveRecord::Base.sanitize_sql_like(params[:q].to_s.first(100).strip.downcase)
        query = query.where("LOWER(candidate.username) LIKE :q OR LOWER(restricted_account.username) LIKE :q", q: "%#{term}%")
      end
      before = Integer(params[:before_id], exception: false)
      query = query.where("#{PAIRS}.id < ?", before) if before&.positive?
      batch = query.select("#{PAIRS}.*, restricted_account.id AS restricted_id")
        .preload(:user_a, :user_b).reorder(id: :desc).limit(PAGE_SIZE + 1).to_a
      pairs = batch.first(PAGE_SIZE)
      people = pairs.flat_map { |p| [p.user_a, p.user_b] }.compact.index_by(&:id)
      scopes = SuspensionRegistry.describe(people.values_at(*pairs.map(&:restricted_id).uniq).compact).index_by { |r| r[:id] }
      reviews = EvasionReview.where(correlation_id: pairs.map(&:id)).where("ends_at > ?", now).index_by do |r|
        [r.correlation_id, r.restricted_id, r.started_at, r.ends_at]
      end
      history = sample_index(people.keys, now)
      items = pairs.filter_map do |pair|
        source, target = [pair.user_a, pair.user_b].compact.partition { |u| u.id == pair.restricted_id }.map(&:first)
        next unless valid?(source, target, now)
        scope = scopes[source.id]
        next unless scope
        review = reviews[[pair.id, source.id, source.suspended_at, source.suspended_till]]
        row = describe(pair, source, target, scope, review, now, history)
        next if row[:invalid] || (row[:suppressed] && filter != "all")
        row
      end
      { enabled: true, items: items, next_id: batch.size > PAGE_SIZE ? pairs.last.id : nil,
        sessions: SiteSetting.account_security_session_observation_enabled,
        alerts: EvasionNotifier.ready?, skipped: pairs.size - items.size }
    end

    def valid?(source, target, now)
      source && target && !source.staff? && !target.staff? && source.suspended_at &&
        source.suspended_at <= now && source.suspended_till && source.suspended_till > now &&
        (!target.suspended_till || target.suspended_till <= now)
    end

    def suppressed?(scope, target_id)
      %w[account_only excluded].include?(scope[:effective]) ||
        (%w[primary_permitted primary_active].include?(scope[:effective]) && scope[:primary_id] == target_id)
    end

    # A browser must occur on opposite sides of the actual suspension time.
    # Samples from a scan, login aggregates and last_seen_at cannot substitute.
    def sample_index(ids, now)
      return {} if ids.empty? || !SiteSetting.account_security_session_observation_enabled
      rows = SessionObservation.for_correlation
        .where(user_id: ids, observed_at: SessionObservationRecorder.retention_cutoff..now)
        .order(observed_at: :desc, id: :desc).limit(5001).pluck(:user_id, :observed_at, :browser_token_hash)
      # A very busy page falls back to indexed per-pair lookups. Never treat
      # truncated results as the complete session history.
      rows.group_by(&:first) if rows.length <= 5000
    end

    def indexed_timeline(source, target, history)
      after = Array(history[target.id]).take_while { |_, at, _| at > source.suspended_at }
      return {} if after.empty?
      result = { last_activity: after.first[1] }
      return result unless SiteSetting.account_security_browser_continuity_enabled
      before = {}
      Array(history[source.id]).each do |_, at, token|
        before[token] ||= at if token.present? && at < source.suspended_at
      end
      after.each do |_, at, token|
        return result.merge(browser_before: before[token], browser_after: at) if before[token]
      end
      result
    end

    def timeline(source, target, now)
      return {} unless SiteSetting.account_security_session_observation_enabled
      cutoff = SessionObservationRecorder.retention_cutoff
      recent = SessionObservation.for_correlation.where(observed_at: cutoff..now)
      after = recent.where(user_id: target.id).where("observed_at > ?", source.suspended_at)
      latest = after.maximum(:observed_at)
      return {} unless latest
      result = { last_activity: latest }
      return result unless SiteSetting.account_security_browser_continuity_enabled
      earlier = recent.where(user_id: source.id).where("observed_at < ?", source.suspended_at)
      match = after.where(browser_token_hash: earlier.where.not(browser_token_hash: nil).select(:browser_token_hash))
        .order(observed_at: :desc, id: :desc).first
      return result unless match
      samples = earlier.where(browser_token_hash: match.browser_token_hash)
      result.merge(browser_before: samples.maximum(:observed_at), browser_after: match.observed_at)
    end

    def describe(pair, source, target, scope, review, now, history = nil)
      times = history ? indexed_timeline(source, target, history) : timeline(source, target, now)
      fresh = target.created_at > source.suspended_at
      return { suppressed: true, invalid: true } unless fresh || times[:last_activity]
      suppressed = suppressed?(scope, target.id) || !%w[open monitor].include?(pair.status)
      decision = review&.decision || "open"
      revision = [pair.id, pair.updated_at.iso8601(6), scope[:fingerprint], scope[:revision],
                  review&.id, review&.lock_version, times.values.map { |t| t.iso8601(6) }]
      {
        id: pair.id, source: source.username, target: target.username, created: target.created_at,
        start: source.suspended_at, finish: source.suspended_till, fresh: fresh, scope: scope[:effective],
        suppressed: suppressed, pair_status: pair.status, confidence: pair.confidence, score: pair.score,
        decision: decision, note: review&.note, notified: review&.notified_at,
        revision: Digest::SHA256.hexdigest(revision.to_json),
      }.merge(times)
    end

    # Same lock order as the correlation writer. Each new suspension period
    # gets its own review, independently of the duplicate review.
    def with_current(pair_id)
      AccountCorrelation.transaction do
        original = AccountCorrelation.find_by(id: pair_id)
        next unless original
        users = AccountSecurity.eligible_correlation_users.where(id: [original.user_a_id, original.user_b_id])
          .order(:id).lock.to_a
        next unless users.size == 2
        pair = AccountCorrelation.lock.find_by(id: pair_id)
        next unless pair && [pair.user_a_id, pair.user_b_id] == users.map(&:id)
        now = Time.zone.now
        source, target = users.partition { |u| u.suspended_till && u.suspended_till > now }.map(&:first)
        next unless valid?(source, target, now)
        scope = SuspensionRegistry.describe([source]).first
        review = EvasionReview.find_or_initialize_by(correlation_id: pair.id, restricted_id: source.id,
          started_at: source.suspended_at, ends_at: source.suspended_till)
        yield pair, source, target, scope, review, now
      end
    end

    def review!(actor, params)
      note = SafeText.plain(params[:note], max_chars: 501).to_s
      decision = params[:decision].to_s
      raise Discourse::InvalidParameters.new(:decision) unless EvasionReview::DECISIONS.include?(decision) && note.length.between?(1, 500)
      saved = with_current(Integer(params[:pair_id], exception: false)) do |pair, source, target, scope, review, now|
        row = describe(pair, source, target, scope, review.persisted? ? review : nil, now)
        next if row[:suppressed] || row[:revision] != params[:revision]
        review.update!(decision: decision, actor_id: actor.id, note: note)
        StaffAudit.log!(actor: actor, action: "evasion_reviewed", details: { correlation_id: pair.id, status: decision })
        true
      end
      raise Discourse::InvalidParameters.new(:revision) unless saved
    end
  end
end
