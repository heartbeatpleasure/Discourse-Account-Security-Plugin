# frozen_string_literal: true

module ::AccountSecurity
  # Read-only projection for two staff serializers. Never return the restricted
  # account, suspension details, evidence, scores or review notes.
  module EvasionHint
    module_function

    MAX_PAIRS = 5

    def allowed?(actor)
      actor && actor.staff? && actor.active && !IdentityEvidence.impersonating?(actor) &&
        EvasionDetection.enabled? && SiteSetting.account_security_evasion_hints_enabled &&
        SiteSetting.account_security_session_observation_enabled &&
        (actor.admin? || (actor.moderator? && SiteSetting.account_security_evasion_moderator_hints_enabled))
    rescue StandardError => e
      Rails.logger.warn("[account_security] staff hint permission failed class=#{e.class}")
      false
    end

    def for_staff(actor, object, approval:)
      return unless allowed?(actor)
      return if approval && !object.signup_approval?
      target = approval ? object.target : object
      return unless target && target.id.positive? && target.id != actor.id && !target.staff? && !target.staged?
      now = Time.zone.now
      return if target.suspended_till && target.suspended_till > now
      return if approval && target.approved?

      # Only evaluate direct, unresolved matches. Filter before loading full
      # evidence and do not infer scope from a template or a closed duplicate.
      early = !target.approved? && SiteSetting.account_security_evasion_signup_network_hints
      pairs = candidates(target.id, now, early)
      return if pairs.empty? || pairs.size > MAX_PAIRS
      sources = SuspensionRegistry.active.where(id: pairs.map(&:restricted_id)).index_by(&:id)
      scopes = SuspensionRegistry.describe(sources.values).index_by { |row| row[:id] }
      fallback = nil
      pairs.each do |pair|
        source = sources[pair.restricted_id]
        scope = scopes[pair.restricted_id]
        next unless EvasionDetection.valid?(source, target, now) && scope && !scope[:stale] &&
          scope[:effective] == "all_restricted"
        next unless pair.evidence.is_a?(Hash)
        if browser_match?(pair, source, target, now)
          return projection(actor, "corroborated", pair.id)
        end
        if early && !fallback && registration_match?(pair, source, target, now)
          fallback = projection(actor, "network", pair.id)
        end
      end
      fallback
    rescue StandardError => e
      # A missing optional hint must never prevent manual approval.
      Rails.logger.warn("[account_security] staff hint unavailable class=#{e.class}")
      nil
    end

    def projection(actor, kind, id)
      actor.admin? ? { kind: kind, pair_id: id } : { kind: kind }
    end

    def candidates(id, now, early)
      return [] unless early || SiteSetting.account_security_browser_continuity_enabled
      table = EvasionDetection::PAIRS
      query = EvasionDetection.relations(now)
        .where("candidate.id = ? AND (#{table}.user_a_id = ? OR #{table}.user_b_id = ?)", id, id, id)
        .where(status: %w[open monitor])
        .where("er.decision IS NULL OR er.decision <> 'dismissed'")
        .where(<<~SQL)
          (SELECT sr.decision FROM account_security_scope_reviews sr
           WHERE sr.user_id = restricted_account.id ORDER BY sr.id DESC LIMIT 1) = 'all_restricted'
        SQL
      query = query.where(confidence: "very_strong") unless early
      query.select("#{table}.*, restricted_account.id AS restricted_id")
        .order(score: :desc, id: :desc).limit(MAX_PAIRS + 1).to_a
    end

    def browser_match?(pair, source, target, now)
      return false unless SiteSetting.account_security_browser_continuity_enabled &&
        pair.confidence == "very_strong" && pair.evidence["max_browser_continuity_users"] == 2 &&
        pair.evidence["browser_continuity_count"].to_i.positive?
      # A recent, real sample must still exist. A stored score alone cannot
      # revive an excluded observation or a historical account switch.
      sample = SessionObservation.for_correlation.where(user_id: target.id)
        .where("observed_at > ?", source.suspended_at)
        .where(observed_at: [target.created_at, 30.days.ago].max..now)
        .order(observed_at: :desc, id: :desc).first
      return false unless sample && sample.browser_token_hash.present? && pair.last_seen_at >= sample.observed_at
      EvasionNotifier.corroborated?(source, target, sample, now)
    end

    # Optional, neutral referral before first login. Do not equate an IP
    # address with identity, even when it appears on exactly two accounts.
    def registration_match?(pair, source, target, now)
      return false unless target.created_at > source.suspended_at &&
        pair.evidence["exact_ip_population_complete"] == true
      ip = IpNormalizer.normalize_public(target.registration_ip_address.to_s)
      return false unless ip
      side = pair.user_a_id == target.id ? "sources_a" : "sources_b"
      match = Array(pair.evidence["shared_ip_details"]).any? do |d|
        d.is_a?(Hash) && d["ip_address"] == ip && d["public"] == true && d["user_count"] == 2 &&
          Array(d[side]).include?("registration") && d["network_kind"].blank? &&
          !d["trusted"] && !d["tor"] && !d["hosting"] && !d["mobile"]
      end
      return false unless match
      samples = SessionObservation.for_correlation.where(observed_at: SessionObservationRecorder.retention_cutoff..now)
      prior = samples.where(user_id: source.id, ip_address: ip).where("observed_at < ?", source.suspended_at)
      first, last = prior.pick(Arel.sql("MIN(observed_at)"), Arel.sql("MAX(observed_at)"))
      return false unless first && last && last - first >= 24.hours && target.created_at - last <= 30.days
      return false unless CoreIpEvidence.candidate_user_ids_for_ip(
        ip, current_user_id: target.id, max_group_users: 2,
      ) == [source.id]
      EvasionNotifier.clear_network?(ip)
    end
  end
end
