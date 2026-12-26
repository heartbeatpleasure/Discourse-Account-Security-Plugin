# frozen_string_literal: true

module ::AccountSecurity
  module EvasionNotifier
    module_function

    def enabled?
      EvasionDetection.enabled? && SiteSetting.account_security_staff_notifications_enabled &&
        SiteSetting.account_security_evasion_notifications_enabled &&
        SiteSetting.account_security_session_observation_enabled &&
        SiteSetting.account_security_browser_continuity_enabled
    end

    # Resolve explicitly configured groups to individual current administrators.
    # A later group join must never grant access to past messages.
    def recipients
      raw = SiteSetting.account_security_evasion_admin_groups.to_s
      ids = raw.split(/[|,]/, -1).map { |s| Integer(s.strip, 10, exception: false) }.uniq
      return [] if ids.empty? || !ids.all? { |id| id&.positive? }
      groups = Group.where(id: ids).to_a
      return [] unless groups.length == ids.length
      return [] if groups.any? { |g| g.public_admission || (g.automatic && g.id != Group::AUTO_GROUPS[:admins]) }
      members = GroupUser.where(group_id: ids).pluck(:group_id, :user_id)
      return [] unless (ids - members.map(&:first)).empty?
      people = members.map(&:last).uniq.select(&:positive?)
      return [] if people.empty?
      names = AccountSecurity.eligible_correlation_users.where(id: people, admin: true, active: true)
        .where("suspended_till IS NULL OR suspended_till <= ?", Time.zone.now).pluck(:username)
      names.length == people.length ? names : []
    end

    def ready?
      return false unless enabled? && recipients.any?
      feeds = NetworkIntelligence.sources
      current_lists?(feeds, "vpn4") || current_lists?(feeds, "vpn6")
    end

    def current_lists?(feeds, vpn)
      healthy = feeds.filter_map { |f| f[:key] if f[:status] == "healthy" }
      ([vpn, "relay", "tor"] - healthy).empty?
    end

    def enqueue(sample)
      return unless sample && enabled? && sample.browser_token_hash.present?
      Jobs.enqueue(:account_security_check_evasion, observation_id: sample.id)
    rescue StandardError => e
      Rails.logger.warn("[account_security] evasion enqueue failed class=#{e.class}")
    end

    def check!(observation_id)
      return unless enabled?
      sample = SessionObservation.for_correlation.find_by(id: observation_id)
      return unless sample && sample.browser_token_hash.present? && sample.observed_at >= 1.hour.ago
      # Never fan a common browser out to dozens of possible suspensions.
      peers = SessionObservation.for_correlation.where(browser_token_hash: sample.browser_token_hash)
        .where("observed_at >= ?", SessionObservationRecorder.retention_cutoff).distinct.limit(3).pluck(:user_id)
      return unless peers.size == 2 && peers.include?(sample.user_id)
      pair = AccountCorrelation.find_by(user_a_id: peers.min, user_b_id: peers.max, confidence: "very_strong")
      return unless pair && pair.last_seen_at >= sample.observed_at
      EvasionDetection.with_current(pair.id) do |current, source, target, scope, review, now|
        next unless eligible?(current, source, target, scope, review, sample, now)
        next unless corroborated?(source, target, sample, now)
        next unless enabled? && source.suspended_till > Time.zone.now
        names = recipients
        next if names.empty?
        review.update!(notified_at: now)
        I18n.with_locale(SiteSetting.default_locale.presence || I18n.default_locale) do
          PostCreator.create!(
            Discourse.system_user,
            title: I18n.t("account_security.evasion_notice.title", id: current.id),
            raw: I18n.t("account_security.evasion_notice.body",
                        url: "#{Discourse.base_url}/admin/plugins/account-security-correlations?pair_id=#{current.id}"),
            archetype: Archetype.private_message,
            target_usernames: names.join(","),
          )
        end
      end
    end

    def eligible?(pair, source, target, scope, review, sample, now)
      target.id == sample.user_id && target.active && target.created_at > source.suspended_at &&
        scope[:effective] == "all_restricted" && !scope[:stale] &&
        %w[open monitor].include?(pair.status) && pair.confidence == "very_strong" &&
        review.decision != "dismissed" && !review.notified_at &&
        sample.observed_at.between?(target.created_at, now) && sample.observed_at >= now - 1.hour &&
        pair.last_seen_at >= sample.observed_at && pair.evidence.is_a?(Hash) &&
        pair.evidence["last_source"] == "session_observation" &&
        pair.evidence["max_browser_continuity_users"] == 2 &&
        pair.evidence["browser_continuity_count"].to_i.positive?
    end

    def corroborated?(source, target, sample, now)
      token = sample.browser_token_hash
      ip = IpNormalizer.normalize_public(sample.ip_address.to_s)
      return false unless ip && token.present?
      samples = SessionObservation.for_correlation.where(observed_at: SessionObservationRecorder.retention_cutoff..now)
      return false unless samples.exists?(id: sample.id)
      return false if samples.where(ip_address: ip).where.not(user_id: [source.id, target.id]).exists?
      return false if samples.where(browser_token_hash: token).where.not(user_id: [source.id, target.id]).exists?
      return false if BrowserContinuity.where(token_hash: token).where.not(user_id: [source.id, target.id]).exists?
      prior = samples.where(user_id: source.id, browser_token_hash: token, ip_address: ip)
        .where("observed_at < ?", source.suspended_at)
      first, last = prior.pick(Arel.sql("MIN(observed_at)"), Arel.sql("MAX(observed_at)"))
      return false unless first && last && last - first >= 24.hours
      # Include other registrations, login history and active tokens. A
      # missing or inconclusive result must not produce a high-confidence alert.
      return false unless CoreIpEvidence.candidate_user_ids_for_ip(
        ip, current_user_id: target.id, max_group_users: 2,
      ) == [source.id]
      clear_network?(ip)
    end

    def clear_network?(ip)
      context = CoreIpEvidence.context_for(ip)
      return false unless context[:public] && !context[:trusted] && context[:network_kind].blank? &&
        !context[:tor] && !context[:hosting] && !context[:mobile]
      feeds = NetworkIntelligence.sources
      vpn = ip.include?(":") ? "vpn6" : "vpn4"
      return false unless current_lists?(feeds, vpn)
      labels = NetworkIntelligence.lookup([ip], feeds: feeds)
      # A failed lookup also returns an empty result but downgrades source status.
      current_lists?(feeds, vpn) && labels.empty?
    end
  end
end
