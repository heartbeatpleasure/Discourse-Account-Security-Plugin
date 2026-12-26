# frozen_string_literal: true

# name: Discourse-Account-Security-Plugin
# about: Adds provider-neutral account security intelligence and abuse-risk monitoring to Discourse.
# version: 0.38.0
# authors: Chris

add_admin_route "admin.account_security.title", "accountSecurity"
enabled_site_setting :account_security_enabled
register_asset "stylesheets/common/account-security-staff-hint.scss"

module ::AccountSecurity
  PLUGIN_NAME = "Discourse-Account-Security-Plugin"
  PLUGIN_VERSION = "0.38.0"
  STORE_NAMESPACE = "account_security"

  def self.anonymized_user?(user)
    user.present? && user.email.to_s.downcase.end_with?(::UserAnonymizer::EMAIL_SUFFIX.downcase)
  rescue StandardError => e
    # Skip optional evidence if eligibility cannot be established.
    Rails.logger.warn("[account_security] user eligibility unavailable class=#{e.class}")
    true
  end

  # Central eligibility scope for correlation discovery/recalculation. Discourse
  # keeps anonymized users as User rows, so human_users alone is insufficient.
  def self.eligible_correlation_users
    anonymized_ids =
      UserEmail
        .where(primary: true)
        .where("normalized_email LIKE ?", "%#{::UserAnonymizer::EMAIL_SUFFIX}")
        .select(:user_id)

    User.human_users.where(staged: false).where("users.id > 0").where.not(id: anonymized_ids)
  end
end

after_initialize do
  begin
    Rails.application.config.filter_parameters |= [
      :account_security_abuseipdb_api_key,
      :account_security_ip,
      :account_security_network,
    ]
  rescue StandardError
    # Do not make plugin boot depend on filter-parameter availability.
  end

  %w[
    app/models/account_security/ip_intelligence.rb
    app/models/account_security/risk_event.rb
    app/models/account_security/risk_event_audit.rb
    app/models/account_security/user_network.rb
    app/models/account_security/network_classification.rb
    app/models/account_security/trusted_network.rb
    app/models/account_security/provider_usage.rb
    app/models/account_security/feed_entry.rb
    app/models/account_security/feed_snapshot.rb
    app/models/account_security/privacy_range.rb
    app/models/account_security/provider_report.rb
    app/models/account_security/daily_stat.rb
    app/models/account_security/temporary_ip_block.rb
    app/models/account_security/notification_suppression.rb
    app/models/account_security/session_signature.rb
    app/models/account_security/browser_continuity.rb
    app/models/account_security/evasion_review.rb
    app/models/account_security/scope_review.rb
    app/models/account_security/evidence_exclusion.rb
    app/models/account_security/session_observation.rb
    app/models/account_security/account_correlation.rb
    app/models/account_security/correlation_review.rb
    app/controllers/account_security/admin_controller.rb
    app/controllers/account_security/session_observations_controller.rb
  ].each { |path| require_dependency File.expand_path(path, __dir__) }

  %w[
    lib/account_security/safe_text.rb
    lib/account_security/ip_normalizer.rb
    lib/account_security/risk_policy.rb
    lib/account_security/cache_policy.rb
    lib/account_security/statistics.rb
    lib/account_security/circuit_breaker.rb
    lib/account_security/quota_manager.rb
    lib/account_security/providers/abuse_ip_db.rb
    lib/account_security/feeds/tor_exit_list.rb
    lib/account_security/feeds/abuse_ip_db_blacklist.rb
    lib/account_security/network_familiarity.rb
    lib/account_security/session_signature_recorder.rb
    lib/account_security/identity_evidence.rb
    lib/account_security/impersonation_audit.rb
    lib/account_security/evasion_detection.rb
    lib/account_security/evasion_notifier.rb
    lib/account_security/evasion_hint.rb
    lib/account_security/suspension_registry.rb
    lib/account_security/evidence_review.rb
    lib/account_security/network_intelligence.rb
    lib/account_security/feeds/privacy_networks.rb
    lib/account_security/browser_continuity_recorder.rb
    lib/account_security/network_context.rb
    lib/account_security/core_ip_evidence.rb
    lib/account_security/temporal_correlation_evidence.rb
    lib/account_security/scoring_calibration.rb
    lib/account_security/account_correlation_policy.rb
    lib/account_security/network_preview.rb
    lib/account_security/correlation_reassessment.rb
    lib/account_security/account_correlation_service.rb
    lib/account_security/session_observation_recorder.rb
    lib/account_security/correlation_investigation_service.rb
    lib/account_security/correlation_policy_actions.rb
    lib/account_security/account_correlation_scan_context.rb
    lib/account_security/account_correlation_scanner.rb
    lib/account_security/account_group_builder.rb
    lib/account_security/shared_ip_group_builder.rb
    lib/account_security/account_correlation_scheduler.rb
    lib/account_security/authentication_abuse_tracker.rb
    lib/account_security/authentication_tracking_hooks.rb
    lib/account_security/staff_audit.rb
    lib/account_security/event_intelligence_snapshot.rb
    lib/account_security/risk_event_audit_trail.rb
    lib/account_security/user_note_writer.rb
    lib/account_security/temporary_ip_block_manager.rb
    lib/account_security/notification_suppression_manager.rb
    lib/account_security/incident_notifier.rb
    lib/account_security/correlation_incident_notifier.rb
    lib/account_security/event_recorder.rb
    lib/account_security/assessment_service.rb
    lib/account_security/health.rb
    lib/account_security/abuse_reporter.rb
    app/jobs/regular/account_security_check_ip.rb
    app/jobs/regular/account_security_process_auth_abuse_cluster.rb
    app/jobs/regular/account_security_rebuild_correlations.rb
    app/jobs/regular/account_security_record_browser_continuity.rb
    app/jobs/regular/account_security_check_evasion.rb
    app/jobs/regular/account_security_record_session_observation.rb
    app/jobs/scheduled/account_security_auto_correlation_scan.rb
    app/jobs/scheduled/account_security_sync_tor_exit_list.rb
    app/jobs/scheduled/account_security_sync_abuseipdb_blacklist.rb
    app/jobs/scheduled/account_security_expire_temporary_ip_blocks.rb
    app/jobs/scheduled/account_security_sync_privacy_networks.rb
    app/jobs/scheduled/account_security_cleanup.rb
    app/services/problem_check/account_security_operational_health.rb
  ].each { |path| require_relative path }

  # Only staff surfaces receive a hint. Never attach it to the common
  # UserSerializer, public profiles, cards, directory or the current user.
  %i[admin_detailed_user reviewable_user].each do |surface|
    add_to_serializer(
      surface,
      :account_security_evasion_hint,
      include_condition: -> {
        scope.respond_to?(:user) && ::AccountSecurity::EvasionHint.allowed?(scope.user)
      },
    ) do
      # An explicit null clears earlier hints in reused staff-side models.
      ::AccountSecurity::EvasionHint.for_staff(scope.user, object, approval: surface == :reviewable_user)
    end
  end

  register_problem_check ProblemCheck::AccountSecurityOperationalHealth

  require_dependency "screened_ip_address"
  require_dependency "user_anonymizer"
  unless ScreenedIpAddress.singleton_class < ::AccountSecurity::ScreenedIpAddressRollupProtection
    ScreenedIpAddress.singleton_class.prepend(::AccountSecurity::ScreenedIpAddressRollupProtection)
  end

  require_dependency "session_controller"
  require_dependency "users_controller"
  require_dependency "user_ip_address_history"
  require_dependency "user_auth_token_log"
  SessionController.prepend(::AccountSecurity::SessionControllerTracking) unless SessionController < ::AccountSecurity::SessionControllerTracking
  UsersController.prepend(::AccountSecurity::UsersControllerRegistrationTracking) unless UsersController < ::AccountSecurity::UsersControllerRegistrationTracking

  on(:user_created) do |user|
    next unless SiteSetting.account_security_enabled
    next if user.blank? || user.staged?

    reputation_enabled =
      SiteSetting.account_security_ip_reputation_enabled &&
        SiteSetting.account_security_registration_checks_enabled
    correlation_enabled = SiteSetting.account_security_account_correlation_enabled
    next unless reputation_enabled || correlation_enabled

    ip = user.registration_ip_address || user.ip_address
    normalized = ::AccountSecurity::IpNormalizer.normalize(ip)
    public_ip = ::AccountSecurity::IpNormalizer.normalize_public(normalized)
    next if normalized.blank? || (!correlation_enabled && public_ip.blank?)

    token = UserAuthToken.where(user_id: user.id).order(id: :desc).first if correlation_enabled
    Jobs.enqueue(
      :account_security_check_ip,
      ip: normalized,
      user_id: user.id,
      trigger: "registration",
      auth_token_id: token&.id,
    )
  end

  on(:user_logged_in) do |user|
    next if ::AccountSecurity::IdentityEvidence.impersonating?(user)
    next unless SiteSetting.account_security_enabled
    next if user.blank? || user.staged?

    reputation_enabled =
      SiteSetting.account_security_ip_reputation_enabled &&
        SiteSetting.account_security_login_checks_enabled
    correlation_enabled = SiteSetting.account_security_account_correlation_enabled
    next unless reputation_enabled || correlation_enabled

    token = UserAuthToken.where(user_id: user.id).order(id: :desc).first
    ip = token&.client_ip || user.ip_address
    normalized = ::AccountSecurity::IpNormalizer.normalize(ip)
    public_ip = ::AccountSecurity::IpNormalizer.normalize_public(normalized)
    next if normalized.blank? || (!correlation_enabled && public_ip.blank?)

    Jobs.enqueue(
      :account_security_check_ip,
      ip: normalized,
      user_id: user.id,
      trigger: user.staff? ? "staff_login" : "login",
      auth_token_id: token&.id,
    )
  end

  # Lifecycle privacy cleanup must run even while the feature setting is off.
  # Plugin::Instance#on deliberately suppresses callbacks when the plugin is
  # disabled, so these two core lifecycle events are registered directly.
  DiscourseEvent.on(:user_destroyed) do |user|
    next if user.blank?

    begin
      ::AccountSecurity::RiskEvent.transaction do
        ::AccountSecurity::UserNetwork.where(user_id: user.id).delete_all
        ::AccountSecurity::RiskEvent.where(user_id: user.id).update_all(user_id: nil)
        ::AccountSecurity::RiskEvent.where(reviewed_by_id: user.id).update_all(reviewed_by_id: nil)
        ::AccountSecurity::RiskEventAudit.where(actor_user_id: user.id).update_all(actor_user_id: nil)
        ::AccountSecurity::TrustedNetwork.where(created_by_id: user.id).update_all(created_by_id: Discourse::SYSTEM_USER_ID)
        ::AccountSecurity::ProviderReport.where(reported_by_id: user.id).update_all(reported_by_id: Discourse::SYSTEM_USER_ID)
        ::AccountSecurity::TemporaryIpBlock.where(created_by_id: user.id).update_all(created_by_id: nil)
        ::AccountSecurity::NotificationSuppression.where(user_id: user.id).delete_all
        ::AccountSecurity::NotificationSuppression.where(created_by_id: user.id).update_all(created_by_id: nil)
        ::AccountSecurity::SessionSignature.where(user_id: user.id).delete_all
        ::AccountSecurity::ScopeReview.forget!(user)
        ::AccountSecurity::BrowserContinuity.where(user_id: user.id).delete_all
        ::AccountSecurity::SessionObservation.where(user_id: user.id).delete_all
        correlation_ids = ::AccountSecurity::AccountCorrelation.where(user_a_id: user.id).or(::AccountSecurity::AccountCorrelation.where(user_b_id: user.id)).pluck(:id)
        ::AccountSecurity::CorrelationReview.where(account_correlation_id: correlation_ids).delete_all if correlation_ids.any?
        ::AccountSecurity::CorrelationReview.where(actor_user_id: user.id).update_all(actor_user_id: nil)
        ::AccountSecurity::CorrelationReview.where(primary_user_id: user.id).update_all(primary_user_id: nil)
        ::AccountSecurity::AccountCorrelation.where(id: correlation_ids).delete_all if correlation_ids.any?
        ::AccountSecurity::AccountCorrelation.where(reviewed_by_id: user.id).update_all(reviewed_by_id: nil)
        ::AccountSecurity::AccountCorrelation.where(primary_user_id: user.id).update_all(primary_user_id: nil)
      end
    rescue StandardError => e
      # Core user destruction has already committed when this event runs. A
      # plugin cleanup failure must therefore be observable but must not make
      # the completed core action appear to have failed to the administrator.
      Rails.logger.warn("[account_security] user-destroy cleanup failed class=#{e.class}")
    end
  end

  DiscourseEvent.on(:user_anonymized) do |user:, opts:|
    next unless user

    begin
      ::AccountSecurity::RiskEvent.transaction do
        # Correlation identifiers no longer serve a legitimate purpose once the
        # account itself is anonymized, regardless of whether core IP
        # anonymization was requested as part of the same operation.
        ::AccountSecurity::ScopeReview.forget!(user)
        ::AccountSecurity::BrowserContinuity.where(user_id: user.id).delete_all
        ::AccountSecurity::SessionObservation.where(user_id: user.id).delete_all
        ::AccountSecurity::SessionSignature.where(user_id: user.id).delete_all
        correlation_ids = ::AccountSecurity::AccountCorrelation.where(user_a_id: user.id).or(::AccountSecurity::AccountCorrelation.where(user_b_id: user.id)).pluck(:id)
        ::AccountSecurity::CorrelationReview.where(account_correlation_id: correlation_ids).delete_all if correlation_ids.any?
        ::AccountSecurity::CorrelationReview.where(actor_user_id: user.id).update_all(actor_user_id: nil)
        ::AccountSecurity::CorrelationReview.where(primary_user_id: user.id).update_all(primary_user_id: nil)
        ::AccountSecurity::AccountCorrelation.where(id: correlation_ids).delete_all if correlation_ids.any?
        ::AccountSecurity::AccountCorrelation.where(reviewed_by_id: user.id).update_all(reviewed_by_id: nil)
        ::AccountSecurity::AccountCorrelation.where(primary_user_id: user.id).update_all(primary_user_id: nil)
        ::AccountSecurity::RiskEvent.where(reviewed_by_id: user.id).update_all(reviewed_by_id: nil)
        ::AccountSecurity::RiskEventAudit.where(actor_user_id: user.id).update_all(actor_user_id: nil)
        ::AccountSecurity::TrustedNetwork.where(created_by_id: user.id).update_all(created_by_id: Discourse::SYSTEM_USER_ID)
        ::AccountSecurity::ProviderReport.where(reported_by_id: user.id).update_all(reported_by_id: Discourse::SYSTEM_USER_ID)
        ::AccountSecurity::TemporaryIpBlock.where(created_by_id: user.id).update_all(created_by_id: nil)
        ::AccountSecurity::NotificationSuppression.where(created_by_id: user.id).update_all(created_by_id: nil)

        if opts&.key?(:anonymize_ip)
          ::AccountSecurity::UserNetwork.where(user_id: user.id).delete_all
          ::AccountSecurity::NotificationSuppression.where(user_id: user.id).delete_all

          replacement_ip = ::AccountSecurity::IpNormalizer.normalize(opts[:anonymize_ip])
          if replacement_ip.present?
            # Match Discourse's explicit IP-anonymization semantics for
            # plugin-owned history. Historical risk/workflow classification is
            # retained, but old-IP network/provider attributes are removed.
            # Active temporary block rows retain the original IP only until
            # their owned core ScreenedIpAddress has been safely released.
            risk_event_scope = ::AccountSecurity::RiskEvent.where(user_id: user.id)
            risk_event_ids = risk_event_scope.pluck(:id)
            now = Time.zone.now
            risk_event_scope.find_each do |event|
              context = event.context.is_a?(Hash) ? event.context.deep_dup : {}
              %w[new_network familiarity_network usage_type is_tor local_blacklist_match].each do |key|
                context.delete(key)
              end
              context["ip_anonymized"] = true

              snapshot = event.intelligence_snapshot.is_a?(Hash) ? event.intelligence_snapshot : {}
              sanitized_snapshot = {}
              %w[version captured_at risk_level evidence_strength].each do |key|
                sanitized_snapshot[key] = snapshot[key] if snapshot.key?(key)
              end
              sanitized_snapshot["provider_data_available"] = false if snapshot.present?

              event.update_columns(
                user_id: nil,
                ip_address: replacement_ip,
                ip_intelligence_id: nil,
                incident_key: nil,
                context: context,
                intelligence_snapshot: sanitized_snapshot,
                updated_at: now,
              )
            end
            if risk_event_ids.any?
              ::AccountSecurity::ProviderReport
                .where(risk_event_id: risk_event_ids)
                .update_all(ip_address: replacement_ip, updated_at: now)
              ::AccountSecurity::TemporaryIpBlock
                .where(risk_event_id: risk_event_ids)
                .where.not(released_at: nil)
                .update_all(ip_address: replacement_ip, updated_at: now)
            end
          end
        end
      end
    rescue StandardError => e
      # Core anonymization has already committed before this event is emitted.
      # Keep plugin cleanup atomic and fail open for the completed core action.
      Rails.logger.warn("[account_security] user-anonymization cleanup failed class=#{e.class}")
    end
  end

  Discourse::Application.routes.append do
    post "/account-security/session-observation.json" => "account_security/session_observations#create",
         defaults: { format: :json }

    %w[
      account-security
      account-security-events
      account-security-intelligence
      account-security-evasion
      account-security-correlations
      account-security-trusted-networks
      account-security-health
      account-security-statistics
    ].each do |path|
      get "/admin/plugins/#{path}" => "admin/plugins#index", constraints: AdminConstraint.new
    end
    get "/admin/plugins/account-security-events/:id" => "admin/plugins#index",
        constraints: AdminConstraint.new

    get "/admin/plugins/account-security/overview.json" => "account_security/admin#overview",
        defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/events.json" => "account_security/admin#events",
        defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/events/:id.json" => "account_security/admin#show_event",
        defaults: { format: :json }, constraints: AdminConstraint.new
    put "/admin/plugins/account-security/events/:id.json" => "account_security/admin#update_event",
        defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/events/:id/refresh.json" => "account_security/admin#refresh_event",
         defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/events/:id/user-note.json" => "account_security/admin#add_user_note",
         defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/events/:id/temporary-block.json" => "account_security/admin#create_temporary_block",
         defaults: { format: :json }, constraints: AdminConstraint.new
    delete "/admin/plugins/account-security/events/:id/temporary-block.json" => "account_security/admin#release_temporary_block",
           defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/events/:id/notification-suppression.json" => "account_security/admin#create_notification_suppression",
         defaults: { format: :json }, constraints: AdminConstraint.new
    delete "/admin/plugins/account-security/events/:id/notification-suppression.json" => "account_security/admin#release_notification_suppression",
           defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/lookup.json" => "account_security/admin#lookup",
         defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/evasion.json" => "account_security/admin#evasion",
        defaults: { format: :json }, constraints: AdminConstraint.new
    put "/admin/plugins/account-security/evasion.json" => "account_security/admin#update_evasion",
        defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/correlations/suspensions.json" => "account_security/admin#suspension_registry",
         defaults: { format: :json }, constraints: AdminConstraint.new
    put "/admin/plugins/account-security/correlations/suspensions.json" => "account_security/admin#update_suspension_registry",
         defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/correlations/evidence.json" => "account_security/admin#evidence_review",
         defaults: { format: :json }, constraints: AdminConstraint.new
    put "/admin/plugins/account-security/correlations/evidence.json" => "account_security/admin#update_evidence_review",
         defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/correlations/impersonation-audit.json" => "account_security/admin#impersonation_audit",
         defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/correlations.json" => "account_security/admin#correlations",
        defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/correlations/groups.json" => "account_security/admin#correlation_groups",
        defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/correlations/shared-ips.json" => "account_security/admin#correlation_shared_ips",
        defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/correlations/networks.json" => "account_security/admin#network_classifications",
        defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/correlations/networks.json" => "account_security/admin#create_network_classification",
         defaults: { format: :json }, constraints: AdminConstraint.new
    delete "/admin/plugins/account-security/correlations/networks/:id.json" => "account_security/admin#delete_network_classification",
           defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/correlations/scan-status.json" => "account_security/admin#correlation_scan_status",
        defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/scoring-calibration.json" => "account_security/admin#scoring_calibration",
        defaults: { format: :json }, constraints: AdminConstraint.new
    put "/admin/plugins/account-security/scoring-calibration.json" => "account_security/admin#update_scoring_calibration",
        defaults: { format: :json }, constraints: AdminConstraint.new
    delete "/admin/plugins/account-security/scoring-calibration.json" => "account_security/admin#reset_scoring_calibration",
           defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/scoring-calibration/preview.json" => "account_security/admin#preview_scoring_calibration",
         defaults: { format: :json }, constraints: AdminConstraint.new
    put "/admin/plugins/account-security/correlations/:id.json" => "account_security/admin#update_correlation",
        defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/correlations/:id/duplicate-user-note.json" => "account_security/admin#add_correlation_duplicate_user_note",
         defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/correlations/rebuild.json" => "account_security/admin#rebuild_correlations",
         defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/trusted-networks.json" => "account_security/admin#trusted_networks",
        defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/trusted-networks.json" => "account_security/admin#create_trusted_network",
         defaults: { format: :json }, constraints: AdminConstraint.new
    delete "/admin/plugins/account-security/trusted-networks/:id.json" => "account_security/admin#delete_trusted_network",
           defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/health.json" => "account_security/admin#health",
        defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/health/test.json" => "account_security/admin#health_test",
         defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/health/reset-circuit.json" => "account_security/admin#reset_circuit",
         defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/health/sync-feed.json" => "account_security/admin#sync_feed",
         defaults: { format: :json }, constraints: AdminConstraint.new
    get "/admin/plugins/account-security/statistics.json" => "account_security/admin#statistics",
        defaults: { format: :json }, constraints: AdminConstraint.new
    post "/admin/plugins/account-security/report.json" => "account_security/admin#report_abuse",
         defaults: { format: :json }, constraints: AdminConstraint.new
  end
end
