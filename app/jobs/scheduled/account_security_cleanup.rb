# frozen_string_literal: true
module Jobs
  class AccountSecurityCleanup < ::Jobs::Scheduled
    every 1.day
    BATCH_SIZE = 1000

    def execute(_args)
      now = Time.zone.now
      cleanup_historical_lifecycle_state!
      delete_in_batches(::AccountSecurity::UserNetwork.where("last_seen_at < ?", SiteSetting.account_security_user_network_retention_days.to_i.days.ago))
      protected_event_ids = ::AccountSecurity::TemporaryIpBlock.unreleased.select(:risk_event_id)
      stale_event_ids =
        ::AccountSecurity::RiskEvent
          .where("last_seen_at < ?", SiteSetting.account_security_event_retention_days.to_i.days.ago)
          .where.not(id: protected_event_ids)
          .select(:id)
      delete_in_batches(::AccountSecurity::ProviderReport.where(risk_event_id: stale_event_ids))
      if defined?(::AccountSecurity::RiskEventAudit)
        delete_in_batches(::AccountSecurity::RiskEventAudit.where(risk_event_id: stale_event_ids))
      end
      delete_in_batches(::AccountSecurity::RiskEvent.where(id: stale_event_ids))
      delete_in_batches(
        ::AccountSecurity::ProviderReport.where.not(
          risk_event_id: ::AccountSecurity::RiskEvent.select(:id),
        ),
      )
      if defined?(::AccountSecurity::RiskEventAudit)
        delete_in_batches(
          ::AccountSecurity::RiskEventAudit.where.not(
            risk_event_id: ::AccountSecurity::RiskEvent.select(:id),
          ),
        )
      end
      delete_in_batches(::AccountSecurity::IpIntelligence.where(risk_level: %w[low observed]).where("last_seen_at < ?", SiteSetting.account_security_low_risk_cache_retention_days.to_i.days.ago))
      delete_in_batches(::AccountSecurity::DailyStat.where("stat_date < ?", Date.current - SiteSetting.account_security_stats_retention_days.to_i.days))
      delete_in_batches(::AccountSecurity::TrustedNetwork.where("expires_at IS NOT NULL AND expires_at < ?", now - 180.days))
      delete_in_batches(::AccountSecurity::TemporaryIpBlock.where.not(released_at: nil).where("released_at < ?", now - 180.days))
      delete_in_batches(::AccountSecurity::NotificationSuppression.where("expires_at < ?", now - 180.days))
      session_signature_cutoff =
        SiteSetting.account_security_user_network_retention_days.to_i.clamp(30, 365).days.ago
      delete_in_batches(
        ::AccountSecurity::SessionSignature.where("last_seen_at < ?", session_signature_cutoff),
      )
      correlation_cutoff = SiteSetting.account_security_correlation_retention_days.to_i.clamp(30, 730).days.ago
      delete_in_batches(
        ::AccountSecurity::BrowserContinuity.where("last_seen_at < ?", correlation_cutoff),
      )
      delete_in_batches(
        ::AccountSecurity::SessionObservation.where("observed_at < ?", correlation_cutoff),
      )
      delete_in_batches(
        ::AccountSecurity::AccountCorrelation
          .where.not(status: "confirmed_duplicate")
          .where("last_seen_at < ?", correlation_cutoff),
      )
      delete_in_batches(
        ::AccountSecurity::CorrelationReview.where.not(
          account_correlation_id: ::AccountSecurity::AccountCorrelation.select(:id),
        ),
      )
    end

    private

    # Remediate privacy/lifecycle state that may pre-date the always-on
    # anonymize/destroy handlers. Keep this deliberately narrower than a generic
    # user scrub: UserNetwork and NotificationSuppression are preserved for an
    # anonymized account unless Discourse explicitly anonymized its IP.
    def cleanup_historical_lifecycle_state!
      anonymized_user_ids =
        ::UserEmail
          .where(primary: true)
          .where("normalized_email LIKE ?", "%#{::UserAnonymizer::EMAIL_SUFFIX}")
          .select(:user_id)
      existing_user_ids = ::User.select(:id)

      # Correlation/browser/session identifiers are always removed by the
      # current anonymization handler, so it is safe to remediate old installs.
      [
        ::AccountSecurity::BrowserContinuity,
        ::AccountSecurity::SessionObservation,
        ::AccountSecurity::SessionSignature,
      ].each do |model|
        delete_in_batches(model.where(user_id: anonymized_user_ids))
        delete_in_batches(model.where.not(user_id: existing_user_ids))
      end

      reviews = ::AccountSecurity::ScopeReview
      delete_in_batches(reviews.where(user_id: anonymized_user_ids))
      delete_in_batches(reviews.where.not(user_id: existing_user_ids))
      delete_in_batches(reviews.where(primary_user_id: anonymized_user_ids))
      delete_in_batches(reviews.where.not(primary_user_id: nil).where.not(primary_user_id: existing_user_ids))
      [reviews, ::AccountSecurity::EvidenceExclusion, ::AccountSecurity::EvasionReview].each do |model|
        reassign_invalid_user_reference!(model, :actor_id, anonymized_user_ids, existing_user_ids)
      end

      # State owned by a deleted account must not survive an upgrade from a
      # version where the destroy callback could be skipped.
      delete_in_batches(::AccountSecurity::UserNetwork.where.not(user_id: existing_user_ids))
      delete_in_batches(
        ::AccountSecurity::NotificationSuppression.where.not(user_id: existing_user_ids),
      )
      ::AccountSecurity::RiskEvent
        .where.not(user_id: nil)
        .where.not(user_id: existing_user_ids)
        .update_all(user_id: nil)

      remove_invalid_correlations!(anonymized_user_ids, existing_user_ids)

      clear_invalid_user_reference!(
        ::AccountSecurity::RiskEvent,
        :reviewed_by_id,
        anonymized_user_ids,
        existing_user_ids,
      )
      clear_invalid_user_reference!(
        ::AccountSecurity::RiskEventAudit,
        :actor_user_id,
        anonymized_user_ids,
        existing_user_ids,
      )
      clear_invalid_user_reference!(
        ::AccountSecurity::TemporaryIpBlock,
        :created_by_id,
        anonymized_user_ids,
        existing_user_ids,
      )
      clear_invalid_user_reference!(
        ::AccountSecurity::NotificationSuppression,
        :created_by_id,
        anonymized_user_ids,
        existing_user_ids,
      )
      clear_invalid_user_reference!(
        ::AccountSecurity::CorrelationReview,
        :actor_user_id,
        anonymized_user_ids,
        existing_user_ids,
      )
      clear_invalid_user_reference!(
        ::AccountSecurity::CorrelationReview,
        :primary_user_id,
        anonymized_user_ids,
        existing_user_ids,
      )
      clear_invalid_user_reference!(
        ::AccountSecurity::AccountCorrelation,
        :reviewed_by_id,
        anonymized_user_ids,
        existing_user_ids,
      )
      clear_invalid_user_reference!(
        ::AccountSecurity::AccountCorrelation,
        :primary_user_id,
        anonymized_user_ids,
        existing_user_ids,
      )

      reassign_invalid_user_reference!(
        ::AccountSecurity::TrustedNetwork,
        :created_by_id,
        anonymized_user_ids,
        existing_user_ids,
      )
      reassign_invalid_user_reference!(
        ::AccountSecurity::ProviderReport,
        :reported_by_id,
        anonymized_user_ids,
        existing_user_ids,
      )
    end

    def remove_invalid_correlations!(anonymized_user_ids, existing_user_ids)
      anonymized =
        ::AccountSecurity::AccountCorrelation
          .where(user_a_id: anonymized_user_ids)
          .or(::AccountSecurity::AccountCorrelation.where(user_b_id: anonymized_user_ids))
      missing =
        ::AccountSecurity::AccountCorrelation
          .where.not(user_a_id: existing_user_ids)
          .or(::AccountSecurity::AccountCorrelation.where.not(user_b_id: existing_user_ids))

      [anonymized, missing].each do |scope|
        ids = scope.select(:id)
        delete_in_batches(
          ::AccountSecurity::CorrelationReview.where(account_correlation_id: ids),
        )
        delete_in_batches(scope)
      end
    end

    def clear_invalid_user_reference!(model, column, anonymized_user_ids, existing_user_ids)
      model.where(column => anonymized_user_ids).update_all(column => nil)
      model
        .where.not(column => nil)
        .where.not(column => existing_user_ids)
        .update_all(column => nil)
    end

    def reassign_invalid_user_reference!(model, column, anonymized_user_ids, existing_user_ids)
      model
        .where(column => anonymized_user_ids)
        .update_all(column => Discourse::SYSTEM_USER_ID)
      model
        .where.not(column => existing_user_ids)
        .update_all(column => Discourse::SYSTEM_USER_ID)
    end

    def delete_in_batches(scope)
      scope.in_batches(of: BATCH_SIZE).delete_all
    end
  end
end
