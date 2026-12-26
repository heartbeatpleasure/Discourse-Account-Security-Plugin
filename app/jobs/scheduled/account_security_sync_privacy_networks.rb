# frozen_string_literal: true

module Jobs
  class AccountSecuritySyncPrivacyNetworks < ::Jobs::Scheduled
    every 1.hour

    def execute(_args)
      return unless SiteSetting.account_security_enabled && SiteSetting.account_security_account_correlation_enabled
      feeds = ::AccountSecurity::Feeds::PrivacyNetworks
      feeds.enabled_sources.each { |source| feeds.sync!(source) }
    end
  end
end
