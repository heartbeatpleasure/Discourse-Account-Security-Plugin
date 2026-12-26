# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::EvasionNotifier do
  fab!(:admin)
  fab!(:source) { Fabricate(:user) }
  fab!(:target) { Fabricate(:user) }

  it "sends once only for a current, independently corroborated, explicitly reviewed suspension" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    SiteSetting.account_security_session_observation_enabled = true
    SiteSetting.account_security_browser_continuity_enabled = true
    SiteSetting.account_security_evasion_enabled = true
    SiteSetting.account_security_staff_notifications_enabled = true
    SiteSetting.account_security_evasion_notifications_enabled = true
    source.update_columns(created_at: 7.days.ago, suspended_at: 2.days.ago, suspended_till: 2.days.from_now)
    target.update_columns(created_at: 1.hour.ago, active: true)
    a, b = [source.id, target.id].sort
    pair = AccountSecurity::AccountCorrelation.create!(
      user_a_id: a, user_b_id: b, score: 85, confidence: "very_strong", status: "open",
      first_seen_at: 15.minutes.ago, last_seen_at: Time.zone.now,
      evidence: { "last_source" => "session_observation", "max_browser_continuity_users" => 2,
                  "browser_continuity_count" => 1 },
    )
    samples = [5.days.ago, 3.days.ago, 10.minutes.ago].map do |at|
      AccountSecurity::SessionObservation.create!(
        user_id: at < source.suspended_at ? source.id : target.id,
        ip_address: "8.8.8.8", browser_token_hash: "c" * 64, observed_at: at,
      )
    end
    allow(described_class).to receive(:recipients).and_return([admin.username])
    allow(AccountSecurity::CoreIpEvidence).to receive(:context_for).and_return({ public: true })
    feeds = %w[vpn4 relay tor].map { |key| { key: key, status: "healthy" } }
    allow(AccountSecurity::NetworkIntelligence).to receive(:sources).and_return(feeds)
    allow(AccountSecurity::NetworkIntelligence).to receive(:lookup).and_return({})
    allow(PostCreator).to receive(:create!).and_return(true)
    described_class.check!(samples.last.id)
    expect(PostCreator).not_to have_received(:create!)
    row = AccountSecurity::SuspensionRegistry.describe([source]).first
    AccountSecurity::SuspensionRegistry.save!(admin, row.merge(user_id: source.id, decision: "all_restricted", reason: "Test"))
    feeds.first[:status] = "stale"
    described_class.check!(samples.last.id)
    expect(PostCreator).not_to have_received(:create!)
    feeds.first[:status] = "healthy"
    2.times { described_class.check!(samples.last.id) }
    expect(PostCreator).to have_received(:create!).once
    expect(AccountSecurity::EvasionReview.find_by!(correlation_id: pair.id).notified_at).to be_present
  end
end
