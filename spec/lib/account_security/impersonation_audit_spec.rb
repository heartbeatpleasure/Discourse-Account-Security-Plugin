# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::ImpersonationAudit do
  fab!(:admin)
  fab!(:target) { Fabricate(:user) }

  it "distinguishes overlapping sessions, leaves observations intact and omits hashes" do
    time = 30.minutes.ago
    allow(SiteSetting).to receive(:experimental_impersonation_time_limit_minutes).and_return(60)
    action = UserHistory.create!(
      acting_user_id: admin.id, target_user_id: target.id,
      action: UserHistory.actions[:impersonate], created_at: time,
    )
    UserHistory.create!(
      acting_user_id: admin.id, target_user_id: target.id,
      action: UserHistory.actions[:stop_impersonating], created_at: time + 10.minutes,
    )
    digest = "a" * 64
    AccountSecurity::BrowserContinuity.create!(
      user_id: admin.id, token_hash: digest,
      first_seen_at: time, last_seen_at: time, observation_count: 1,
    )
    [digest, "b" * 64, digest].each_with_index do |token, i|
      AccountSecurity::SessionObservation.create!(
        user_id: target.id, browser_token_hash: token,
        ip_address: "8.8.8.8", observed_at: time + [1, 2, 11][i].minutes,
      )
    end
    result = nil
    expect { result = described_class.page }.not_to change(AccountSecurity::SessionObservation, :count)
    row = result[:items].find { |item| item[:id] == action.id }
    expect(row).to include(overlaps: 2, browser_matches: 1, explicit_stop: true)
    expect(row.to_json).not_to include(digest)
    expect(described_class.page(before_id: action.id)[:items]).not_to include(row)
  end
end
