# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::AdminController do
  fab!(:admin)
  fab!(:moderator)
  fab!(:user)
  let(:root) { "/admin/plugins/account-security/correlations" }

  before do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
  end

  it "keeps both new read and write operations admin-only" do
    sign_in(moderator)
    %w[suspensions evidence].each do |name|
      get "#{root}/#{name}.json"
      expect(response.status).to be_in([403, 404])
      put "#{root}/#{name}.json", params: { confirmed: true }
      expect(response.status).to be_in([403, 404])
    end
  end

  it "uses a current suspension, invalidates a stale choice and never enforces it" do
    sign_in(admin)
    user.update!(suspended_at: 1.day.ago, suspended_till: 1.week.from_now)
    original = user.reload.suspended_till
    path = "#{root}/suspensions.json"
    get path, params: { q: user.username }
    expect(response.status).to eq(200)
    row = response.parsed_body.fetch("items").first
    expect(row.fetch("effective")).to eq("unspecified")
    payload = { confirmed: true, user_id: user.id, revision: row.fetch("revision"),
                fingerprint: row.fetch("fingerprint"), decision: "account_only", reason: "Test" }
    expect { put path, params: payload.merge(confirmed: false) }.not_to change(AccountSecurity::ScopeReview, :count)
    expect { put path, params: payload }.to change(AccountSecurity::ScopeReview, :count).by(1)
    expect(user.reload.suspended_till).to eq(original)
    expect { put path, params: payload }.not_to change(AccountSecurity::ScopeReview, :count)
    user.update!(suspended_till: 2.weeks.from_now)
    get path, params: { q: user.username }
    expect(response.parsed_body["items"].first).to include("stale" => true, "effective" => "clarify")
    user.update!(suspended_at: nil, suspended_till: nil)
    get path, params: { q: user.username }
    expect(response.parsed_body["items"]).to be_empty
  end

  it "requires a matching browser, excludes one sample and restores even when disabled" do
    sign_in(admin)
    path = "#{root}/evidence.json"
    event = UserHistory.create!(action: UserHistory.actions[:impersonate], acting_user_id: admin.id,
                                target_user_id: user.id, created_at: 2.minutes.ago)
    time = 1.minute.ago
    [admin, user].each do |owner|
      AccountSecurity::BrowserContinuity.create!(user_id: owner.id, token_hash: "a" * 64,
        first_seen_at: time, last_seen_at: time, observation_count: 1)
    end
    samples = %w[a b].map do |token|
      AccountSecurity::SessionObservation.create!(user_id: user.id, browser_token_hash: token * 64,
        ip_address: "8.8.8.8", observed_at: time)
    end
    params = { event_id: event.id, observation_id: samples.first.id, operation: "exclude", confirmed: true }
    flags = AccountSecurity::EvidenceExclusion
    SiteSetting.account_security_historical_corrections_enabled = false
    expect { put path, params: params }.not_to change(flags, :count)
    SiteSetting.account_security_historical_corrections_enabled = true
    expect { put path, params: params.merge(observation_id: samples.last.id) }.not_to change(flags, :count)
    expect { put path, params: params }.to change(flags, :count).by(1)
    expect(AccountSecurity::SessionObservation.for_correlation.where(id: samples.map(&:id)).pluck(:id)).to eq([samples.last.id])
    expect(AccountSecurity::BrowserContinuity.for_correlation.where(user_id: user.id)).to be_empty
    expect(AccountSecurity::BrowserContinuity.for_correlation.where(user_id: admin.id)).to exist
    SiteSetting.account_security_historical_corrections_enabled = false
    flag = flags.find_by!(observation_id: samples.first.id)
    put path, params: params.merge(operation: "restore", exclusion_id: flag.id)
    expect(AccountSecurity::SessionObservation.for_correlation.exists?(samples.first.id)).to eq(true)
    expect(AccountSecurity::BrowserContinuity.for_correlation.where(user_id: user.id)).to exist
  end
end
