# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::AdminController do
  fab!(:admin)
  fab!(:moderator)
  fab!(:source) { Fabricate(:user) }
  fab!(:target) { Fabricate(:user) }

  let(:path) { "/admin/plugins/account-security/evasion.json" }
  let!(:pair) do
    a, b = [source.id, target.id].sort
    AccountSecurity::AccountCorrelation.create!(
      user_a_id: a, user_b_id: b, status: "open", confidence: "strong", score: 55,
      first_seen_at: 1.hour.ago, last_seen_at: Time.zone.now, evidence: {},
    )
  end

  before do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    SiteSetting.account_security_session_observation_enabled = true
    SiteSetting.account_security_browser_continuity_enabled = true
    SiteSetting.account_security_evasion_enabled = true
    source.update_columns(created_at: 8.days.ago, suspended_at: 2.days.ago, suspended_till: 1.week.from_now)
    target.update_columns(created_at: 1.day.ago)
  end

  def rows(filter = "work")
    get path, params: { filter: filter, q: target.username }
    expect(response.status).to eq(200)
    response.parsed_body.fetch("items")
  end

  it "does not grant access to moderators" do
    sign_in(moderator)
    get path
    expect(response.status).to be_in([403, 404])
    put path, params: { pair_id: pair.id, confirmed: true, decision: "dismissed", note: "test" }
    expect(response.status).to be_in([403, 404])
  end

  it "isolates decisions, rejects replay and resets the queue on a new period" do
    sign_in(admin)
    expect(rows("existing")).to be_empty
    initial = rows("new").first
    expect(initial).to include("fresh" => true, "scope" => "unspecified")
    payload = { pair_id: pair.id, revision: initial["revision"], decision: "dismissed", note: "Test", confirmed: true }
    expect { put path, params: payload.merge(confirmed: false) }.not_to change(AccountSecurity::EvasionReview, :count)
    expect { put path, params: payload }.to change(AccountSecurity::EvasionReview, :count).by(1)
    expect(rows).to be_empty
    expect(rows("all").first["decision"]).to eq("dismissed")
    put path, params: payload.merge(decision: "monitor")
    expect(rows).to be_empty
    expect(pair.reload.status).to eq("open")
    source.update_columns(suspended_till: 2.weeks.from_now)
    expect(rows.first["decision"]).to eq("open")
    source.update_columns(suspended_till: 5.minutes.ago)
    expect(rows("all")).to be_empty
  end

  it "requires post-suspension activity for existing accounts, ignoring excluded observations" do
    sign_in(admin)
    target.update_columns(created_at: 6.days.ago)
    expect(rows).to be_empty
    token = "b" * 64
    samples = [source, target].map.with_index do |member, i|
      AccountSecurity::SessionObservation.create!(
        user_id: member.id, ip_address: "10.0.0.1", browser_token_hash: token,
        observed_at: i.zero? ? 4.days.ago : 1.hour.ago,
      )
    end
    row = rows("existing").first
    expect(row["browser_before"]).to be_present
    expect(row["browser_after"]).to be_present
    expect(row.to_json).not_to include(token, "10.0.0.1")
    AccountSecurity::EvidenceExclusion.create!(actor_id: admin.id, observation_id: samples.last.id, event_id: 1)
    expect(rows).to be_empty
  end
end
