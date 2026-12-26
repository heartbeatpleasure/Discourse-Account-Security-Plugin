# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::EvasionHint do
  fab!(:admin)
  fab!(:moderator)
  fab!(:source) { Fabricate(:user) }
  fab!(:target) { Fabricate(:user) }

  before do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    SiteSetting.account_security_session_observation_enabled = true
    SiteSetting.account_security_browser_continuity_enabled = true
    SiteSetting.account_security_evasion_enabled = true
    SiteSetting.account_security_evasion_hints_enabled = true
    SiteSetting.account_security_evasion_moderator_hints_enabled = false
    SiteSetting.account_security_evasion_signup_network_hints = false
    source.update_columns(created_at: 10.days.ago, suspended_at: 2.days.ago, suspended_till: 1.week.from_now)
    target.update_columns(created_at: 1.day.ago, registration_ip_address: "8.8.8.8", approved: false)
  end

  def create_pair
    a, b = [source.id, target.id].sort
    side = a == target.id ? "sources_a" : "sources_b"
    pair = AccountSecurity::AccountCorrelation.create!(
      user_a_id: a, user_b_id: b, status: "open", confidence: "very_strong", score: 82,
      first_seen_at: 2.hours.ago, last_seen_at: Time.zone.now,
      evidence: {
        "max_browser_continuity_users" => 2, "browser_continuity_count" => 1,
        "exact_ip_population_complete" => true,
        "shared_ip_details" => [
          { "ip_address" => "8.8.8.8", "public" => true, "user_count" => 2, side => ["registration"] },
        ],
      },
    )
    row = AccountSecurity::SuspensionRegistry.describe([source]).first
    AccountSecurity::SuspensionRegistry.save!(admin, row.merge(
      user_id: source.id, decision: "all_restricted", reason: "Internal scope note",
    ))
    [6.days.ago, 3.days.ago].each do |at|
      AccountSecurity::SessionObservation.create!(
        user_id: source.id, ip_address: "8.8.8.8", observed_at: at, browser_token_hash: "a" * 64,
      )
    end
    allow(AccountSecurity::EvasionNotifier).to receive(:clear_network?).and_return(true)
    pair
  end

  def hint(viewer, review = nil)
    described_class.for_staff(viewer, review || target, approval: !!review)
  end

  it "requires a second opt-in for network referral and never reports it as browser evidence" do
    pair = create_pair
    review = ReviewableUser.new(target: target)
    allow(review).to receive(:signup_approval?).and_return(true)
    expect(hint(admin, review)).to be_nil
    SiteSetting.account_security_evasion_signup_network_hints = true
    expect(hint(admin, review)).to eq(kind: "network", pair_id: pair.id)
    expect(hint(moderator, review)).to be_nil
    SiteSetting.account_security_evasion_moderator_hints_enabled = true
    expect(hint(moderator, review)).to eq(kind: "network")
    expect(hint(source, review)).to be_nil
    allow(review).to receive(:signup_approval?).and_return(false)
    expect(hint(admin, review)).to be_nil
    target.update_columns(approved: true)
    expect(hint(admin)).to be_nil
  end

  it "checks current evidence, dismissal and the suspension scope again on read" do
    pair = create_pair
    sample = AccountSecurity::SessionObservation.create!(
      user_id: target.id, ip_address: "8.8.8.8", observed_at: 1.hour.ago, browser_token_hash: "a" * 64,
    )
    expect(hint(admin)).to eq(kind: "corroborated", pair_id: pair.id)
    SiteSetting.account_security_evasion_moderator_hints_enabled = true
    expect(hint(moderator)).to eq(kind: "corroborated")
    flag = AccountSecurity::EvidenceExclusion.create!(actor_id: admin.id, observation_id: sample.id, event_id: 1)
    expect(hint(admin)).to be_nil
    flag.destroy!
    review = AccountSecurity::EvasionReview.create!(
      correlation_id: pair.id, restricted_id: source.id, started_at: source.suspended_at,
      ends_at: source.suspended_till, decision: "dismissed",
    )
    expect(hint(admin)).to be_nil
    review.update!(decision: "open")
    expect(hint(admin)).to be_present
    source.update_columns(suspended_till: 2.weeks.from_now)
    expect(hint(admin)).to be_nil
    expect(pair.reload.status).to eq("open")
    expect(review.reload.notified_at).to be_nil
  end

  it "does not inspect evidence while disabled or impersonating" do
    expect(described_class).not_to receive(:candidates)
    SiteSetting.account_security_evasion_hints_enabled = false
    expect(hint(admin)).to be_nil
    SiteSetting.account_security_evasion_hints_enabled = true
    allow(AccountSecurity::IdentityEvidence).to receive(:impersonating?).with(admin).and_return(true)
    expect(hint(admin)).to be_nil
  end

  it "limits the hint to the two staff serializers and hides the pair ID from moderators" do
    create_pair
    SiteSetting.account_security_evasion_signup_network_hints = true
    SiteSetting.account_security_evasion_moderator_hints_enabled = true
    guardian = Guardian.new(moderator)
    review = ReviewableUser.new(target: target)
    allow(review).to receive(:signup_approval?).and_return(true)
    [AdminDetailedUserSerializer.new(target, scope: guardian),
     ReviewableUserSerializer.new(review, scope: guardian)].each do |serializer|
      expect(serializer.include_account_security_evasion_hint?).to eq(true)
      expect(serializer.account_security_evasion_hint).to eq(kind: "network")
    end
    expect(UserSerializer.new(target, scope: guardian)).not_to respond_to(:account_security_evasion_hint)
    expect(AdminUserListSerializer.new(target, scope: guardian)).not_to respond_to(:account_security_evasion_hint)
  end
end
