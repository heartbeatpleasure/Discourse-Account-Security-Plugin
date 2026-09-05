# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::QuotaManager do
  before do
    SiteSetting.account_security_registration_reserve = 250
    SiteSetting.account_security_staff_reserve = 100
    SiteSetting.account_security_auth_failure_reserve = 100
    SiteSetting.account_security_manual_reserve = 50
  end

  it "protects dedicated authentication-abuse capacity from normal login enrichment" do
    counts = described_class::BUCKETS.index_with { 0 }

    expect(described_class.protected_capacity("login", counts)).to eq(500)
    expect(described_class.protected_capacity("auth_failure", counts)).to eq(400)
    expect(described_class.protected_capacity("registration", counts)).to eq(150)
    expect(described_class.protected_capacity("staff_login", counts)).to eq(50)
    expect(described_class.protected_capacity("manual", counts)).to eq(0)
  end
  it "ignores implausibly distant provider reset timestamps" do
    now = Time.zone.at(1_700_000_000)

    expect(
      described_class.bounded_reset_epoch((now.to_i + 30.days.to_i).to_s, now: now),
    ).to be_nil
    expect(
      described_class.bounded_reset_epoch((now.to_i + 1.day.to_i).to_s, now: now),
    ).to eq(now.to_i + 1.day.to_i)
  end

  it "does not treat remaining quota as permanent when the provider reset header is unavailable" do
    usage = AccountSecurity::ProviderUsage.new(remaining: 0, reset_at: nil)

    expect(described_class.authoritative_remaining(usage)).to be_nil
  end

  it "does not let a later reset timestamp resurrect reserved quota before the known window expires" do
    now = Time.zone.now.change(usec: 0)
    usage = AccountSecurity::ProviderUsage.create!(
      provider: "abuseipdb",
      endpoint: "check",
      remaining: 0,
      rate_limit: 1000,
      reset_at: now + 1.hour,
    )

    described_class.record_response(
      endpoint: "check",
      status: 200,
      headers: {
        "x-ratelimit-remaining" => "7",
        "x-ratelimit-reset" => (now + 1.hour + 1.second).to_i.to_s,
      },
    )

    expect(usage.reload.remaining).to eq(0)
  end

  it "reserves the last provider-reported slot before another authorization can spend it" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_ip_reputation_enabled = true
    SiteSetting.account_security_abuseipdb_api_key = "test-key"
    SiteSetting.account_security_daily_check_budget = 1000
    allow(described_class).to receive(:redis_count).and_return(0)
    allow(described_class).to receive(:increment!)

    usage = AccountSecurity::ProviderUsage.create!(
      provider: "abuseipdb",
      endpoint: "check",
      remaining: 1,
      rate_limit: 1000,
      reset_at: 1.hour.from_now,
    )

    first = described_class.authorize_locked("manual")
    second = described_class.authorize_locked("manual")

    expect(first.allowed).to eq(true)
    expect(usage.reload.remaining).to eq(0)
    expect(second.allowed).to eq(false)
    expect(second.reason).to eq("provider_quota_exhausted")
  end

  it "does not resurrect an in-flight provider slot from an out-of-order response" do
    reset_at = 1.hour.from_now.change(usec: 0)
    usage = AccountSecurity::ProviderUsage.create!(
      provider: "abuseipdb",
      endpoint: "check",
      remaining: 0,
      rate_limit: 1000,
      reset_at: reset_at,
    )

    described_class.record_response(
      endpoint: "check",
      status: 200,
      headers: {
        "x-ratelimit-limit" => "1000",
        "x-ratelimit-remaining" => "1",
        "x-ratelimit-reset" => reset_at.to_i.to_s,
      },
    )

    expect(usage.reload.remaining).to eq(0)
  end

  it "accepts a higher provider remainder after the daily reset window advances" do
    old_reset = 1.minute.ago.change(usec: 0)
    new_reset = 23.hours.from_now.change(usec: 0)
    usage = AccountSecurity::ProviderUsage.create!(
      provider: "abuseipdb",
      endpoint: "check",
      remaining: 0,
      rate_limit: 1000,
      reset_at: old_reset,
    )

    described_class.record_response(
      endpoint: "check",
      status: 200,
      headers: {
        "x-ratelimit-limit" => "1000",
        "x-ratelimit-remaining" => "999",
        "x-ratelimit-reset" => new_reset.to_i.to_s,
      },
    )

    usage.reload
    expect(usage.remaining).to eq(999)
    expect(usage.reset_at.to_i).to eq(new_reset.to_i)
  end

end
