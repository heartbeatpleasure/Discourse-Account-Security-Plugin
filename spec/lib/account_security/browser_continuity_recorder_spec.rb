# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::BrowserContinuityRecorder do
  fab!(:user_a) { Fabricate(:user) }
  fab!(:user_b) { Fabricate(:user) }

  before do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    SiteSetting.account_security_browser_continuity_enabled = true
  end

  it "skips an impersonated principal even when called outside the login hook" do
    allow(user_a).to receive(:is_impersonating).and_return(true)
    expect(described_class).not_to receive(:ensure_token_hash!)
    expect(described_class.capture_login!(cookies: nil, user: user_a)).to be_nil
  end

  it "sets a signed host-only Secure HttpOnly continuity cookie and queues only its HMAC" do
    signed_cookies = {}
    cookies = Struct.new(:signed).new(signed_cookies)
    expect(Jobs).to receive(:enqueue) do |job, args|
      expect(job).to eq(:account_security_record_browser_continuity)
      expect(args[:user_id]).to eq(user_a.id)
      expect(args[:token_hash]).to match(/\A[0-9a-f]{64}\z/)
    end

    digest = described_class.capture_login!(cookies: cookies, user: user_a)
    cookie = signed_cookies[described_class::COOKIE_NAME]

    expect(digest).to match(/\A[0-9a-f]{64}\z/)
    expect(cookie[:value]).to match(described_class::TOKEN_PATTERN)
    expect(cookie[:value]).not_to eq(digest)
    expect(cookie[:path]).to eq("/")
    expect(cookie[:secure]).to eq(true)
    expect(cookie[:httponly]).to eq(true)
    expect(cookie[:same_site]).to eq(:lax)
  end

  it "does not recreate continuity state for an anonymized user" do
    allow(AccountSecurity).to receive(:anonymized_user?).with(user_a).and_return(true)

    result = described_class.record!(user_id: user_a.id, token_hash: "a" * 64)

    expect(result).to be_nil
    expect(AccountSecurity::BrowserContinuity.where(user_id: user_a.id)).to be_empty
  end

  it "persists only an HMAC-shaped token hash and detects a shared browser token" do
    raw = "A" * 43
    digest = described_class.token_hash(raw)

    expect(digest).not_to include(raw)
    expect(digest).to match(/\A[0-9a-f]{64}\z/)

    described_class.record!(user_id: user_a.id, token_hash: digest)
    described_class.record!(user_id: user_b.id, token_hash: digest)

    summary = described_class.shared_summary(user_a.id, user_b.id)
    expect(summary[:count]).to eq(1)
    expect(summary[:max_users]).to eq(2)
    expect(AccountSecurity::BrowserContinuity.where(token_hash: digest).count).to eq(2)

    described_class.record!(user_id: user_a.id, token_hash: digest, observed_at: 2.days.from_now)
    described_class.record!(user_id: user_b.id, token_hash: digest, observed_at: 2.days.from_now)
    repeated = described_class.shared_summary(user_a.id, user_b.id)
    expect(repeated[:repeated_count]).to eq(1)
    expect(repeated[:paired_observations]).to eq(2)
    expect(repeated[:max_span_days]).to be >= 1
  end

  it "keeps browser continuity supplemental and does not create a candidate by itself" do
    digest = described_class.token_hash("B" * 43)
    described_class.record!(user_id: user_a.id, token_hash: digest)
    described_class.record!(user_id: user_b.id, token_hash: digest)

    correlation = AccountSecurity::AccountCorrelation.find_by(
      user_a_id: [user_a.id, user_b.id].min,
      user_b_id: [user_a.id, user_b.id].max,
    )

    expect(correlation).to be_nil

    user_a.update_columns(registration_ip_address: "8.8.8.8")
    user_b.update_columns(registration_ip_address: "8.8.8.8")
    correlation = AccountSecurity::AccountCorrelationService.recalculate_pair!(user_a.id, user_b.id)

    expect(correlation).to be_present
    expect(correlation.evidence["browser_continuity_count"]).to eq(1)
    expect(correlation.evidence["browser_continuity_positive_only"]).to eq(true)
  end

  it "serializes stale concurrent-style updates without losing observation counts" do
    digest = described_class.token_hash("C" * 43)
    initial = described_class.record!(user_id: user_a.id, token_hash: digest, recalculate: false)
    stale_a = AccountSecurity::BrowserContinuity.find(initial.id)
    stale_b = AccountSecurity::BrowserContinuity.find(initial.id)
    earlier = 1.day.ago
    later = 1.day.from_now

    described_class.update_existing_record!(stale_a, later)
    described_class.update_existing_record!(stale_b, earlier)

    initial.reload
    expect(initial.observation_count).to eq(3)
    expect(initial.first_seen_at).to be <= earlier
    expect(initial.last_seen_at).to be >= later
  end

  it "measures direct switch boundaries without skipping an intervening user" do
    now = Time.zone.now
    rows = [["t", 1, now], ["t", 2, now + 5.minutes], ["t", 2, now + 1.day]]
    expect(described_class.switch_summary_from_rows(rows, 1, 2)[:account_switch_closest_gap_seconds]).to eq(300)
    rows.insert(1, ["t", 3, now + 1.minute])
    expect(described_class.switch_summary_from_rows(rows, 1, 2)[:account_switch_count]).to eq(0)
  end

  it "counts login and the immediate page observation as one browser visit" do
    now = Time.zone.now
    [now, now + 10.seconds].each do |at|
      described_class.record!(user_id: user_a.id, token_hash: "a" * 64, observed_at: at, recalculate: false)
    end
    expect(AccountSecurity::BrowserContinuity.find_by!(user_id: user_a.id).observation_count).to eq(1)
  end

  it "keeps rapid switches on one exclusive profile and measures elapsed days" do
    t = Time.utc(2026, 12, 20, 23, 58)
    rows = [["a", 1, t], ["a", 2, t + 60], ["a", 1, t + 360]]
    summary = described_class.switch_summary_from_rows(rows, 1, 2)
    expect(summary[:account_switch_rapid_count]).to eq(2)
    expect(summary[:account_switch_rapid_days]).to eq(1)
    expect(summary[:account_switch_rapid_gap]).to eq(60)
    rows += [["a", 1, t + 1.day], ["a", 2, t + 1.day + 60]]
    expect(described_class.switch_summary_from_rows(rows, 1, 2)[:account_switch_rapid_days]).to eq(2)
    rows << ["a", 3, t + 2.days]
    expect(described_class.switch_summary_from_rows(rows, 1, 2)[:account_switch_rapid_count]).to eq(0)
  end

  it "does not combine opposite switches on separate profiles or simultaneous observations" do
    rows = [["a", 1, 0], ["a", 2, 60], ["b", 2, 0], ["b", 1, 60], ["b", 2, 60]]
    expect(described_class.switch_summary_from_rows(rows, 1, 2)[:account_switch_rapid_count]).to eq(0)
  end
end
