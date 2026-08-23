# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::Feeds::AbuseIpDbBlacklist do
  before do
    SiteSetting.account_security_abuseipdb_api_key = "test-key"
    SiteSetting.account_security_blacklist_sync_interval_hours = "8"
  end

  it "uses the configured supported synchronization interval" do
    SiteSetting.account_security_blacklist_sync_interval_hours = "12"

    expect(described_class.sync_interval_hours).to eq(12)
    expect(described_class.sync_interval).to eq(12.hours)
    expect(described_class.health_max_age).to eq(14.hours)
  end

  it "falls back safely to eight hours for an unexpected interval value" do
    allow(SiteSetting).to receive(:account_security_blacklist_sync_interval_hours).and_return("5")

    expect(described_class.sync_interval_hours).to eq(8)
  end

  it "does not consider a feed due again until the interval has elapsed since the last attempt" do
    now = Time.zone.now
    snapshot = AccountSecurity::FeedSnapshot.create!(
      source: "abuseipdb_blacklist",
      fetched_at: now - 1.day,
      status: "error",
      updated_at: now - 7.hours,
    )

    expect(described_class.sync_due?(snapshot, now: now)).to eq(false)

    snapshot.update_columns(updated_at: now - 8.hours)
    expect(described_class.sync_due?(snapshot.reload, now: now)).to eq(true)
  end

  it "skips a scheduled-mode synchronization inside the mutex when it is not due" do
    now = Time.zone.now
    AccountSecurity::FeedSnapshot.create!(
      source: "abuseipdb_blacklist",
      fetched_at: now - 1.hour,
      status: "healthy",
    )
    provider = instance_double(AccountSecurity::Providers::AbuseIpDb)
    allow(AccountSecurity::Providers::AbuseIpDb).to receive(:new).and_return(provider)
    expect(provider).not_to receive(:blacklist)

    result = described_class.sync!(only_if_due: true)

    expect(result).to include(success: false, skipped: "not_due")
  end

  it "preserves the last good local blacklist when the provider request fails" do
    AccountSecurity::FeedEntry.create!(
      source: "abuseipdb_blacklist",
      ip_address: "8.8.8.8",
      score: 90,
      generation: "previous",
    )
    provider = instance_double(AccountSecurity::Providers::AbuseIpDb)
    allow(AccountSecurity::Providers::AbuseIpDb).to receive(:new).and_return(provider)
    allow(provider).to receive(:blacklist).and_return(
      AccountSecurity::Providers::AbuseIpDb::Result.new(
        success: false,
        status: 503,
        data: {},
        error_code: :server_error,
        headers: {},
      ),
    )

    result = described_class.sync_locked!

    expect(result).to include(success: false, error: "server_error")
    expect(AccountSecurity::FeedEntry.where(source: "abuseipdb_blacklist").pluck(:ip_address).map(&:to_s)).to contain_exactly("8.8.8.8")
    expect(AccountSecurity::FeedSnapshot.find_by(source: "abuseipdb_blacklist").status).to eq("error")
  end

  it "atomically replaces the previous generation after a valid provider result" do
    AccountSecurity::FeedEntry.create!(
      source: "abuseipdb_blacklist",
      ip_address: "8.8.8.8",
      score: 90,
      generation: "previous",
    )
    provider = instance_double(AccountSecurity::Providers::AbuseIpDb)
    allow(AccountSecurity::Providers::AbuseIpDb).to receive(:new).and_return(provider)
    allow(provider).to receive(:blacklist).and_return(
      AccountSecurity::Providers::AbuseIpDb::Result.new(
        success: true,
        status: 200,
        data: [
          { ip: "1.1.1.1", score: 95 },
          { ip: "9.9.9.9", score: 80 },
        ],
        headers: {},
      ),
    )

    result = described_class.sync_locked!

    expect(result).to include(success: true, entry_count: 2)
    expect(AccountSecurity::FeedEntry.where(source: "abuseipdb_blacklist").pluck(:ip_address).map(&:to_s)).to contain_exactly("1.1.1.1", "9.9.9.9")
    snapshot = AccountSecurity::FeedSnapshot.find_by!(source: "abuseipdb_blacklist")
    expect(snapshot.status).to eq("healthy")
    expect(snapshot.entry_count).to eq(2)
  end
end
