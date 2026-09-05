# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::SessionSignatureRecorder do
  fab!(:user)

  before do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
  end

  it "stores only a site-local HMAC of the user agent" do
    user_agent = "Mozilla/5.0 AccountSecurityTest/1.0"
    token = UserAuthToken.generate!(
      user_id: user.id,
      user_agent: user_agent,
      client_ip: "8.8.8.8",
    )

    record = described_class.record_from_token!(
      user: user,
      token_id: token.id,
      ip: "8.8.8.8",
    )

    expect(record).to be_present
    expect(record.signature_hash).to match(/\A[0-9a-f]{64}\z/)
    expect(record.signature_hash).not_to include("AccountSecurityTest")
    expect(AccountSecurity::SessionSignature.column_names).not_to include("user_agent")
  end

  it "refuses to associate a token with a different observed IP" do
    token = UserAuthToken.generate!(
      user_id: user.id,
      user_agent: "Mozilla/5.0",
      client_ip: "8.8.8.8",
    )

    expect(
      described_class.record_from_token!(user: user, token_id: token.id, ip: "1.1.1.1"),
    ).to be_nil
    expect(AccountSecurity::SessionSignature.count).to eq(0)
  end
  it "keeps oversized multibyte user agents bounded and valid before hashing" do
    normalized = described_class.normalize_user_agent("é" * 700)

    expect(normalized).to be_present
    expect(normalized).to be_valid_encoding
    expect(normalized.bytesize).to be <= described_class::MAX_USER_AGENT_BYTES
    expect(described_class.signature_for("é" * 700)).to match(/\A[0-9a-f]{64}\z/)
  end


  it "serializes stale concurrent-style updates and preserves the full time span" do
    record = AccountSecurity::SessionSignature.create!(
      user_id: user.id,
      network_key: "8.8.8.8/32",
      signature_hash: "c" * 64,
      first_seen_at: Time.zone.now,
      last_seen_at: Time.zone.now,
      observation_count: 1,
    )
    stale_a = AccountSecurity::SessionSignature.find(record.id)
    stale_b = AccountSecurity::SessionSignature.find(record.id)
    earlier = 1.day.ago
    later = 1.day.from_now

    described_class.update_existing_record!(stale_a, later, increment_existing: true)
    described_class.update_existing_record!(stale_b, earlier, increment_existing: true)

    record.reload
    expect(record.observation_count).to eq(3)
    expect(record.first_seen_at).to be <= earlier
    expect(record.last_seen_at).to be >= later
  end

end
