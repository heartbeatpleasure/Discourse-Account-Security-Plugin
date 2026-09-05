# frozen_string_literal: true

require "rails_helper"

RSpec.describe "Account Security user anonymization" do
  fab!(:user)
  fab!(:admin)

  it "replaces plugin-owned historical IP links when Discourse requests IP anonymization" do
    intelligence = AccountSecurity::IpIntelligence.create!(
      ip_address: "8.8.8.8",
      risk_level: "high",
      evidence_strength: "strong",
      primary_score: 80,
      is_tor: false,
      local_blacklist_match: false,
      first_seen_at: 2.days.ago,
      last_seen_at: Time.zone.now,
      source_summary: {},
    )
    event = AccountSecurity::RiskEvent.create!(
      user_id: user.id,
      ip_address: "8.8.8.8",
      event_type: "auth_failure_cluster",
      severity: "high",
      risk_level: "high",
      evidence_strength: "corroborated",
      ip_intelligence_id: intelligence.id,
      incident_key: "original-incident-key",
      context: {
        "new_network" => true,
        "familiarity_network" => "8.8.8.8/32",
        "usage_type" => "Data Center/Web Hosting/Transit",
        "is_tor" => true,
        "local_blacklist_match" => true,
        "local_abuse_confirmed" => true,
        "threshold_exceeded" => true,
      },
      intelligence_snapshot: {
        "version" => 1,
        "captured_at" => 1.hour.ago.iso8601,
        "provider_data_available" => true,
        "risk_level" => "high",
        "evidence_strength" => "corroborated",
        "primary_score" => 80,
        "total_reports" => 9,
        "distinct_reporters" => 4,
        "usage_type" => "Data Center/Web Hosting/Transit",
        "isp" => "Original ISP",
        "domain" => "original.example",
        "country_code" => "US",
        "is_tor" => true,
        "local_blacklist_match" => true,
      },
      status: "open",
    )
    report = AccountSecurity::ProviderReport.create!(
      risk_event_id: event.id,
      ip_address: "8.8.8.8",
      provider: "abuseipdb",
      category: "brute_force",
      reported_by_id: admin.id,
      status: "reported",
    )

    released_block = AccountSecurity::TemporaryIpBlock.create!(
      risk_event_id: event.id,
      screened_ip_address_id: 9_000_001,
      ip_address: "8.8.8.8",
      created_by_id: admin.id,
      expires_at: 2.hours.ago,
      released_at: 1.hour.ago,
      release_reason: "expired",
    )

    # Lifecycle privacy cleanup must not depend on the feature being enabled.
    SiteSetting.account_security_enabled = false
    DiscourseEvent.trigger(:user_anonymized, user: user, opts: { anonymize_ip: "0.0.0.0" })

    event.reload
    report.reload
    released_block.reload
    expect(event.user_id).to be_nil
    expect(event.ip_address.to_s).to eq("0.0.0.0")
    expect(event.ip_intelligence_id).to be_nil
    expect(event.incident_key).to be_nil
    expect(event.context).not_to have_key("new_network")
    expect(event.context).not_to have_key("familiarity_network")
    expect(event.context).not_to have_key("usage_type")
    expect(event.context).not_to have_key("is_tor")
    expect(event.context).not_to have_key("local_blacklist_match")
    expect(event.context["ip_anonymized"]).to eq(true)
    expect(event.context["local_abuse_confirmed"]).to eq(true)
    expect(event.intelligence_snapshot).to include(
      "version" => 1,
      "risk_level" => "high",
      "evidence_strength" => "corroborated",
      "provider_data_available" => false,
    )
    expect(event.intelligence_snapshot).not_to have_key("primary_score")
    expect(event.intelligence_snapshot).not_to have_key("total_reports")
    expect(event.intelligence_snapshot).not_to have_key("isp")
    expect(event.intelligence_snapshot).not_to have_key("domain")
    expect(event.intelligence_snapshot).not_to have_key("country_code")
    expect(event.intelligence_snapshot).not_to have_key("is_tor")
    expect(event.intelligence_snapshot).not_to have_key("local_blacklist_match")
    expect(report.ip_address.to_s).to eq("0.0.0.0")
    expect(released_block.ip_address.to_s).to eq("0.0.0.0")
    expect(released_block.created_by_id).to be_nil
  end

  it "cleans user references on destruction even when the feature is disabled" do
    event = AccountSecurity::RiskEvent.create!(
      user_id: user.id,
      ip_address: "8.8.4.4",
      event_type: "login_new_network",
      severity: "elevated",
      risk_level: "elevated",
      evidence_strength: "moderate",
      context: {},
      status: "open",
    )

    trusted = AccountSecurity::TrustedNetwork.create!(
      network: "203.0.113.0/24",
      label: "Lifecycle test",
      reason: "Verify creator reassignment",
      created_by_id: user.id,
    )
    report = AccountSecurity::ProviderReport.create!(
      risk_event_id: event.id,
      ip_address: "8.8.4.4",
      provider: "abuseipdb",
      category: "brute_force",
      reported_by_id: user.id,
      status: "reported",
    )

    SiteSetting.account_security_enabled = false
    DiscourseEvent.trigger(:user_destroyed, user)

    expect(event.reload.user_id).to be_nil
    expect(trusted.reload.created_by_id).to eq(Discourse::SYSTEM_USER_ID)
    expect(report.reload.reported_by_id).to eq(Discourse::SYSTEM_USER_ID)
  end
end
