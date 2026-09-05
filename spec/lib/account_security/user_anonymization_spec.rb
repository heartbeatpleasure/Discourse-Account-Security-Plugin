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
        "familiarity_network" => "8.8.8.8/32",
        "local_abuse_confirmed" => true,
        "threshold_exceeded" => true,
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

    DiscourseEvent.trigger(:user_anonymized, user: user, opts: { anonymize_ip: "0.0.0.0" })

    event.reload
    report.reload
    expect(event.user_id).to be_nil
    expect(event.ip_address.to_s).to eq("0.0.0.0")
    expect(event.ip_intelligence_id).to be_nil
    expect(event.incident_key).to be_nil
    expect(event.context).not_to have_key("familiarity_network")
    expect(report.ip_address.to_s).to eq("0.0.0.0")
  end
end
