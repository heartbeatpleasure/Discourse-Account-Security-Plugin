# frozen_string_literal: true

require "rails_helper"

RSpec.describe Jobs::AccountSecurityCleanup do
  fab!(:admin)

  before do
    SiteSetting.account_security_event_retention_days = 30
    SiteSetting.account_security_user_network_retention_days = 90
    SiteSetting.account_security_low_risk_cache_retention_days = 30
    SiteSetting.account_security_stats_retention_days = 365
    SiteSetting.account_security_correlation_retention_days = 180
  end

  def old_event(ip:)
    AccountSecurity::RiskEvent.create!(
      ip_address: ip,
      event_type: "auth_failure_cluster",
      severity: "high",
      risk_level: "high",
      evidence_strength: "strong",
      context: {},
      status: "open",
      occurrence_count: 1,
      last_seen_at: 60.days.ago,
      created_at: 60.days.ago,
      updated_at: 60.days.ago,
    )
  end

  def provider_report(event)
    AccountSecurity::ProviderReport.create!(
      risk_event_id: event.id,
      ip_address: event.ip_address,
      provider: "abuseipdb",
      category: "brute_force",
      reported_by_id: admin.id,
      status: "reported",
      provider_status: 200,
      reported_at: 55.days.ago,
      created_at: 55.days.ago,
      updated_at: 55.days.ago,
    )
  end

  it "retains provider reports for exactly as long as their retained Risk Event" do
    event = old_event(ip: "8.8.8.8")
    report = provider_report(event)
    audit = AccountSecurity::RiskEventAudit.create!(
      risk_event_id: event.id,
      actor_user_id: admin.id,
      action: "abuse_reported",
      details: { "provider_report_id" => report.id },
      created_at: 55.days.ago,
    )

    described_class.new.execute({})

    expect(AccountSecurity::RiskEvent.exists?(event.id)).to eq(false)
    expect(AccountSecurity::ProviderReport.exists?(report.id)).to eq(false)
    expect(AccountSecurity::RiskEventAudit.exists?(audit.id)).to eq(false)
  end

  it "retains an old incident while it has been seen within the retention window" do
    event = old_event(ip: "9.9.9.9")
    event.update_columns(last_seen_at: 1.day.ago, updated_at: 1.day.ago)
    report = provider_report(event)
    audit = AccountSecurity::RiskEventAudit.create!(
      risk_event_id: event.id,
      actor_user_id: admin.id,
      action: "abuse_reported",
      details: { "provider_report_id" => report.id },
      created_at: 55.days.ago,
    )

    described_class.new.execute({})

    expect(AccountSecurity::RiskEvent.exists?(event.id)).to eq(true)
    expect(AccountSecurity::ProviderReport.exists?(report.id)).to eq(true)
    expect(AccountSecurity::RiskEventAudit.exists?(audit.id)).to eq(true)
  end

  it "does not remove event/report/audit history while an unreleased plugin-owned block still references the event" do
    event = old_event(ip: "8.8.4.4")
    report = provider_report(event)
    audit = AccountSecurity::RiskEventAudit.create!(
      risk_event_id: event.id,
      actor_user_id: admin.id,
      action: "abuse_reported",
      details: { "provider_report_id" => report.id },
      created_at: 55.days.ago,
    )
    AccountSecurity::TemporaryIpBlock.create!(
      risk_event_id: event.id,
      screened_ip_address_id: 9_999_999,
      ip_address: event.ip_address,
      created_by_id: admin.id,
      expires_at: 1.day.from_now,
      created_at: 55.days.ago,
      updated_at: 55.days.ago,
    )

    described_class.new.execute({})

    expect(AccountSecurity::RiskEvent.exists?(event.id)).to eq(true)
    expect(AccountSecurity::ProviderReport.exists?(report.id)).to eq(true)
    expect(AccountSecurity::RiskEventAudit.exists?(audit.id)).to eq(true)
  end
  it "does not expire provider-report history before its retained Risk Event" do
    SiteSetting.account_security_event_retention_days = 365
    event = old_event(ip: "1.1.1.1")
    event.update_columns(created_at: 220.days.ago, updated_at: 220.days.ago, last_seen_at: 220.days.ago)
    report = provider_report(event)
    report.update_columns(created_at: 200.days.ago, updated_at: 200.days.ago, reported_at: 200.days.ago)
    audit = AccountSecurity::RiskEventAudit.create!(
      risk_event_id: event.id,
      actor_user_id: admin.id,
      action: "abuse_reported",
      details: { "provider_report_id" => report.id },
      created_at: 200.days.ago,
    )

    described_class.new.execute({})

    expect(AccountSecurity::RiskEvent.exists?(event.id)).to eq(true)
    expect(AccountSecurity::ProviderReport.exists?(report.id)).to eq(true)
    expect(AccountSecurity::RiskEventAudit.exists?(audit.id)).to eq(true)
  end



  it "removes pre-upgrade correlation and browser/session identifiers for an already anonymized user" do
    anonymized = Fabricate(:user)
    other = Fabricate(:user)
    now = Time.zone.now
    token_hash = "a" * 64
    signature_hash = "b" * 64

    browser = AccountSecurity::BrowserContinuity.create!(
      user_id: anonymized.id,
      token_hash: token_hash,
      first_seen_at: now,
      last_seen_at: now,
      observation_count: 1,
    )
    observation = AccountSecurity::SessionObservation.create!(
      user_id: anonymized.id,
      ip_address: "8.8.8.8",
      browser_token_hash: token_hash,
      client_signature_hash: signature_hash,
      observed_at: now,
    )
    signature = AccountSecurity::SessionSignature.create!(
      user_id: anonymized.id,
      network_key: "8.8.8.8/32",
      signature_hash: signature_hash,
      first_seen_at: now,
      last_seen_at: now,
      observation_count: 1,
    )
    user_network = AccountSecurity::UserNetwork.create!(
      user_id: anonymized.id,
      address_family: "ipv4",
      network_key: "8.8.8.8/32",
      first_seen_at: now,
      last_seen_at: now,
      successful_login_count: 1,
      registration_origin: false,
    )
    suppression = AccountSecurity::NotificationSuppression.create!(
      user_id: anonymized.id,
      network_key: "8.8.8.8/32",
      created_by_id: anonymized.id,
      expires_at: 1.day.from_now,
    )

    user_a_id, user_b_id = [anonymized.id, other.id].sort
    correlation = AccountSecurity::AccountCorrelation.create!(
      user_a_id: user_a_id,
      user_b_id: user_b_id,
      score: 90,
      confidence: "very_strong",
      status: "confirmed_duplicate",
      primary_user_id: anonymized.id,
      reviewed_by_id: anonymized.id,
      evidence: {},
      first_seen_at: now,
      last_seen_at: now,
    )
    review = AccountSecurity::CorrelationReview.create!(
      account_correlation_id: correlation.id,
      actor_user_id: anonymized.id,
      primary_user_id: anonymized.id,
      action: "status_changed",
      from_status: "open",
      to_status: "confirmed_duplicate",
    )

    event = AccountSecurity::RiskEvent.create!(
      user_id: anonymized.id,
      reviewed_by_id: anonymized.id,
      ip_address: "8.8.4.4",
      event_type: "login_new_network",
      severity: "high",
      risk_level: "high",
      evidence_strength: "strong",
      context: {},
      status: "open",
      last_seen_at: now,
    )
    report = AccountSecurity::ProviderReport.create!(
      risk_event_id: event.id,
      ip_address: event.ip_address,
      provider: "abuseipdb",
      category: "brute_force",
      reported_by_id: anonymized.id,
      status: "reported",
    )
    trusted = AccountSecurity::TrustedNetwork.create!(
      network: "203.0.113.0/24",
      label: "Historical owner",
      reason: "Lifecycle remediation test",
      created_by_id: anonymized.id,
    )

    anonymized.primary_email.update_columns(
      email: "anon#{anonymized.id}#{UserAnonymizer::EMAIL_SUFFIX}",
      normalized_email: "anon#{anonymized.id}#{UserAnonymizer::EMAIL_SUFFIX}",
    )

    described_class.new.execute({})

    expect(AccountSecurity::BrowserContinuity.exists?(browser.id)).to eq(false)
    expect(AccountSecurity::SessionObservation.exists?(observation.id)).to eq(false)
    expect(AccountSecurity::SessionSignature.exists?(signature.id)).to eq(false)
    expect(AccountSecurity::AccountCorrelation.exists?(correlation.id)).to eq(false)
    expect(AccountSecurity::CorrelationReview.exists?(review.id)).to eq(false)

    # Historical anonymization does not tell us whether core was asked to
    # anonymize IP addresses, so IP/network state must not be guessed away.
    expect(AccountSecurity::UserNetwork.exists?(user_network.id)).to eq(true)
    expect(AccountSecurity::NotificationSuppression.exists?(suppression.id)).to eq(true)
    expect(suppression.reload.created_by_id).to be_nil
    expect(event.reload.user_id).to eq(anonymized.id)
    expect(event.reviewed_by_id).to be_nil
    expect(report.reload.reported_by_id).to eq(Discourse::SYSTEM_USER_ID)
    expect(trusted.reload.created_by_id).to eq(Discourse::SYSTEM_USER_ID)
  end

  it "removes pre-upgrade user-bound state whose user no longer exists" do
    stale_user = Fabricate(:user)
    other = Fabricate(:user)
    now = Time.zone.now
    token_hash = "c" * 64
    signature_hash = "d" * 64

    user_network = AccountSecurity::UserNetwork.create!(
      user_id: stale_user.id,
      address_family: "ipv4",
      network_key: "9.9.9.9/32",
      first_seen_at: now,
      last_seen_at: now,
      successful_login_count: 1,
      registration_origin: false,
    )
    browser = AccountSecurity::BrowserContinuity.create!(
      user_id: stale_user.id,
      token_hash: token_hash,
      first_seen_at: now,
      last_seen_at: now,
      observation_count: 1,
    )
    observation = AccountSecurity::SessionObservation.create!(
      user_id: stale_user.id,
      ip_address: "9.9.9.9",
      browser_token_hash: token_hash,
      client_signature_hash: signature_hash,
      observed_at: now,
    )
    signature = AccountSecurity::SessionSignature.create!(
      user_id: stale_user.id,
      network_key: "9.9.9.9/32",
      signature_hash: signature_hash,
      first_seen_at: now,
      last_seen_at: now,
      observation_count: 1,
    )
    suppression = AccountSecurity::NotificationSuppression.create!(
      user_id: stale_user.id,
      network_key: "9.9.9.9/32",
      created_by_id: stale_user.id,
      expires_at: 1.day.from_now,
    )
    user_a_id, user_b_id = [stale_user.id, other.id].sort
    correlation = AccountSecurity::AccountCorrelation.create!(
      user_a_id: user_a_id,
      user_b_id: user_b_id,
      score: 70,
      confidence: "strong",
      status: "confirmed_duplicate",
      evidence: {},
      first_seen_at: now,
      last_seen_at: now,
    )
    event = AccountSecurity::RiskEvent.create!(
      user_id: stale_user.id,
      ip_address: "9.9.9.9",
      event_type: "login_new_network",
      severity: "high",
      risk_level: "high",
      evidence_strength: "strong",
      context: {},
      status: "open",
      last_seen_at: now,
    )

    # Simulate state left by an older release without depending on core user
    # deletion callbacks or foreign-key behavior in the test environment.
    missing_user_id = 0
    user_network.update_columns(user_id: missing_user_id)
    browser.update_columns(user_id: missing_user_id)
    observation.update_columns(user_id: missing_user_id)
    signature.update_columns(user_id: missing_user_id)
    suppression.update_columns(user_id: missing_user_id, created_by_id: missing_user_id)
    correlation.update_columns(user_a_id: missing_user_id, user_b_id: other.id)
    event.update_columns(user_id: missing_user_id)

    described_class.new.execute({})

    expect(AccountSecurity::UserNetwork.exists?(user_network.id)).to eq(false)
    expect(AccountSecurity::BrowserContinuity.exists?(browser.id)).to eq(false)
    expect(AccountSecurity::SessionObservation.exists?(observation.id)).to eq(false)
    expect(AccountSecurity::SessionSignature.exists?(signature.id)).to eq(false)
    expect(AccountSecurity::NotificationSuppression.exists?(suppression.id)).to eq(false)
    expect(AccountSecurity::AccountCorrelation.exists?(correlation.id)).to eq(false)
    expect(event.reload.user_id).to be_nil
  end

end
