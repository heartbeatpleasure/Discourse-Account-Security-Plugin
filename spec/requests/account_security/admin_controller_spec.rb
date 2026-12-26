# frozen_string_literal: true
require "rails_helper"

RSpec.describe AccountSecurity::AdminController do
  fab!(:admin)
  fab!(:user)

  it "keeps all JSON administration endpoints administrator-only" do
    sign_in(user)
    [
      [:get, "/admin/plugins/account-security/overview.json", {}],
      [:get, "/admin/plugins/account-security/events.json", {}],
      [:get, "/admin/plugins/account-security/events/1.json", {}],
      [:put, "/admin/plugins/account-security/events/1.json", { status: "acknowledged" }],
      [:post, "/admin/plugins/account-security/events/1/refresh.json", {}],
      [:post, "/admin/plugins/account-security/events/1/user-note.json", { confirmed: true }],
      [:post, "/admin/plugins/account-security/events/1/temporary-block.json", { confirmed: true, duration_minutes: 60 }],
      [:delete, "/admin/plugins/account-security/events/1/temporary-block.json", {}],
      [:post, "/admin/plugins/account-security/events/1/notification-suppression.json", { duration_hours: 24 }],
      [:delete, "/admin/plugins/account-security/events/1/notification-suppression.json", {}],
      [:post, "/admin/plugins/account-security/lookup.json", { account_security_ip: "8.8.8.8" }],
      [:get, "/admin/plugins/account-security/correlations.json", {}],
      [:get, "/admin/plugins/account-security/correlations/impersonation-audit.json", {}],
      [:get, "/admin/plugins/account-security/correlations/groups.json", {}],
      [:get, "/admin/plugins/account-security/correlations/networks.json", {}],
      [:post, "/admin/plugins/account-security/correlations/networks.json", {}],
      [:delete, "/admin/plugins/account-security/correlations/networks/1.json", { confirmed: true }],
      [:get, "/admin/plugins/account-security/correlations/shared-ips.json", {}],
      [:get, "/admin/plugins/account-security/correlations/scan-status.json", {}],
      [:get, "/admin/plugins/account-security/scoring-calibration.json", {}],
      [:put, "/admin/plugins/account-security/scoring-calibration.json", { profile: {} }],
      [:delete, "/admin/plugins/account-security/scoring-calibration.json", {}],
      [:post, "/admin/plugins/account-security/scoring-calibration/preview.json", { profile: {} }],
      [:put, "/admin/plugins/account-security/correlations/1.json", { status: "monitor" }],
      [:post, "/admin/plugins/account-security/correlations/1/duplicate-user-note.json", { confirmed: true }],
      [:post, "/admin/plugins/account-security/correlations/rebuild.json", {}],
      [:get, "/admin/plugins/account-security/trusted-networks.json", {}],
      [:post, "/admin/plugins/account-security/trusted-networks.json", { account_security_network: "8.8.8.8/32", label: "test", reason: "test" }],
      [:delete, "/admin/plugins/account-security/trusted-networks/1.json", {}],
      [:get, "/admin/plugins/account-security/health.json", {}],
      [:post, "/admin/plugins/account-security/health/test.json", {}],
      [:post, "/admin/plugins/account-security/health/reset-circuit.json", {}],
      [:post, "/admin/plugins/account-security/health/sync-feed.json", { source: "tor" }],
      [:get, "/admin/plugins/account-security/statistics.json", {}],
      [:post, "/admin/plugins/account-security/report.json", { event_id: 1, confirmed: true }],
    ].each do |method, path, params|
      public_send(method, path, params: params)
      expect(response.status).to eq(404).or eq(403), "expected #{method.upcase} #{path} to be admin-only"
    end
  end

  it "does not serialize the AbuseIPDB API key from Health" do
    SiteSetting.account_security_abuseipdb_api_key = "super-secret-test-key"
    sign_in(admin)
    get "/admin/plugins/account-security/health.json"
    expect(response.status).to eq(200)
    expect(response.headers["Cache-Control"]).to include("no-store")
    expect(response.body).not_to include("super-secret-test-key")
    rows = response.parsed_body.fetch("intelligence_sources")
    expect(rows.map { |row| row.fetch("key") }).to contain_exactly("vpn4", "vpn6", "relay", "tor")
    rows.each do |row|
      expect(row.keys - %w[key status count fetched_at]).to be_empty
    end
  end

  it "does not permit provider abuse reporting while the setting is disabled" do
    SiteSetting.account_security_abuse_reporting_enabled = false
    sign_in(admin)
    post "/admin/plugins/account-security/report.json", params: { event_id: 1, confirmed: true }
    expect(response.status).to eq(403).or eq(400)
    expect(AccountSecurity::ProviderReport.count).to eq(0)
  end

  it "does not expose a second account-correlation schedule mutation endpoint" do
    sign_in(admin)

    put "/admin/plugins/account-security/correlations/schedule.json",
        params: { frequency: "weekly", time: "11:00", weekday: "monday" }

    expect(response.status).to eq(404)
  end

  it "returns a lightweight live correlation-scan status for administrators" do
    sign_in(admin)
    allow(AccountSecurity::AccountCorrelationScanner).to receive(:status).and_return(
      state: "running",
      pairs_processed: 250,
      diagnostics: {
        total_pairs_processed: 250,
        large_ip_group_summaries: [{ ip_address: "8.8.8.8", user_count: 25 }],
      },
    )

    get "/admin/plugins/account-security/correlations/scan-status.json"

    expect(response.status).to eq(200)
    expect(response.parsed_body.dig("scan", "state")).to eq("running")
    expect(response.parsed_body.dig("scan", "pairs_processed")).to eq(250)
    expect(response.parsed_body.dig("scan", "diagnostics", "total_pairs_processed")).to eq(250)
    expect(response.parsed_body.dig("scan", "diagnostics")).not_to have_key("large_ip_group_summaries")
  end

  it "requires explicit confirmation before classifying a correlation as a confirmed duplicate" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    first = Fabricate(:user)
    second = Fabricate(:user)
    correlation = AccountSecurity::AccountCorrelation.create!(
      user_a_id: [first.id, second.id].min,
      user_b_id: [first.id, second.id].max,
      score: 80,
      confidence: "very_strong",
      status: "open",
      evidence: {},
      first_seen_at: Time.zone.now,
      last_seen_at: Time.zone.now,
    )

    sign_in(admin)
    put "/admin/plugins/account-security/correlations/#{correlation.id}.json",
        params: { status: "confirmed_duplicate", review_note: "Independent duplicate review." }

    expect(response.status).to eq(400)
    expect(correlation.reload.status).to eq("open")
  end

  it "requires explicit confirmation before a duplicate-account User Note action" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    first = Fabricate(:user)
    second = Fabricate(:user)
    user_a_id, user_b_id = [first.id, second.id].sort
    correlation = AccountSecurity::AccountCorrelation.create!(
      user_a_id: user_a_id,
      user_b_id: user_b_id,
      score: 80,
      confidence: "very_strong",
      status: "confirmed_duplicate",
      primary_user_id: user_a_id,
      evidence: {},
      first_seen_at: Time.zone.now,
      last_seen_at: Time.zone.now,
    )

    sign_in(admin)
    post "/admin/plugins/account-security/correlations/#{correlation.id}/duplicate-user-note.json"

    expect(response.status).to eq(400)
    expect(
      AccountSecurity::CorrelationReview.where(
        account_correlation_id: correlation.id,
        action: "duplicate_user_note_added",
      ).count,
    ).to eq(0)
  end

  it "returns policy-action state with a confirmed duplicate pair" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    first = Fabricate(:user)
    second = Fabricate(:user)
    user_a_id, user_b_id = [first.id, second.id].sort
    correlation = AccountSecurity::AccountCorrelation.create!(
      user_a_id: user_a_id,
      user_b_id: user_b_id,
      score: 80,
      confidence: "very_strong",
      status: "confirmed_duplicate",
      primary_user_id: user_a_id,
      evidence: {},
      first_seen_at: Time.zone.now,
      last_seen_at: Time.zone.now,
    )

    sign_in(admin)
    get "/admin/plugins/account-security/correlations.json", params: { status: "confirmed_duplicate" }

    expect(response.status).to eq(200)
    item = response.parsed_body.fetch("items").find { |entry| entry["id"] == correlation.id }
    expect(item).to be_present
    expect(item.dig("policy_actions", "available")).to eq(true)
    expect(item.dig("policy_actions", "ready")).to eq(true)
    expect(item.dig("policy_actions", "primary_user_id")).to eq(user_a_id)
    expect(item.dig("policy_actions", "additional_user_id")).to eq(user_b_id)
  end

  it "stores correlation investigation history and an optional account to keep" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    first = Fabricate(:user)
    second = Fabricate(:user)
    user_a_id, user_b_id = [first.id, second.id].sort
    correlation = AccountSecurity::AccountCorrelation.create!(
      user_a_id: user_a_id,
      user_b_id: user_b_id,
      score: 80,
      confidence: "very_strong",
      status: "open",
      evidence: {},
      first_seen_at: Time.zone.now,
      last_seen_at: Time.zone.now,
    )

    sign_in(admin)
    put "/admin/plugins/account-security/correlations/#{correlation.id}.json",
        params: {
          status: "confirmed_duplicate",
          review_note: "Staff independently confirmed both accounts belong to the same member.",
          primary_user_id: user_a_id,
          confirmed: true,
        }

    expect(response.status).to eq(200)
    correlation.reload
    expect(correlation.status).to eq("confirmed_duplicate")
    expect(correlation.primary_user_id).to eq(user_a_id)
    expect(correlation.reviewed_by_id).to eq(admin.id)
    expect(AccountSecurity::CorrelationReview.where(account_correlation_id: correlation.id).count).to eq(1)
    payload = response.parsed_body["item"]
    expect(payload["review_history"].length).to eq(1)
    expect(payload["primary_user"]["id"]).to eq(user_a_id)
  end


  it "returns derived account groups while keeping pair records individually reviewable" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    first = Fabricate(:user)
    second = Fabricate(:user)
    third = Fabricate(:user)
    users = [first, second, third]
    pair_ids = []

    [[first, second], [first, third], [second, third]].each do |left, right|
      user_a_id, user_b_id = [left.id, right.id].sort
      pair_ids << AccountSecurity::AccountCorrelation.create!(
        user_a_id: user_a_id,
        user_b_id: user_b_id,
        score: 50,
        confidence: "strong",
        status: "open",
        evidence: {
          "shared_exact_ip_count" => 1,
          "shared_public_ip_count" => 1,
          "shared_registration_ip" => true,
          "shared_ip_details" => [
            {
              "ip_address" => "8.8.8.8",
              "public" => true,
              "sources_a" => ["registration"],
              "sources_b" => ["registration"],
            },
          ],
        },
        first_seen_at: Time.zone.now,
        last_seen_at: Time.zone.now,
      ).id
    end

    allow(AccountSecurity::NetworkContext).to receive(:for_ip).and_return(
      ip_address: "8.8.8.8",
      public: true,
      maxmind: {},
      sources: [],
    )

    sign_in(admin)
    get "/admin/plugins/account-security/correlations.json"

    expect(response.status).to eq(200)
    group = response.parsed_body.fetch("account_groups").first
    expect(group).to be_present
    expect(group["account_count"]).to eq(3)
    expect(group["relation_count"]).to eq(3)
    expect(group["possible_relation_count"]).to eq(3)
    expect(group["accounts"].map { |entry| entry["id"] }).to match_array(users.map(&:id))
    expect(response.parsed_body.fetch("items").map { |entry| entry["id"] }).to include(*pair_ids)
    expect(response.parsed_body.fetch("items").all? { |entry| entry["account_group_key"] == group["key"] }).to eq(true)
  end


  it "serializes local network context without MaxMind coordinates" do
    sign_in(admin)
    allow(AccountSecurity::AssessmentService).to receive(:call).and_return(
      AccountSecurity::AssessmentService::Result.new(
        success: true,
        reason: "local_context",
        source: "local",
      ),
    )
    allow(AccountSecurity::NetworkContext).to receive(:for_ip).and_return(
      ip_address: "8.8.8.8",
      public: true,
      maxmind: {
        source: "discourse_geolite2",
        asn: 15_169,
        organization: "Example Network",
        country_code: "US",
        location: "United States",
        latitude: 37.4,
        longitude: -122.1,
        geoname_ids: [1, 2, 3],
      },
    )

    post "/admin/plugins/account-security/lookup.json",
         params: { account_security_ip: "8.8.8.8" }

    expect(response.status).to eq(200)
    maxmind = response.parsed_body.dig("network_context", "maxmind")
    expect(maxmind).to include(
      "source" => "discourse_geolite2",
      "asn" => 15_169,
      "organization" => "Example Network",
    )
    expect(maxmind).not_to have_key("latitude")
    expect(maxmind).not_to have_key("longitude")
    expect(maxmind).not_to have_key("geoname_ids")
  end

  it "previews and stores a calibration draft without changing live correlation records" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    first = Fabricate(:user)
    second = Fabricate(:user)
    user_a_id, user_b_id = [first.id, second.id].sort
    evidence = {
      "browser_continuity_count" => 1,
      "max_browser_continuity_users" => 2,
    }
    live_score = AccountSecurity::AccountCorrelationPolicy.score(evidence)
    correlation = AccountSecurity::AccountCorrelation.create!(
      user_a_id: user_a_id,
      user_b_id: user_b_id,
      score: live_score,
      confidence: AccountSecurity::AccountCorrelationPolicy.confidence(live_score),
      status: "open",
      evidence: evidence,
      first_seen_at: Time.zone.now,
      last_seen_at: Time.zone.now,
    )

    sign_in(admin)
    draft = AccountSecurity::ScoringCalibration::DEFAULT_PROFILE.merge(
      "browser_base_points" => 35,
      "browser_cap" => 45,
    )

    put "/admin/plugins/account-security/scoring-calibration.json", params: { profile: draft }
    expect(response.status).to eq(200)
    expect(response.parsed_body["preview_only"]).to eq(true)
    expect(response.parsed_body.dig("draft_profile", "browser_base_points")).to eq(35)

    post "/admin/plugins/account-security/scoring-calibration/preview.json",
         params: { profile: draft, limit: 100 }
    expect(response.status).to eq(200)
    preview = response.parsed_body
    expect(preview["preview_only"]).to eq(true)
    change = preview.fetch("largest_changes").find { |row| row["id"] == correlation.id }
    expect(change).to be_present
    expect(change["preview_score"]).to be > live_score
    expect(change["preview_breakdown"]).to be_present
    expect(preview.dig("review_matrix", "open")).to be_present
    expect(preview.dig("review_matrix", "open").values.sum).to eq(1)

    correlation.reload
    expect(correlation.score).to eq(live_score)
    expect(correlation.confidence).to eq(AccountSecurity::AccountCorrelationPolicy.confidence(live_score))
  end


  it "treats correlation search text as data rather than SQL" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    first = Fabricate(:user)
    second = Fabricate(:user)
    user_a_id, user_b_id = [first.id, second.id].sort
    AccountSecurity::AccountCorrelation.create!(
      user_a_id: user_a_id,
      user_b_id: user_b_id,
      score: 50,
      confidence: "strong",
      status: "open",
      evidence: {},
      first_seen_at: Time.zone.now,
      last_seen_at: Time.zone.now,
    )

    sign_in(admin)
    get "/admin/plugins/account-security/correlations.json",
        params: { search: "%') OR 1=1 --" }

    expect(response.status).to eq(200)
    expect(response.parsed_body["total"]).to eq(0)
    expect(AccountSecurity::AccountCorrelation.count).to eq(1)
  end

end

RSpec.describe AccountSecurity::AdminController, "v0.21 functional completion" do
  fab!(:admin)

  before do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    SiteSetting.account_security_user_notes_enabled = false
    SiteSetting.account_security_staff_notifications_enabled = false
  end

  def correlation_between(left, right, score: 50, confidence: "strong", status: "open", ip: "8.8.8.8")
    user_a_id, user_b_id = [left.id, right.id].sort
    AccountSecurity::AccountCorrelation.create!(
      user_a_id: user_a_id,
      user_b_id: user_b_id,
      score: score,
      confidence: confidence,
      status: status,
      evidence: {
        "shared_exact_ip_count" => 1,
        "shared_public_ip_count" => 1,
        "shared_ip_details" => [
          {
            "ip_address" => ip,
            "public" => true,
            "sources_a" => ["registration"],
            "sources_b" => ["registration"],
          },
        ],
      },
      first_seen_at: Time.zone.now,
      last_seen_at: Time.zone.now,
    )
  end

  it "serves Account Groups independently from the currently loaded pair page" do
    users = 3.times.map { Fabricate(:user) }
    correlation_between(users[0], users[1])
    correlation_between(users[0], users[2])
    correlation_between(users[1], users[2])

    sign_in(admin)
    get "/admin/plugins/account-security/correlations/groups.json", params: { page: 1 }

    expect(response.status).to eq(200)
    expect(response.parsed_body["total"]).to eq(1)
    group = response.parsed_body.fetch("account_groups").first
    expect(group.fetch("accounts").map { |row| row["id"] }.sort).to eq(users.map(&:id).sort)
    expect(group.fetch("pairs").length).to eq(3)
  end

  it "keeps a derived Account Group complete when a username filter matches one direct relationship" do
    first = Fabricate(:user)
    middle = Fabricate(:user)
    last = Fabricate(:user)
    correlation_between(first, middle)
    correlation_between(middle, last)

    sign_in(admin)
    get "/admin/plugins/account-security/correlations/groups.json",
        params: { page: 1, search: first.username }

    expect(response.status).to eq(200)
    expect(response.parsed_body["total"]).to eq(1)
    group = response.parsed_body.fetch("account_groups").first
    expect(group.fetch("accounts").map { |row| row["id"] }.sort).to eq([first.id, middle.id, last.id].sort)
    expect(group.fetch("pairs").length).to eq(2)
  end

  it "serves Shared IP groups for two or more accounts from local IP evidence even when no pair record was expanded" do
    users = 2.times.map { Fabricate(:user) }
    users.each do |user|
      user.update_columns(registration_ip_address: "10.42.0.1", ip_address: "10.42.0.1")
    end

    expect(AccountSecurity::AccountCorrelation.count).to eq(0)
    sign_in(admin)
    get "/admin/plugins/account-security/correlations/shared-ips.json", params: { page: 1 }

    expect(response.status).to eq(200)
    group = response.parsed_body.fetch("shared_ip_groups").find { |row| row["ip_address"] == "10.42.0.1" }
    expect(group).to be_present
    expect(group["total_accounts"]).to eq(2)
    expect(group["pairs"]).to eq([])
  end

  it "can fetch an exact notification-deeplink pair without depending on pagination or the active filters" do
    first = Fabricate(:user)
    second = Fabricate(:user)
    pair = correlation_between(first, second)

    sign_in(admin)
    get "/admin/plugins/account-security/correlations.json",
        params: { pair_id: pair.id, search: "definitely-not-a-match", page: 99, include_group_context: false }

    expect(response.status).to eq(200)
    expect(response.parsed_body["total"]).to eq(1)
    expect(response.parsed_body.dig("items", 0, "id")).to eq(pair.id)
  end

  it "returns immutable event-time intelligence separately from current provider intelligence and audit history" do
    user = Fabricate(:user)
    intelligence = AccountSecurity::IpIntelligence.create!(
      ip_address: "9.9.9.9",
      risk_level: "high",
      evidence_strength: "strong",
      primary_score: 81,
      total_reports: 11,
      distinct_reporters: 5,
      first_seen_at: Time.zone.now,
      last_seen_at: Time.zone.now,
      provider_checked_at: Time.zone.now,
      next_check_after: 1.hour.from_now,
    )
    event = AccountSecurity::EventRecorder.record!(
      user: user,
      ip: "9.9.9.9",
      intelligence: intelligence,
      trigger: "login",
      new_network: true,
      familiarity_network: "9.9.9.9/32",
    )
    intelligence.update!(primary_score: 20, total_reports: 2)

    sign_in(admin)
    get "/admin/plugins/account-security/events/#{event.id}.json"

    expect(response.status).to eq(200)
    expect(response.parsed_body.dig("intelligence_snapshot", "primary_score")).to eq(81)
    expect(response.parsed_body.dig("intelligence", "primary_score")).to eq(20)
    expect(response.parsed_body.fetch("audit_history").map { |row| row["action"] }).to include("event_created")

    put "/admin/plugins/account-security/events/#{event.id}.json",
        params: { status: "monitor", resolution_reason: "Continue observing." }
    expect(response.status).to eq(200)

    get "/admin/plugins/account-security/events/#{event.id}.json"
    actions = response.parsed_body.fetch("audit_history").map { |row| row["action"] }
    expect(actions).to include("review_changed", "event_created")
  end

  it "paginates and searches Trusted Networks instead of silently cutting the list at 500" do
    51.times do |index|
      AccountSecurity::TrustedNetwork.create!(
        network: "10.200.#{index / 250}.#{(index % 250) + 1}/32",
        label: index == 50 ? "Special office network" : "Network #{index}",
        reason: "Test #{index}",
        scope: "bypass_lookup_and_enforcement",
        created_by_id: admin.id,
      )
    end

    sign_in(admin)
    get "/admin/plugins/account-security/trusted-networks.json", params: { page: 1 }
    expect(response.status).to eq(200)
    expect(response.parsed_body["total"]).to eq(51)
    expect(response.parsed_body["items"].length).to eq(50)

    get "/admin/plugins/account-security/trusted-networks.json", params: { page: 2 }
    expect(response.parsed_body["items"].length).to eq(1)

    get "/admin/plugins/account-security/trusted-networks.json", params: { search: "special office" }
    expect(response.parsed_body["total"]).to eq(1)
    expect(response.parsed_body.dig("items", 0, "label")).to eq("Special office network")
  end

  it "does not impose the old 100-user ceiling on username matches" do
    relation = instance_double(ActiveRecord::Relation)
    expect(User).to receive(:where).with("username_lower LIKE ?", "%needle%").and_return(relation)
    expect(relation).to receive(:pluck).with(:id).and_return((1..150).to_a)

    ids = described_class.new.send(:matching_correlation_user_ids, "needle")
    expect(ids.length).to eq(150)
  end


  it "does not make an old incident look newly observed when intelligence is manually refreshed" do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_ip_reputation_enabled = true
    intelligence = AccountSecurity::IpIntelligence.create!(
      ip_address: "8.8.8.8",
      risk_level: "critical",
      evidence_strength: "strong",
      primary_score: 95,
      is_tor: false,
      local_blacklist_match: false,
      first_seen_at: 10.days.ago,
      last_seen_at: Time.zone.now,
      provider_checked_at: Time.zone.now,
      source_summary: {},
    )
    observed_at = 20.days.ago.change(usec: 0)
    event = AccountSecurity::RiskEvent.create!(
      ip_address: "8.8.8.8",
      event_type: "login_new_network",
      severity: "elevated",
      risk_level: "elevated",
      evidence_strength: "moderate",
      context: {},
      status: "open",
      last_seen_at: observed_at,
    )
    result = AccountSecurity::AssessmentService::Result.new(
      success: true,
      intelligence: intelligence,
      source: "abuseipdb",
    )
    allow(AccountSecurity::AssessmentService).to receive(:call).and_return(result)
    allow(AccountSecurity::IncidentNotifier).to receive(:notify_if_needed!)

    sign_in(admin)
    post "/admin/plugins/account-security/events/#{event.id}/refresh.json"

    expect(response.status).to eq(200)
    event.reload
    expect(event.risk_level).to eq("critical")
    expect(event.severity).to eq("critical")
    expect(event.ip_intelligence_id).to eq(intelligence.id)
    expect(event.last_seen_at.to_i).to eq(observed_at.to_i)
  end


  it "classifies only individual public IPs, independently of trusted networks" do
    sign_in(admin)
    path = "/admin/plugins/account-security/correlations/networks.json"
    values = { kind: "vpn", description: "Test provider", days: 90, confirmed: true }
    ["10.0.0.1", "8.8.8.8/24", "invalid"].each do |ip|
      post path, params: values.merge(ip_address: ip)
      expect(response.status).to eq(400)
    end
    expect { post path, params: values.merge(ip_address: "8.8.8.8") }
      .not_to change(AccountSecurity::TrustedNetwork, :count)
    expect(response.status).to eq(200)
    get path
    row = response.parsed_body.fetch("items").first
    expect(row.fetch("kind")).to eq("vpn")
    expect(AccountSecurity::CoreIpEvidence.context_for("8.8.8.8")[:network_kind]).to eq("vpn")
    delete "/admin/plugins/account-security/correlations/networks/#{row["id"]}.json", params: { confirmed: true }
    expect(response.status).to eq(200)
    expect(AccountSecurity::CoreIpEvidence.context_for("8.8.8.8")[:network_kind]).to be_nil
  end

  it "rejects impersonated administration before reading or changing security data" do
    sign_in(admin)
    allow(AccountSecurity::IdentityEvidence).to receive(:impersonating?).and_return(true)
    expect(AccountSecurity::AssessmentService).not_to receive(:call)
    get "/admin/plugins/account-security/overview.json"
    expect(response.status).to be_in([403, 404])
    post "/admin/plugins/account-security/lookup.json", params: { account_security_ip: "8.8.8.8" }
    expect(response.status).to be_in([403, 404])
  end

  it "accepts only positive decimal identifiers within the database range" do
    endpoint = described_class.new
    expect(endpoint.send(:positive_integer_value, "10")).to eq(10)
    [0, -1, 1.1, "010", "0x10", "1e2", "9223372036854775808", ["1"]].each do |id|
      expect(endpoint.send(:positive_integer_value, id)).to be_nil
    end
  end
end
