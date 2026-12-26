# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::NetworkPreview do
  it "isolates the hypothetical weights and skips conflicting labels" do
    ip = "8.8.8.8"
    detail = { "ip_address" => ip, "public" => true, "user_count" => 2,
               "sources_a" => ["auth_session"], "sources_b" => ["auth_session"] }
    data = { "shared_ip_details" => [detail], "shared_exact_ip_count" => 1,
             "exact_ip_population_complete" => true }
    original = data.deep_dup
    item = Struct.new(:evidence).new(data)
    policy = AccountSecurity::AccountCorrelationPolicy
    baseline = policy.score(data)
    feeds = [{ key: "vpn4", status: "healthy" }, { key: "relay", status: "healthy" }]
    allow(AccountSecurity::NetworkIntelligence).to receive(:sources).and_return(feeds)
    [%w[vpn], %w[relay], %w[vpn relay]].each do |labels|
      allow(AccountSecurity::NetworkIntelligence).to receive(:lookup).and_return({ ip => labels })
      simulation = described_class.new([item])
      result, = simulation.evaluate(data, {}, "confirmed_duplicate")
      if labels.length > 1
        expect(result[:score]).to eq(baseline)
        expect(simulation.stats[:conflicts]).to eq(1)
      else
        expect(result[:score]).to be < baseline
        expect(simulation.stats[:confirmed_lower]).to eq(1)
        expect(result[:score]).to eq(0) if labels == %w[relay]
      end
      expect(data).to eq(original)
      expect(policy.score(data)).to eq(baseline)
    end
  end
end
