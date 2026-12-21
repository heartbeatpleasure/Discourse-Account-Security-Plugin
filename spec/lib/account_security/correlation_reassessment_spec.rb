# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::CorrelationReassessment do
  let(:data) do
    {
      "scoring_revision" => 5, "browser_account_switch_history_complete" => true,
      "max_browser_continuity_users" => 2, "browser_account_switch_rapid_count" => 2,
      "exact_ip_population_complete" => true, "shared_public_ip_count" => 1,
      "eligible_auth_network_count" => 1, "untrusted_public_ip_count" => 1,
    }
  end

  it "requires new evidence and never reopens solely on a scoring change" do
    baseline = described_class.snapshot(data, 25)
    expect(described_class.reason_for(baseline, data, 85)).to be_nil
    data["browser_account_switch_rapid_count"] = 4
    expect(described_class.reason_for(baseline, data, 44)).to be_nil
    expect(described_class.reason_for(baseline, data, 45)).to eq("reopened_browser")
    data["scoring_revision"] = 6
    expect(described_class.reason_for(baseline, data, 75)).to be_nil
  end

  it "requires additional authenticated network support and a material increase" do
    baseline = described_class.snapshot(data, 35)
    data["shared_public_ip_count"] = 2
    expect(described_class.reason_for(baseline, data, 60)).to be_nil
    data["eligible_auth_network_count"] = 2
    expect(described_class.reason_for(baseline, data, 49)).to be_nil
    expect(described_class.reason_for(baseline, data, 50)).to eq("reopened_network")
  end
end
