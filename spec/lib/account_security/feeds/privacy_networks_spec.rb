# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::Feeds::PrivacyNetworks do
  let(:body) { (0...100).map { |i| "8.8.#{i}.0/24" }.join("\n") }

  it "rejects broad, malformed, wrong-family and truncated feeds" do
    [body + "\n0.0.0.0/0", body + "\n10.1.1.0/24", body + "\n2001:4860::/32", "<html>"].each do |bad|
      expect { described_class.parse("vpn4", bad) }.to raise_error(described_class::InvalidFeed)
    end
  end

  it "retains only the prefix from the Apple CSV" do
    csv = body.lines.map { |row| "#{row.strip},NL,NL-NH,Amsterdam," }.join("\n")
    expect(described_class.parse("relay", csv)).to match_array(body.lines.map(&:strip))
  end

  it "matches nested IPv4 and IPv6 addresses without changing correlation evidence" do
    feeds = %w[vpn4 vpn6 relay].map { |key| { key: key, status: "healthy" } }
    described_class.replace!("vpn4", ["8.8.8.0/24"], nil)
    described_class.replace!("vpn6", ["2001:4860::/32"], nil)
    described_class.replace!("relay", ["8.8.8.0/28"], nil)
    ips = %w[8.8.8.8 8.8.8.255 8.8.9.0 2001:4860::1]
    result = AccountSecurity::NetworkIntelligence.lookup(ips, feeds: feeds)
    expect(result["8.8.8.8"]).to contain_exactly("vpn", "relay")
    expect(result["8.8.8.255"]).to eq(["vpn"])
    expect(result["2001:4860::1"]).to eq(["vpn"])
    expect(result).not_to have_key("8.8.9.0")
    expect(AccountSecurity::NetworkIntelligence.lookup(ips, feeds: [])).to eq({})
  end

  it "keeps the previous ranges on an implausible size change" do
    described_class.replace!("vpn4", described_class.parse("vpn4", body), nil)
    snapshot = AccountSecurity::FeedSnapshot.find_by!(source: "vpn4")
    expect { described_class.replace!("vpn4", ["8.8.9.0/24"], snapshot) }
      .to raise_error(described_class::InvalidFeed)
    expect(AccountSecurity::PrivacyRange.where(source: "vpn4").count).to eq(100)
  end
end
