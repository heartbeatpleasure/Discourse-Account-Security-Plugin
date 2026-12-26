# frozen_string_literal: true

require "ipaddr"
require "digest"
require "net/http"
require "openssl"
require "uri"

module ::AccountSecurity
  module Feeds
    module PrivacyNetworks
      module_function

      VPN_ROOT = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn"
      SOURCES = {
        "vpn4" => ["#{VPN_ROOT}/ipv4.txt", 100, 100_000],
        "vpn6" => ["#{VPN_ROOT}/ipv6.txt", 20, 50_000],
        "relay" => ["https://mask-api.icloud.com/egress-ip-ranges.csv", 100, 300_000],
      }.freeze
      MAX_BYTES = 32 * 1024 * 1024
      class InvalidFeed < StandardError; end

      def enabled_sources
        return [] unless SiteSetting.account_security_network_intelligence_enabled
        sources = []
        sources.concat(%w[vpn4 vpn6]) if SiteSetting.account_security_vpn_feed_enabled
        sources << "relay" if SiteSetting.account_security_relay_feed_enabled
        sources
      end

      def sync!(source)
        return unless SOURCES.key?(source) && enabled_sources.include?(source)
        DistributedMutex.synchronize("as-privacy-#{source}", validity: 300) do
          previous = FeedSnapshot.find_by(source: source)
          next if previous&.status == "healthy" && previous.fetched_at && previous.fetched_at.between?(12.hours.ago, Time.zone.now) && previous.entry_count.to_i.positive?
          ranges = parse(source, fetch(URI(SOURCES.fetch(source).first)))
          replace!(source, ranges, previous)
        end
      rescue StandardError => e
        Rails.logger.warn("[account_security] feed=#{source} sync failed class=#{e.class}")
        snapshot = FeedSnapshot.find_or_initialize_by(source: source)
        snapshot.update!(status: "error", error_code: e.class.name.to_s.first(64))
      end

      def fetch(uri)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.verify_hostname = true if http.respond_to?(:verify_hostname=)
        http.min_version = OpenSSL::SSL::TLS1_2_VERSION
        http.open_timeout = 5
        http.read_timeout = 10
        http.max_retries = 0
        request = Net::HTTP::Get.new(uri.request_uri)
        request["Accept-Encoding"] = "identity"
        request["User-Agent"] = "Discourse-Account-Security/#{AccountSecurity::PLUGIN_VERSION}"
        body = +"".b
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 60
        http.request(request) do |r|
          length = r["Content-Length"]
          raise InvalidFeed if length && !length.match?(/\A[0-9]{1,15}\z/)
          raise InvalidFeed unless r.code == "200" && r["Content-Range"].nil? &&
            [nil, "identity"].include?(r["Content-Encoding"]&.downcase) && length.to_i <= MAX_BYTES
          r.read_body do |chunk|
            raise InvalidFeed if body.bytesize + chunk.bytesize > MAX_BYTES ||
              Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
            body << chunk
          end
          raise InvalidFeed if length && body.bytesize != length.to_i
        end
        body
      end

      def parse(source, body)
        _, minimum, maximum = SOURCES.fetch(source)
        ranges = {}
        body.each_line.with_index do |line, index|
          raise InvalidFeed if line.bytesize > 1024 || index >= maximum * 2
          line = line.strip
          next if line.empty? || line.start_with?("#")
          if source == "relay"
            line, country, = line.split(",", 3)
            raise InvalidFeed unless country&.match?(/\A[A-Z]{2}\z/i)
          end
          raise InvalidFeed unless line.match?(%r{\A[\da-fA-F.:]+/\d{1,3}\z})
          ip = IPAddr.new(line)
          raise InvalidFeed if (source == "vpn4" && !ip.ipv4?) || (source == "vpn6" && !ip.ipv6?)
          raise InvalidFeed if ip.prefix < (ip.ipv4? ? 12 : 24)
          raise InvalidFeed unless ip.to_i == IPAddr.new(line.split("/").first).to_i
          raise InvalidFeed unless IpNormalizer.public?(ip) && !ip.ipv4_mapped?
          ranges["#{ip}/#{ip.prefix}"] = true
          raise InvalidFeed if ranges.size > maximum
        end
        raise InvalidFeed if ranges.size < minimum
        ranges.keys.sort
      end

      def replace!(source, ranges, previous)
        count = previous&.entry_count.to_i
        raise InvalidFeed if count.positive? && !ranges.size.between?(count * 0.5, count * 2)
        digest = Digest::SHA256.hexdigest(ranges.join("\n"))
        FeedSnapshot.transaction do
          if previous&.checksum != digest || PrivacyRange.where(source: source).count != ranges.size
            PrivacyRange.where(source: source).delete_all
            ranges.each_slice(1000) do |batch|
              PrivacyRange.insert_all!(batch.map { |cidr| { source: source, network: cidr } })
            end
          end
          (previous || FeedSnapshot.new(source: source)).update!(
            status: "healthy", fetched_at: Time.zone.now, checksum: digest,
            entry_count: ranges.size, error_code: nil,
          )
        end
      end
    end
  end
end
