# frozen_string_literal: true

module ::AccountSecurity
  # Read-only decoration of admin results. Never add these matches to evidence,
  # the trusted network list or the manually reviewed classification table.
  module NetworkIntelligence
    module_function

    FILTERS = %w[vpn relay tor].freeze

    def sources
      enabled = Feeds::PrivacyNetworks.enabled_sources
      if SiteSetting.account_security_network_intelligence_enabled &&
           SiteSetting.account_security_ip_reputation_enabled && SiteSetting.account_security_tor_feed_enabled
        enabled << "tor"
      end
      snapshots = FeedSnapshot.where(source: enabled).index_by(&:source)
      (Feeds::PrivacyNetworks::SOURCES.keys + ["tor"]).map do |key|
        snapshot = snapshots[key]
        fetched = snapshot&.fetched_at
        status =
          if !enabled.include?(key)
            "disabled"
          elsif snapshot&.status == "error"
            "error"
          elsif !fetched
            "pending"
          elsif snapshot.status != "healthy" || snapshot.entry_count.to_i <= 0 || fetched > Time.zone.now
            "error"
          elsif fetched < (key == "tor" ? 6.hours.ago : 48.hours.ago)
            "stale"
          elsif !(key == "tor" ? FeedEntry : PrivacyRange).where(source: key).exists?
            # Empty storage is not evidence that the submitted IP is clear.
            "error"
          else
            "healthy"
          end
        { key: key, status: status, fetched_at: fetched, count: snapshot&.entry_count.to_i }
      end
    end

    def lookup(addresses, feeds: sources)
      result = {}
      available = feeds.filter_map { |row| row[:key] if row[:status] == "healthy" }
      return result if available.empty?
      networks = available - ["tor"]
      addresses.uniq.filter_map { |ip| IpNormalizer.normalize_public(ip) }.each_slice(500) do |ips|
        if available.include?("tor")
          FeedEntry.where(source: "tor", ip_address: ips).pluck(:ip_address).each do |ip|
            (result[ip.to_s] ||= []) << "tor"
          end
        end
        next if networks.empty?
        connection = PrivacyRange.connection
        values = ips.map { |ip| "(#{connection.quote(ip)}::inet)" }.join(",")
        sql = PrivacyRange.sanitize_sql_array([<<~SQL, networks])
          SELECT DISTINCT host(addresses.ip), ranges.source
          FROM (VALUES #{values}) AS addresses(ip)
          JOIN account_security_privacy_ranges ranges ON ranges.network >>= addresses.ip
          WHERE ranges.source IN (?)
        SQL
        connection.select_rows(sql).each do |ip, source|
          (result[ip] ||= []) << (source == "relay" ? "relay" : "vpn")
        end
      end
      result
    rescue ActiveRecord::StatementInvalid => e
      Rails.logger.warn("[account_security] privacy range lookup unavailable class=#{e.class}")
      feeds.each { |f| f[:status] = "error" if f[:status] == "healthy" }
      {}
    end
  end
end
