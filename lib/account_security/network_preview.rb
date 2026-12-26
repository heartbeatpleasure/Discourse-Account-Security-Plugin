# frozen_string_literal: true

module ::AccountSecurity
  # The preview uses a private instance of the scoring rules. A normal scan
  # never calls this class or sees its labels. Compare against the SAME draft.
  class NetworkPreview
    include AccountCorrelationPolicy

    attr_reader :stats

    def initialize(items)
      feeds = NetworkIntelligence.sources
      ips = items.flat_map do |item|
        data = item.evidence
        next [] unless data.is_a?(Hash)
        details(data).filter_map { |row| row["ip_address"] }
      end
      @labels = NetworkIntelligence.lookup(ips, feeds: feeds)
      @stats = { matched: 0, reduced: 0, lost_strong: 0, confirmed_lower: 0, incomplete: 0,
                 conflicts: 0, sources: feeds.select { |f| f[:status] == "healthy" }.map { |f| f[:key] } }
    end

    def evaluate(data, profile, status)
      shared = Array(data["shared_ip_details"])
      @stats[:incomplete] += 1 if data["shared_exact_ip_count"].to_i > shared.size ||
        (shared.empty? && data["shared_public_ip_count"].to_i.positive?)
      labels = details(data).map { |row| label(row) }.compact.uniq
      @stats[:conflicts] += 1 if labels.delete("conflict")
      baseline = AccountCorrelationPolicy.score_with_breakdown(data, profile: profile)
      return [baseline, data] if labels.empty?

      @stats[:matched] += 1
      copy = data.dup
      if labels.include?("relay")
        removed = []
        %w[shared_ip_details transition_ip_context].each do |key|
          copy[key] = Array(data[key]).map do |row|
            next row unless row.is_a?(Hash) && label(row) == "relay"
            removed << row["ip_address"]
            row.merge("network_kind" => "preview_relay")
          end
        end
        count = data.fetch("scoring_proximity_ip_count_24h", data["auth_proximity_public_ip_within_24h_count"]).to_i
        hits = Array(data["auth_proximity_details"]).count do |row|
          row.is_a?(Hash) && removed.include?(row["ip_address"]) && row["within_24h_count"].to_i.positive?
        end
        copy["scoring_proximity_ip_count_24h"] = [count - hits, 0].max
      end
      result = score_with_breakdown(copy, profile: profile)
      if result[:score] < baseline[:score]
        @stats[:reduced] += 1
        @stats[:confirmed_lower] += 1 if status == "confirmed_duplicate"
        strong = %w[strong very_strong]
        if strong.include?(confidence(baseline[:score], profile: profile)) &&
             !strong.include?(confidence(result[:score], profile: profile))
          @stats[:lost_strong] += 1
        end
      end
      [result, copy]
    end

    private

    def details(data)
      (Array(data["shared_ip_details"]) + Array(data["transition_ip_context"])).grep(Hash)
    end

    def label(row)
      return unless truthy?(row["public"]) && row["network_kind"].blank? && !truthy?(row["trusted"]) && !truthy?(row["tor"])
      values = @labels[row["ip_address"].to_s] || []
      return if values.include?("tor")
      return "conflict" if values.include?("relay") && values.include?("vpn")
      values.first
    end

    def ip_context_factor(detail, profile = nil)
      base = super
      label(detail) == "vpn" ? [base, 0.25].min : base
    end
  end
end
