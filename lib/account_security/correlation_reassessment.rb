# frozen_string_literal: true

module ::AccountSecurity
  module CorrelationReassessment
    module_function

    REVIEWABLE = %w[expected_shared_network dismissed].freeze

    def network_only?(data, score)
      score < ScoringCalibration::DEFAULT_PROFILE.fetch("moderate_threshold") && data["classified_ip_count"].to_i.positive? &&
        data["classified_ip_count"].to_i == data["shared_exact_ip_count"].to_i &&
        data["browser_continuity_count"].to_i.zero? &&
        data["shared_independent_network_count"].to_i.zero? &&
        data["exact_ip_population_complete"] == true
    end

    # Compare against the decision, not against the immediately preceding scan.
    # No extra addresses, tokens or login timestamps are kept in the baseline.
    def snapshot(data, score)
      {
        "score" => score.to_i,
        "revision" => data["scoring_revision"].to_i,
        "switches" => data["browser_account_switch_rapid_count"].to_i,
        "complete" => data["browser_account_switch_history_complete"] == true,
        "public" => data["shared_public_ip_count"].to_i,
        "ip_complete" => data["exact_ip_population_complete"] == true,
        "auth" => data["eligible_auth_network_count"].to_i,
      }
    end

    def reason_for(old, data, score)
      return if score < ScoringCalibration::DEFAULT_PROFILE.fetch("strong_threshold") || old["revision"] != data["scoring_revision"].to_i
      if old["complete"] && data["browser_account_switch_history_complete"] == true &&
          data["max_browser_continuity_users"].to_i == 2 &&
          data["browser_account_switch_rapid_count"].to_i >= old["switches"] + 2
        return "reopened_browser"
      end
      return unless old["ip_complete"] && data["exact_ip_population_complete"] == true
      very_strong = ScoringCalibration::DEFAULT_PROFILE.fetch("very_strong_threshold")
      return unless score >= old["score"] + 15 || (score >= very_strong && old["score"] < very_strong)
      return unless data["shared_public_ip_count"].to_i > old["public"] &&
        data["eligible_auth_network_count"].to_i > old["auth"]
      "reopened_network" if data["untrusted_public_ip_count"].to_i.positive?
    end

    def apply!(pair, data, score)
      previous = pair.evidence || {}
      if pair.status == "open" && previous["reopened_reason"]
        data["reopened_reason"] = previous["reopened_reason"]
      end
      return unless REVIEWABLE.include?(pair.status)

      old = previous["review_baseline"]
      # Older decisions have no reliable snapshot. Seed once without reopening.
      if !old.is_a?(Hash) || old["revision"] != data["scoring_revision"].to_i
        data["review_baseline"] = snapshot(data, score)
        return
      end
      reason = reason_for(old, data, score)
      unless reason
        # A truncated scan must not prevent future reviews. Start that
        # signal's comparison window at the first complete observation.
        if !old["complete"] || !old["ip_complete"]
          current = snapshot(data, score)
          old = old.merge(current.slice("complete", "switches")) if !old["complete"] && current["complete"]
          old = old.merge(current.slice("ip_complete", "public", "auth")) if !old["ip_complete"] && current["ip_complete"]
        end
        data["review_baseline"] = old
        return
      end

      CorrelationReview.create!(
        account_correlation_id: pair.id, action: reason, from_status: pair.status,
        to_status: "open", note: "#{old["score"]} → #{score}",
      )
      data["reopened_reason"] = reason
      pair.status = "open"
    end
  end
end
