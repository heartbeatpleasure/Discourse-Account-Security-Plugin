# frozen_string_literal: true

module ::AccountSecurity
  class EvidenceExclusion < ActiveRecord::Base
    self.table_name = "account_security_evidence_exclusions"

    # Preserve mixed aggregates. Only a singleton with the same identity key
    # and identical endpoints can be attributed to an excluded sample.
    def self.without_singletons(model, key, sample_key)
      table = model.table_name
      network_check = key == :signature_hash ? "AND s.ip_address <<= #{table}.network_key" : ""
      model.where(<<~SQL)
        NOT EXISTS (
          SELECT 1 FROM account_security_evidence_exclusions x
          JOIN account_security_session_observations s ON s.id = x.observation_id
          WHERE #{table}.observation_count = 1 AND s.user_id = #{table}.user_id
            #{network_check}
            AND s.#{sample_key} = #{table}.#{key}
            AND s.observed_at = #{table}.first_seen_at AND s.observed_at = #{table}.last_seen_at
        )
      SQL
    end
  end
end
