# frozen_string_literal: true

module ::AccountSecurity
  class EvasionReview < ActiveRecord::Base
    self.table_name = "account_security_evasion_reviews"
    DECISIONS = %w[open monitor dismissed].freeze
    validates :decision, inclusion: { in: DECISIONS }
    validates :note, length: { maximum: 500 }
  end
end
