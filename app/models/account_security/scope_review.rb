# frozen_string_literal: true

module ::AccountSecurity
  class ScopeReview < ActiveRecord::Base
    self.table_name = "account_security_scope_reviews"
    OPTIONS = %w[automatic account_only primary_permitted all_restricted excluded clarify].freeze

    validates :decision, inclusion: { in: OPTIONS }
    validates :reason, presence: true, length: { maximum: 500 }

    def self.forget!(user)
      where(user_id: user.id).or(where(primary_user_id: user.id)).delete_all
      where(actor_id: user.id).update_all(actor_id: Discourse::SYSTEM_USER_ID)
      EvasionReview.where(actor_id: user.id).update_all(actor_id: Discourse::SYSTEM_USER_ID)
      EvidenceExclusion.where(actor_id: user.id).update_all(actor_id: Discourse::SYSTEM_USER_ID)
    end
  end
end
