# frozen_string_literal: true

module ::AccountSecurity
  module IdentityEvidence
    module_function

    # Match the user-first lock order used by account correlation. Recheck
    # eligibility inside a short transaction, without the job's query cache.
    # Never hold this lock while calculating pairs, notifying or making HTTP calls.
    def with_current_user(user_id)
      User.uncached do
        User.transaction do
          user = User.human_users.where(staged: false).lock.find_by(id: user_id)
          next if !user || user.id <= 0 || AccountSecurity.anonymized_user?(user)
          yield user
        end
      end
    end

    # Read the request principal before any cookie write or enqueue. A reloaded
    # User in Sidekiq no longer carries Discourse's per-request impersonation flag.
    def impersonating?(user)
      user.respond_to?(:is_impersonating) && !!user.is_impersonating
    end
  end
end
