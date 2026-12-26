# frozen_string_literal: true

module ::AccountSecurity
  module IdentityEvidence
    module_function

    # Read the request principal before any cookie write or enqueue. A reloaded
    # User in Sidekiq no longer carries Discourse's per-request impersonation flag.
    def impersonating?(user)
      user.respond_to?(:is_impersonating) && !!user.is_impersonating
    end
  end
end
