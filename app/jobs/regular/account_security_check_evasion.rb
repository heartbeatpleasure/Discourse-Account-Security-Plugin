# frozen_string_literal: true

module Jobs
  class AccountSecurityCheckEvasion < ::Jobs::Base
    def execute(args)
      ::AccountSecurity::EvasionNotifier.check!(args[:observation_id])
    end
  end
end
