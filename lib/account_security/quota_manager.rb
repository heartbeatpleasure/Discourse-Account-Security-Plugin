# frozen_string_literal: true
module ::AccountSecurity
  module QuotaManager
    module_function

    BUCKETS = %w[registration staff_login auth_failure manual login deferred].freeze

    Decision = Struct.new(:allowed, :reason, keyword_init: true)

    QUOTA_MUTEX_KEY = "account-security-provider-quota"
    # Keep provider-supplied reset timestamps bounded even before the provider
    # adapter is loaded. This file intentionally loads before AbuseIpDb to
    # avoid a circular load dependency (the provider records responses here).
    MAX_RATE_RESET_FUTURE_SECONDS = 48.hours.to_i

    def authorize(trigger)
      DistributedMutex.synchronize(QUOTA_MUTEX_KEY, validity: 5) do
        authorize_locked(trigger)
      end
    rescue StandardError => e
      Rails.logger.warn("[account_security] quota authorization failed class=#{e.class}")
      Decision.new(allowed: false, reason: "quota_state_error")
    end

    def authorize_locked(trigger)
      return Decision.new(allowed: false, reason: "disabled") unless SiteSetting.account_security_enabled
      return Decision.new(allowed: false, reason: "module_disabled") unless SiteSetting.account_security_ip_reputation_enabled
      return Decision.new(allowed: false, reason: "api_key_missing") if SiteSetting.account_security_abuseipdb_api_key.blank?
      return Decision.new(allowed: false, reason: "circuit_open") if CircuitBreaker.open?

      bucket = normalize_bucket(trigger)
      local_limit = SiteSetting.account_security_daily_check_budget.to_i.clamp(50, 50_000)
      usage = ProviderUsage.find_by(provider: "abuseipdb", endpoint: "check")
      provider_remaining = authoritative_remaining(usage)
      return Decision.new(allowed: false, reason: "provider_quota_exhausted") if provider_remaining == 0

      counts = BUCKETS.index_with { |name| redis_count(name) }
      total = redis_count("total")
      effective_remaining = [local_limit - total, provider_remaining].compact.min
      return Decision.new(allowed: false, reason: "local_quota_exhausted") if effective_remaining.to_i <= 0

      protected = protected_capacity(bucket, counts)
      if effective_remaining.to_i <= protected
        return Decision.new(allowed: false, reason: "protected_reserve")
      end

      # Reserve a provider-reported remaining slot before the caller starts
      # its HTTP request. Authorizations are serialized by QUOTA_MUTEX_KEY, so
      # concurrent checks for different IPs cannot all spend the same last
      # known provider slot while the first response is still in flight.
      reserve_provider_slot!(usage, provider_remaining) if provider_remaining
      increment!(bucket)
      Decision.new(allowed: true, reason: nil)
    end

    def record_response(endpoint:, status:, headers:)
      endpoint_name = endpoint.to_s.first(32)
      mutex_key = "account-security-provider-usage-#{endpoint_name}"
      # Use the same outer quota mutex as authorize so an in-flight reservation
      # cannot race with a response update. Keep the endpoint mutex as the
      # serialization boundary for ProviderUsage counters.
      DistributedMutex.synchronize(QUOTA_MUTEX_KEY, validity: 5) do
        DistributedMutex.synchronize(mutex_key, validity: 5) do
          now = Time.zone.now
          limit = nonnegative_integer(headers["x-ratelimit-limit"])
          remaining = nonnegative_integer(headers["x-ratelimit-remaining"])
          reset_epoch = bounded_reset_epoch(headers["x-ratelimit-reset"], now: now)
          reset_at = reset_epoch ? Time.at(reset_epoch).utc : nil

          row = ProviderUsage.find_or_initialize_by(provider: "abuseipdb", endpoint: endpoint_name)
          previous_reset_at = row.reset_at
          row.request_count = row.request_count.to_i + 1
          if status.to_i.between?(200, 299)
            row.success_count = row.success_count.to_i + 1
          else
            row.error_count = row.error_count.to_i + 1
          end
          row.rate_limit = limit if limit
          if remaining
            # Remaining is monotonically non-increasing within one provider
            # reset window. Taking the minimum preserves slots already reserved
            # by other authorized requests and also makes out-of-order HTTP
            # responses safe. A genuinely newer reset window may increase it.
            new_window =
              previous_reset_at.present? && reset_at.present? &&
                (previous_reset_at <= now || reset_at.to_i > previous_reset_at.to_i)
            row.remaining =
              if row.remaining.nil? || new_window
                remaining
              else
                [row.remaining.to_i, remaining].min
              end
          end
          if reset_at && (previous_reset_at.blank? || reset_at.to_i >= previous_reset_at.to_i)
            row.reset_at = reset_at
          end
          row.last_status = status.to_i if status
          row.last_request_at = now
          row.save!
          row
        end
      end
    rescue StandardError => e
      Rails.logger.warn("[account_security] provider usage update failed class=#{e.class}")
      nil
    end

    def reserve_provider_slot!(usage, provider_remaining)
      return if usage.blank? || provider_remaining.nil?

      usage.update_columns(
        remaining: [provider_remaining.to_i - 1, 0].max,
        updated_at: Time.zone.now,
      )
    end

    def normalize_bucket(trigger)
      value = trigger.to_s
      return value if BUCKETS.include?(value)
      value == "staff" ? "staff_login" : "login"
    end

    def protected_capacity(bucket, counts)
      reg_remaining = [SiteSetting.account_security_registration_reserve.to_i - counts["registration"].to_i, 0].max
      staff_remaining = [SiteSetting.account_security_staff_reserve.to_i - counts["staff_login"].to_i, 0].max
      auth_remaining = [SiteSetting.account_security_auth_failure_reserve.to_i - counts["auth_failure"].to_i, 0].max
      manual_remaining = [SiteSetting.account_security_manual_reserve.to_i - counts["manual"].to_i, 0].max
      case bucket
      when "manual" then 0
      when "staff_login" then manual_remaining
      when "registration" then manual_remaining + staff_remaining
      when "auth_failure" then manual_remaining + staff_remaining + reg_remaining
      else manual_remaining + staff_remaining + reg_remaining + auth_remaining
      end
    end

    def authoritative_remaining(usage)
      return nil if usage.blank? || usage.remaining.nil?
      return nil if usage.reset_at.present? && usage.reset_at <= Time.zone.now
      usage.remaining.to_i
    end

    def increment!(bucket)
      ttl = 3.days.to_i
      ["total", bucket].each do |name|
        key = redis_key(name)
        Discourse.redis.incr(key)
        Discourse.redis.expire(key, ttl)
      end
    end

    def redis_count(name)
      Discourse.redis.get(redis_key(name)).to_i
    end

    def redis_key(name)
      "account_security:quota:#{Time.now.utc.strftime('%Y%m%d')}:#{name}"
    end

    def bounded_reset_epoch(value, now: Time.zone.now)
      epoch = nonnegative_integer(value)
      return nil unless epoch

      current = now.to_i
      return nil if epoch < current - 5.minutes.to_i
      return nil if epoch > current + MAX_RATE_RESET_FUTURE_SECONDS

      epoch
    end

    def nonnegative_integer(value)
      number = Integer(value, exception: false)
      number && number >= 0 ? number : nil
    end
  end
end
