# frozen_string_literal: true

module ::AccountSecurity
  module ImpersonationAudit
    module_function

    PAGE_SIZE = 20

    def window(event, start, stop)
      limit = if SiteSetting.respond_to?(:experimental_impersonation_time_limit_minutes)
        SiteSetting.experimental_impersonation_time_limit_minutes.to_i
      end
      minutes = limit.to_i.positive? ? limit.to_i.clamp(1, 1440) : 60
      ceiling = [event.created_at + minutes.minutes, Time.zone.now].min
      boundary = UserHistory.where(
        acting_user_id: event.acting_user_id, target_user_id: event.target_user_id,
        action: [start, stop].compact, created_at: event.created_at..ceiling,
      ).where("id > ?", event.id).reorder(id: :asc).first
      finish = boundary&.created_at || ceiling
      [finish, !!(boundary && boundary.action == stop)]
    end

    # An admin action identifies a target, not the owner of every concurrent
    # session. Even a matching browser is a lead only. Never mutate evidence.
    def page(before_id: nil)
      start = UserHistory.actions[:impersonate]
      return { items: [], next_id: nil } unless start
      stop = UserHistory.actions[:stop_impersonating]
      scope = UserHistory.where(action: start).where.not(target_user_id: nil)
      scope = scope.where("id < ?", before_id) if before_id
      rows = scope.reorder(id: :desc).limit(PAGE_SIZE + 1).to_a
      entries = rows.first(PAGE_SIZE)
      names = AccountSecurity.eligible_correlation_users
        .where(id: entries.flat_map { |r| [r.target_user_id, r.acting_user_id] })
        .pluck(:id, :username).to_h
      items = entries.map do |event|
        finish, explicit_stop = window(event, start, stop)
        samples = SessionObservation.where(user_id: event.target_user_id)
          .where("observed_at >= ? AND observed_at < ?", event.created_at, finish)
        linked = BrowserContinuity.where(user_id: event.acting_user_id).select(:token_hash)
        {
          id: event.id,
          actor: names[event.acting_user_id],
          target: names[event.target_user_id],
          started: event.created_at,
          finish: finish,
          explicit_stop: explicit_stop,
          overlaps: samples.count,
          browser_matches: samples.where(browser_token_hash: linked).count,
        }
      end
      { items: items, next_id: rows.length > PAGE_SIZE ? entries.last.id : nil }
    end
  end
end
