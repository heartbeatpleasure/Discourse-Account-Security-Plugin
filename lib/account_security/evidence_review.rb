# frozen_string_literal: true

module ::AccountSecurity
  module EvidenceReview
    module_function

    def candidates(id)
      start = UserHistory.actions[:impersonate]
      event = UserHistory.find_by(id: id, action: start) if start
      unless event && event.acting_user_id != event.target_user_id &&
             AccountSecurity.eligible_correlation_users.where(id: [event.acting_user_id, event.target_user_id]).count == 2
        raise Discourse::InvalidParameters.new(:event_id)
      end
      finish, = ImpersonationAudit.window(event, start, UserHistory.actions[:stop_impersonating])
      tokens = BrowserContinuity.where(user_id: event.acting_user_id).select(:token_hash)
      SessionObservation.where(user_id: event.target_user_id, browser_token_hash: tokens)
        .where("observed_at >= ? AND observed_at < ?", event.created_at, finish)
    end

    def page(event_id, before)
      rows = event_id ? candidates(event_id) : SessionObservation.where(id: EvidenceExclusion.select(:observation_id))
      rows = rows.where("id < ?", before) if before
      batch = rows.reorder(id: :desc).limit(26).to_a
      excluded = EvidenceExclusion.where(observation_id: batch.map(&:id)).index_by(&:observation_id)
      names = AccountSecurity.eligible_correlation_users.where(id: batch.map(&:user_id)).pluck(:id, :username).to_h
      items = batch.first(25).map do |row|
        flag = excluded[row.id]
        { id: row.id, observed: row.observed_at, username: names[row.user_id],
          event_id: flag&.event_id || event_id, exclusion_id: flag&.id }
      end
      { items: items, next_id: batch.size > 25 ? batch[24].id : nil,
        enabled: SiteSetting.account_security_historical_corrections_enabled }
    end

    def change!(actor, id, event_id, operation, revision)
      SessionObservation.transaction do
        sample = SessionObservation.lock.find_by(id: id)
        raise Discourse::InvalidParameters.new(:observation_id) unless sample && event_id
        existing = EvidenceExclusion.find_by(observation_id: id)
        if operation == "restore" && existing && existing.id == revision && existing.event_id == event_id
          existing.destroy!
        elsif operation == "exclude" && !existing && SiteSetting.account_security_historical_corrections_enabled &&
              candidates(event_id).exists?(id)
          EvidenceExclusion.create!(observation_id: id, event_id: event_id, actor_id: actor.id)
        else
          raise Discourse::InvalidParameters.new(:operation)
        end
        StaffAudit.log!(actor: actor, action: "evidence_reviewed",
                        details: { observation_id: id, event_id: event_id, status: operation })
      end
    end
  end
end
