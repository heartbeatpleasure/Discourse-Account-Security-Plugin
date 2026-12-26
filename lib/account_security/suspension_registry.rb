# frozen_string_literal: true

require "digest"

module ::AccountSecurity
  module SuspensionRegistry
    module_function

    def active
      AccountSecurity.eligible_correlation_users.where("users.suspended_till > ?", Time.zone.now)
    end

    def page(query, before)
      users = active
      users = users.where("users.id < ?", before) if before
      if query.present?
        term = ActiveRecord::Base.sanitize_sql_like(query.strip.downcase)
        users = users.where("LOWER(users.username) LIKE ?", "%#{term}%")
      end
      batch = users.reorder(id: :desc).limit(26).to_a
      { items: describe(batch.first(25)), next_id: batch.size > 25 ? batch[24].id : nil }
    end

    def period(user)
      [user.id, user.suspended_at&.iso8601(6), user.suspended_till&.iso8601(6)]
    end

    # Only direct staff-confirmed edges count. No templates, transitive
    # membership, scores or automatic enforcement.
    def describe(users)
      ids = users.map(&:id)
      return [] if ids.empty?
      edges = Hash.new { |h, k| h[k] = [] }
      AccountCorrelation.where(status: "confirmed_duplicate")
        .where("user_a_id IN (:ids) OR user_b_id IN (:ids)", ids: ids)
        .order(:id).pluck(:id, :user_a_id, :user_b_id, :primary_user_id).each do |id, a, b, primary|
          edges[a] << [id, b, primary]
          edges[b] << [id, a, primary]
        end
      others = AccountSecurity.eligible_correlation_users.where(id: edges.keys).index_by(&:id)
      latest = ScopeReview.where(user_id: ids).select("DISTINCT ON (user_id) *")
        .reorder(:user_id, id: :desc).index_by(&:user_id)
      now = Time.zone.now
      users.map do |user|
        rows = edges[user.id].map do |id, other_id, primary|
          other = others[other_id]
          [id, other_id, primary, other && period(other),
           other && !!(other.suspended_till && other.suspended_till > now), other&.active]
        end
        primary = others[rows.first[2]] if rows.size == 1
        primary = nil unless primary && primary.id != user.id && primary.active && rows.first[4] == false
        suggestion = if rows.empty?
          "unspecified"
        elsif primary
          "primary_active"
        elsif rows.all? { |r| r[4] }
          "all_suspended"
        else
          "clarify"
        end
        digest = Digest::SHA256.hexdigest([period(user), rows].to_json)
        last = latest[user.id]
        stale = last && last.fingerprint != digest
        decision = last&.decision || "automatic"
        effective = stale ? "clarify" : (decision == "automatic" ? suggestion : decision)
        {
          id: user.id, username: user.username, started: user.suspended_at, until: user.suspended_till,
          count: rows.size, primary: primary&.username, primary_id: primary&.id,
          suggestion: suggestion, effective: effective, stale: !!stale, fingerprint: digest,
          revision: last&.id || 0, decision: decision, reason: last&.reason, reviewed: last&.created_at,
        }
      end
    end

    def save!(actor, params)
      User.transaction do
        id = Integer(params[:user_id], exception: false)
        user = active.lock.find_by(id: id) if id&.positive?
        raise Discourse::InvalidParameters.new(:user_id) unless user
        row = describe([user]).first
        decision = params[:decision].to_s
        reason = SafeText.plain(params[:reason], max_chars: 501).to_s
        unless row[:fingerprint] == params[:fingerprint] && row[:revision].to_s == params[:revision].to_s &&
            ScopeReview::OPTIONS.include?(decision) && reason.present? && reason.length <= 500 &&
            (decision != "primary_permitted" || row[:primary_id]) && user.suspended_till > Time.zone.now
          raise Discourse::InvalidParameters.new(:review)
        end
        review = ScopeReview.create!(
          user_id: user.id, actor_id: actor.id, decision: decision, reason: reason,
          primary_user_id: row[:primary_id], fingerprint: row[:fingerprint],
        )
        StaffAudit.log!(actor: actor, action: "suspension_scope_reviewed", details: { review_id: review.id, status: decision })
        describe([user]).first
      end
    end
  end
end
