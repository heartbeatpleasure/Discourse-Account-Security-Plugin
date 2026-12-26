# frozen_string_literal: true

class CreateAccountSecurityReviewTables < ActiveRecord::Migration[7.0]
  def change
    create_table :account_security_scope_reviews do |t|
      t.bigint :user_id, null: false
      t.bigint :actor_id, null: false
      t.bigint :primary_user_id
      t.string :decision, null: false
      t.string :fingerprint, null: false
      t.string :reason, limit: 500, null: false
      t.timestamps
      t.index [:user_id, :id], name: "as_scope_history"
    end

    create_table :account_security_evidence_exclusions do |t|
      t.bigint :observation_id, null: false
      t.bigint :event_id, null: false
      t.bigint :actor_id, null: false
      t.timestamps
      t.index :observation_id, unique: true, name: "as_unique_exclusion"
    end
    add_foreign_key :account_security_evidence_exclusions, :account_security_session_observations,
                    column: :observation_id, on_delete: :cascade
  end
end
