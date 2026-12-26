# frozen_string_literal: true

class CreateAccountSecurityEvasionReviews < ActiveRecord::Migration[7.0]
  def change
    create_table :account_security_evasion_reviews do |t|
      t.bigint :correlation_id, null: false
      t.bigint :restricted_id, null: false
      t.datetime :started_at, null: false, precision: 6
      t.datetime :ends_at, null: false, precision: 6
      t.string :decision, null: false, default: "open"
      t.string :note, limit: 500
      t.bigint :actor_id
      t.datetime :notified_at
      t.integer :lock_version, default: 0, null: false
      t.timestamps
      t.index [:correlation_id, :restricted_id, :started_at, :ends_at],
              unique: true, name: "as_evasion_period"
    end
    add_foreign_key :account_security_evasion_reviews, :account_security_account_correlations,
                    column: :correlation_id, on_delete: :cascade
  end
end
