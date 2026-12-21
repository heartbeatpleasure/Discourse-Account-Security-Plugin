# frozen_string_literal: true

class CreateAccountSecurityNetworkClassifications < ActiveRecord::Migration[7.0]
  def change
    create_table :account_security_network_classifications do |t|
      t.string :ip_address, null: false, limit: 45
      t.string :kind, null: false, limit: 24
      t.string :description, null: false, limit: 240
      t.bigint :created_by_id, null: false
      t.datetime :expires_at
      t.timestamps null: false
    end
    add_index :account_security_network_classifications, :ip_address,
              unique: true, name: "idx_as_classification_ip"
  end
end
