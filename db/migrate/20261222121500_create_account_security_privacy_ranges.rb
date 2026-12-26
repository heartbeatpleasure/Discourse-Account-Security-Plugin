# frozen_string_literal: true

class CreateAccountSecurityPrivacyRanges < ActiveRecord::Migration[7.0]
  def change
    create_table :account_security_privacy_ranges do |t|
      t.string :source, limit: 32, null: false
      t.cidr :network, null: false
    end
    add_index :account_security_privacy_ranges, :network, using: :gist, opclass: :inet_ops,
              name: "idx_as_privacy_network"
    add_index :account_security_privacy_ranges, [:source, :network], unique: true,
              name: "idx_as_privacy_source_network"
  end
end
