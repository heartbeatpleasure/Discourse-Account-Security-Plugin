# frozen_string_literal: true

module ::AccountSecurity
  class NetworkClassification < ActiveRecord::Base
    self.table_name = "account_security_network_classifications"
    KINDS = %w[vpn corporate public_wifi carrier proxy].freeze
    DURATIONS = [30, 90, 180, 365].freeze

    belongs_to :created_by, class_name: "::User", optional: true
    validates :kind, inclusion: { in: KINDS }
    validates :description, presence: true, length: { maximum: 240 }
    validates :created_by_id, presence: true
    before_validation do
      self.ip_address = IpNormalizer.normalize_public(ip_address) unless ip_address.to_s.include?("%")
    end
    validates :ip_address, presence: true, format: { with: /\A[0-9a-f:.]+\z/ }
    scope :active, -> { where("expires_at IS NULL OR expires_at > ?", Time.zone.now) }
  end
end
