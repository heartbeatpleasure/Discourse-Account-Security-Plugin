# frozen_string_literal: true

require "rails_helper"

RSpec.describe AccountSecurity::SessionObservationsController do
  fab!(:user)

  before do
    SiteSetting.account_security_enabled = true
    SiteSetting.account_security_account_correlation_enabled = true
    SiteSetting.account_security_session_observation_enabled = true
    SiteSetting.account_security_browser_continuity_enabled = true
  end

  it "does not write cookies or queue evidence from a staff impersonation" do
    sign_in(user)
    allow_any_instance_of(User).to receive(:is_impersonating).and_return(true)
    expect(AccountSecurity::BrowserContinuityRecorder).not_to receive(:ensure_token_hash!)
    expect(AccountSecurity::SessionSignatureRecorder).not_to receive(:signature_for)
    expect(Jobs).not_to receive(:enqueue).with(:account_security_record_session_observation, anything)
    post "/account-security/session-observation.json"
    expect(response.status).to eq(204)
  end

  it "requires an authenticated user" do
    post "/account-security/session-observation.json"
    expect(response.status).not_to eq(204)
  end

  it "queues only normalized/HMAC-derived evidence and never the raw user agent" do
    sign_in(user)
    browser_hash = "a" * 64
    client_hash = "b" * 64
    allow(AccountSecurity::BrowserContinuityRecorder).to receive(:ensure_token_hash!).and_return(browser_hash)
    allow(AccountSecurity::SessionSignatureRecorder).to receive(:signature_for).and_return(client_hash)

    expect(Jobs).to receive(:enqueue) do |job, args|
      expect(job).to eq(:account_security_record_session_observation)
      expect(args[:user_id]).to eq(user.id)
      expect(args[:browser_token_hash]).to eq(browser_hash)
      expect(args[:client_signature_hash]).to eq(client_hash)
      expect(args.keys).not_to include(:user_agent)
      expect(args[:ip]).to be_present
    end

    post "/account-security/session-observation.json"

    expect(response.status).to eq(204)
  end
  it "always binds observations to the authenticated user instead of a supplied user id" do
    other = Fabricate(:user)
    sign_in(user)
    allow(AccountSecurity::BrowserContinuityRecorder).to receive(:ensure_token_hash!).and_return("a" * 64)
    allow(AccountSecurity::SessionSignatureRecorder).to receive(:signature_for).and_return("b" * 64)

    expect(Jobs).to receive(:enqueue) do |job, args|
      expect(job).to eq(:account_security_record_session_observation)
      expect(args[:user_id]).to eq(user.id)
      expect(args[:user_id]).not_to eq(other.id)
    end

    post "/account-security/session-observation.json", params: { user_id: other.id }

    expect(response.status).to eq(204)
  end



  it "ignores authenticated requests without the normal Discourse auth cookie" do
    sign_in(user)
    allow(CurrentUser).to receive(:has_auth_cookie?).and_return(false)
    expect(Jobs).not_to receive(:enqueue)

    post "/account-security/session-observation.json"

    expect(response.status).to eq(204)
  end

  it "ignores shared-session authenticated requests even when an auth cookie is also present" do
    sign_in(user)
    token = UserAuthToken.where(user_id: user.id).order(id: :desc).first
    key = SecureRandom.hex
    Auth::DefaultCurrentUserProvider.store_shared_session_key(key, token.id.to_s)
    expect(Jobs).not_to receive(:enqueue)

    post "/account-security/session-observation.json",
         headers: { "HTTP_X_SHARED_SESSION_KEY" => key }

    expect(response.status).to eq(204)
  end

  it "ignores admin API authenticated requests because they are not browser evidence" do
    sign_in(user)
    allow_any_instance_of(described_class).to receive(:is_api?).and_return(true)
    expect(Jobs).not_to receive(:enqueue)

    post "/account-security/session-observation.json"

    expect(response.status).to eq(204)
  end

  it "ignores User API authenticated requests because they are not browser evidence" do
    sign_in(user)
    allow_any_instance_of(described_class).to receive(:is_api?).and_return(false)
    allow_any_instance_of(described_class).to receive(:is_user_api?).and_return(true)
    expect(Jobs).not_to receive(:enqueue)

    post "/account-security/session-observation.json"

    expect(response.status).to eq(204)
  end

end
