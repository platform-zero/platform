# frozen_string_literal: true

# Loaded only on the generated OIDC image. Keep Devise, OmniAuth's POST-CSRF
# middleware, and the pinned OpenID Connect token verifier and code exchange.
require 'omniauth/strategies/openid_connect'

module P0MastodonOidc
  private

  def verify_id_token!(id_token)
    # The native library otherwise permits an absent ID token or takes nonce
    # from the callback query. The only nonce allowed here is session-bound.
    unless id_token.present? && session['omniauth.nonce'].present? && !params.key?('nonce') && !params.key?('code_verifier')
      raise self.class::CallbackError, error: :invalid_callback
    end

    super
  end
end

OmniAuth::Strategies::OpenIDConnect.prepend(P0MastodonOidc)
Rails.application.config.filter_parameters += %i[code state session_state nonce code_verifier]

issuer = 'https://auth.p0.home.arpa/realms/p0v3'
server = "#{issuer}/protocol/openid-connect"
secret = ENV.fetch('OIDC_CLIENT_SECRET')
raise 'Invalid private OIDC configuration' unless secret.match?(/\A[a-f0-9]{64}\z/)

Devise.setup do |config|
  config.omniauth :openid_connect,
                  display_name: 'Site account', issuer: issuer, discovery: false,
                  client_auth_method: :basic, client_signing_alg: 'RS256',
                  scope: %i[openid], response_type: :code, pkce: true, send_nonce: true,
                  send_state: true, require_state: true, uid_field: 'sub',
                  client_options: {
                    scheme: 'https', host: 'auth.p0.home.arpa', port: 443,
                    identifier: 'mastodon-web', secret: secret,
                    redirect_uri: 'https://social.p0.home.arpa/auth/auth/openid_connect/callback',
                    authorization_endpoint: "#{server}/auth", token_endpoint: "#{server}/token",
                    userinfo_endpoint: "#{server}/userinfo", jwks_uri: "#{server}/certs"
                  }
end
