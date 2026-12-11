# frozen_string_literal: true

class Auth::OmniauthCallbacksController < Devise::OmniauthCallbacksController
  skip_before_action :check_self_destruct!
  skip_before_action :verify_authenticity_token

  def openid_connect
    auth = request.env['omniauth.auth']
    # This value is populated only by the configured, signature-verifying
    # middleware for this exact provider. Never match email or display names.
    return head(:forbidden) unless auth&.provider == 'openid_connect' &&
      auth.uid.is_a?(String) && auth.uid.match?(/\A[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z/)

    user = Identity.find_by(provider: 'openid_connect', uid: auth.uid)&.user
    return head(:forbidden) unless user&.functional? && user.confirmed? && user.role.everyone? &&
      user.account.local? && !user.account.bot? && (!current_user || current_user.id == user.id)

    user.login_activities.create(success: true, authentication_method: :omniauth, provider: 'openid_connect',
                                 ip: request.remote_ip, user_agent: request.user_agent)
    sign_in_and_redirect user, event: :authentication
  end
end
