# frozen_string_literal: true

# Native administrative provisioning, not a public signup or a consent event.
# P0SITE renders these three scalars into this one-shot mount only.
login = '{{p0:policy:owner-login}}'
email = '{{p0:policy:owner-email}}'
password = '{{p0:hex:mastodon-owner-password}}'

begin
  # Mastodon local handles do not support dashes. The policy excludes underscores,
  # so this mapping is reversible and cannot conflate two allowed owner logins.
  username = login.tr('-', '_')
  raise 'Invalid owner login' unless login.match?(/\A[a-z0-9-]{1,30}\z/) && !username.start_with?('rss_')
  raise 'Invalid owner email' unless email.bytesize <= 128 &&
    email.match?(/\A[a-z0-9][a-z0-9._%+-]*@[a-z0-9]+(?:[.-][a-z0-9]+)+\z/) &&
    !email.start_with?('rss_')
  raise 'Missing site password' unless password.match?(/\A[a-f0-9]{64}\z/)

  User.transaction do
    raise 'Existing owner or user store' if Account.find_local(username) || User.exists?
    raise 'Expected a closed fresh site without an age claim' unless Setting.registrations_mode == 'none' && Setting.min_age.blank?

    account = Account.new(username: username, locked: true, discoverable: false, indexable: false)
    user = User.new(account: account, email: email, password: password, role_id: nil)
    # Do not run Internet signup gates (including the virtual `agreement` check)
    # on this locally authorized create. Keep ordinary validations, hashing and
    # callbacks. Scope DNS/approval handling to this object, not the server.
    def user.validate_email_dns? = false
    def user.requires_approval? = true
    user.skip_confirmation!  # Administrative activation, not a mail challenge.
    user.save!(context: :p0_commission_owner)
    user.approve!

    observed = Account.find_local(username)
    native = observed&.user
    raise 'Owner native readback failed' unless observed&.id == account.id && observed.local? &&
      !observed.bot? && observed.locked? && native&.id == user.id && native.email == email &&
      native.role_id.nil? && native.role.everyone? && native.functional? && native.valid_password?(password)
  end
rescue StandardError
  # Neither upstream exception details nor rendered source lines are a receipt.
  abort 'Mastodon owner initialization refused or native verification failed'
end
