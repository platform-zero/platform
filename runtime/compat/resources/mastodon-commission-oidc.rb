# frozen_string_literal: true

require 'json'

begin
  roster = JSON.parse(File.read('/run/secrets/mastodon-oidc-subjects.json'))
  raise 'Invalid OIDC roster' unless roster.is_a?(Hash) && roster.size.between?(1, 3) &&
    roster.values.uniq.size == roster.size && roster.all? do |name, sub|
      name.match?(/\A[a-z][a-z0-9]{2,23}\z/) && sub.match?(/\A[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z/)
    end

  User.transaction do
    raise 'Expected a closed fresh site' unless !User.exists? && !Identity.exists? && Setting.registrations_mode == 'none' && Setting.min_age.blank?

    Setting.wrapstodon = false
    roster.each do |name, sub|
      raise 'Existing native account' if Account.find_local(name)
      account = Account.new(username: name, locked: true, discoverable: false, indexable: false)
      user = User.new(account: account, email: "#{name}@p0.invalid", password: SecureRandom.hex(32), role_id: nil, external: true)
      def user.validate_email_dns? = false
      def user.requires_approval? = true
      user.skip_confirmation!
      user.save!(context: :p0_commission_owner)
      user.approve!
      raise 'Ordinary local user required' unless user.reload.functional? && user.role.everyone? && account.local? && !account.bot?

      Identity.create!(provider: 'openid_connect', uid: sub, user: user)
    end
  end
rescue StandardError
  abort 'Mastodon OIDC roster initialization refused'
end
