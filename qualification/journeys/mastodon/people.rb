# Test fixture supplied only to a fresh disposable site. Like the commissioned
# owner, these are confirmed local humans, not public signups or RSS accounts.
raise 'expected disposable domain' unless Rails.configuration.x.local_domain == 'social.p0.home.arpa'
raise 'expected closed fresh site' unless Setting.registrations_mode == 'none' && User.count == 1 && Account.find_local('labowner')&.user&.functional?
User.transaction do
  %w[labreader labvisitor].each do |name|
    password = SecureRandom.hex(32)
    account = Account.new(username: name, locked: true, discoverable: false, indexable: false)
    user = User.new(account: account, email: name + '@p0.invalid', password: password, role_id: nil)
    def user.validate_email_dns? = false
    def user.requires_approval? = true
    user.skip_confirmation!
    user.save!(context: :p0_commission_owner)
    user.approve!
    raise 'wrong user' unless user.reload.functional? && user.role.everyone? && account.local? && !account.bot?
    puts "P0SOCIAL #{name} #{password}"
  end
end
