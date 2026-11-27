# Install as keykeeper-vault-member. Attach only to the shared Bao internal group.
path "keykeeper-team-example/data/*" {
  capabilities = ["create", "read", "update"]
}

path "keykeeper-team-example/metadata" {
  capabilities = ["list"]
}

path "keykeeper-team-example/metadata/*" {
  capabilities = ["list", "read"]
}
