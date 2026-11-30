// Offline contract for the mounted Wiki.js strategy; does not simulate an appliance pass.
'use strict'
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const source = fs.readFileSync(path.join(__dirname, '../../graph/resources/fragments/v3/wikijs/r1/wikijs-auth.js'), 'utf8')
const origin = 'https://wiki.p0.home.arpa'
const issuer = 'https://auth.p0.home.arpa/realms/p0v3'
function fixture (callbackURL = origin + '/login/keycloak/callback') {
  let client, profile
  class Strategy {
    constructor (options, verify) { this.options = options; this.verify = verify; this._oauth2 = {} }
  }
  const module = { exports: {} }
  vm.runInNewContext(source, { module, process: { env: { WIKI_ORIGIN: origin, WIKI_ISSUER: issuer, WIKI_CLIENT_SECRET: 'synthetic' } },
    require: name => { assert.equal(name, '/wiki/node_modules/passport-oauth2'); return { Strategy } },
    WIKI: { models: { users: { processProfile: input => { profile = input; return 'wiki-user' } } } } })
  module.exports.init({ use: (key, strategy) => { assert.equal(key, 'keycloak'); client = strategy } }, { key: 'keycloak', callbackURL })
  return { client, profile: () => profile, async verify (claims) {
    return new Promise((resolve, reject) => client.verify('synthetic', '', claims, (err, user) => err ? reject(err) : resolve(user)))
  } }
}
const member = { sub: 'original-subject', preferred_username: 'member-one', email: 'member@example.invalid', email_verified: true, groups: ['users'] }
test('one callback, private issuer, state and S256; verified members bind by subject', async () => {
  const f = fixture(); const options = f.client.options
  assert.equal(options.tokenURL, issuer + '/protocol/openid-connect/token'); assert.equal(options.state, true)
  assert.equal(options.pkce, 'S256'); assert.equal(options.callbackURL, origin + '/login/keycloak/callback')
  assert.throws(() => fixture(origin + '/login/other/callback'))
  assert.equal(await f.verify(member), 'wiki-user'); assert.equal(f.profile().profile.id, member.sub)
  assert.equal(f.profile().providerKey, 'keycloak')
})
test('missing subject, unverified address, and nonmembers cannot create a native profile', async () => {
  for (const patch of [{ sub: '' }, { email_verified: false }, { email_verified: 'true' }, { email: null },
    { groups: ['admins'] }, { groups: ['users-extra'] }, { groups: 'users' }, { groups: [] }]) {
    const f = fixture(); const result = f.verify({ ...member, ...patch })
    if ('groups' in patch) await assert.rejects(result, e => e.status === 403 && e.message === 'Handbook membership required')
    else assert.equal(await result, false)
    assert.equal(f.profile(), undefined)
  }
})
