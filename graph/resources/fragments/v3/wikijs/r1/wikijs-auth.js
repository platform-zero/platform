'use strict'
// Use the pinned image's Passport code/state store and S256 implementation. Wiki.js
// still owns its sessions, native account IDs, page ACLs and editor permissions.
const { Strategy } = require('/wiki/node_modules/passport-oauth2')
const { WIKI_ORIGIN, WIKI_ISSUER, WIKI_CLIENT_SECRET } = process.env
const endpoint = WIKI_ISSUER + '/protocol/openid-connect/'
module.exports = {
  init (passport, conf) {
    if (conf.key !== 'keycloak' || conf.callbackURL !== WIKI_ORIGIN + '/login/keycloak/callback') {
      throw new Error('Unexpected Wiki.js client binding')
    }
    const client = new Strategy({
      authorizationURL: endpoint + 'auth', tokenURL: endpoint + 'token',
      clientID: 'wikijs', clientSecret: WIKI_CLIENT_SECRET, callbackURL: conf.callbackURL,
      state: true, pkce: 'S256'
    }, async (accessToken, refreshToken, claims, done) => {
      try {
        if (typeof claims.sub !== 'string' || !claims.sub || claims.email_verified !== true ||
            typeof claims.email !== 'string') {
          return done(null, false)
        }
        if (!Array.isArray(claims.groups) || !claims.groups.includes('users')) {
          // The stock login controller forwards errors to Express. Distinguish a
          // verified nonmember from an exchange failure without disclosing claims.
          return done(Object.assign(new Error('Handbook membership required'), { status: 403 }))
        }
        if (process.env.WIKI_BOUND === 'true') {
          const user = await WIKI.models.users.query().findOne({providerKey:conf.key,providerId:claims.sub});
          if(!user || !user.isActive || user.isSystem) return done(Object.assign(new Error('Handbook membership required'),{status:403}));
          return done(null,user);
        }
        const user = await WIKI.models.users.processProfile({ providerKey: conf.key,
          profile: { id: claims.sub, email: claims.email, displayName: claims.preferred_username } })
        done(null, user)
      } catch (err) { done(err) }
    })
    client.userProfile = (token, done) => {
      client._oauth2._useAuthorizationHeaderForGET = true
      client._oauth2.get(endpoint + 'userinfo', token, (err, bytes) => {
        if (err) return done(new Error('Wiki.js UserInfo unavailable'))
        try { done(null, JSON.parse(bytes)) } catch (e) { done(e) }
      })
    }
    passport.use(conf.key, client)
  },
  logout () { return '/' }
}
