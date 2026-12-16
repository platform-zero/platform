// Loaded only by the source-checked Wiki.js 3.9.0 guest overlay.
import { readFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { eq, sql } from 'drizzle-orm'
import { readMigrationFiles } from 'drizzle-orm/migrator'
import { authentication as strategiesTable, users as usersTable } from './db/schema.ts'

const LOGIN = ['handbookalice', 'handbookbob'] as const
const OPERATOR = 'p0-operator'
const ISSUER = 'https://auth.p0.home.arpa/realms/p0v3'
const HOST = 'wiki.p0.home.arpa'
const STRATEGY = '926366d4-050c-4e44-a945-31589a860e55'
const hex = /^[0-9a-f]{64}$/
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/
const phase = process.env.P0_WIKI_PHASE
export const sso = process.env.P0_WIKI_AUTH === 'sso'
export const initializing = phase === 'init'
if (!(phase === 'init' || phase === 'serve') || !['direct', 'sso'].includes(process.env.P0_WIKI_AUTH ?? '') ||
    process.env.BIND_IP !== (initializing ? '127.0.0.1' : '0.0.0.0') ||
    process.env.P0_WIKI_PORT !== (initializing ? '3000' : '3443') ||
    (!initializing && ['ADMIN_PASS', 'ADMIN_EMAIL', 'WIKI_ADMIN', 'WIKI_CLIENT_SECRET'].some(key => process.env[key]))) {
  throw Error('Invalid sealed Wiki phase or login mode')
}

export function tls() {
  if (initializing) return {}
  return { https: { key: readFileSync('/run/secrets/wikijs-key.pem'),
    cert: readFileSync('/run/secrets/wikijs.pem'), minVersion: 'TLSv1.2' as const } }
}

export async function verifyDatabase(db: any) {
  const who = (await db.execute(sql`select current_user as role, current_database() as db`)).rows
  if (who.length !== 1 || who[0].db !== 'wikijs' || who[0].role !== (initializing ? 'wikijs_migrate' : 'wikijs')) {
    throw Error('Wrong sealed Wiki database identity')
  }
  if (initializing) {
    const [state] = (await db.execute(sql`select to_regnamespace('wiki') is null as fresh`)).rows
    if (!state?.fresh) throw Error('Existing or uncertain Wiki database retained')
    return
  }
  // Do not execute startup DDL with the serving role. Independently match
  // every applied native migration, not merely the last or a mutable marker.
  const expected = readMigrationFiles({ migrationsFolder: '/wiki/backend/db/migrations' })
  const rows = (await db.execute(sql`select hash, created_at from wiki.migrations order by created_at`)).rows
  if (expected.length !== 55 || rows.length !== expected.length || rows.some((row: any, i: number) =>
      row.hash !== expected[i]?.hash || String(row.created_at) !== String(expected[i]?.folderMillis))) {
    throw Error('Wiki native migration ledger differs from the sealed image')
  }
}

export function decodeRoster(value: unknown): Record<string, string> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw Error('Invalid sealed Wiki member roster')
  const entries = Object.entries(value)
  const names = entries.map(([name]) => name).sort()
  const operator = names.length === 1 && names[0] === OPERATOR
  const lab = names.length === LOGIN.length && LOGIN.every((name, i) => name === names[i])
  if ((!operator && !lab) ||
      entries.some(([,subject]) => typeof subject !== 'string' || !uuid.test(subject)) ||
      new Set(entries.map(([,subject]) => subject)).size !== entries.length) {
    throw Error('Invalid sealed Wiki member roster')
  }
  return Object.fromEntries(entries)
}

function roster(): Record<string, string> {
  return decodeRoster(JSON.parse(readFileSync('/run/secrets/wikijs-members.json', 'utf8')))
}

export async function provision(wiki: any) {
  if (!initializing) throw Error('Wiki commissioning requires the first-start phase')
  const ids = wiki.data.systemIds
  const { groups, users, sites, authentication } = wiki.models
  const initial = await sites.getAllSites()
  if (initial.length !== 1 || initial[0].hostname !== '*' || !uuid.test(initial[0].id)) throw Error('Cannot seal fresh Wiki site')
  const siteId = initial[0].id
  const handbook = await groups.createGroup('Handbook editors')
  const roles = ['read:pages', 'write:pages', 'read:history']
  if (!await groups.updateGroup(handbook, { permissions: [], rules: [['EXACT','home'], ['SUBTREE','handbook']].map(([match,path]) =>
    ({ id: randomUUID(), name: 'Private handbook', match, mode: 'ALLOW', path, roles, tags: [], locales: [], sites: [siteId] })) })) {
    throw Error('Cannot seal handbook permissions')
  }
  // Upstream Users grants global page read by default. Only the commissioned
  // group gets access here; the default Guests policy remains private.
  if (!await groups.updateGroup(ids.usersGroupId, { permissions: [], rules: [] })) throw Error('Cannot seal Wiki default permissions')
  let strategy = ids.localAuthId
  if (sso) {
    const members = roster()
    const secret = process.env.WIKI_CLIENT_SECRET ?? ''
    if (!hex.test(secret) || process.env.WIKI_ISSUER !== ISSUER) throw Error('Invalid sealed Wiki issuer inputs')
    strategy = STRATEGY
    const config = authentication.buildConfig('oidc', { issuer: ISSUER, clientId: 'wikijs', clientSecret: secret, scopes: 'openid' })
    const inserted = await wiki.db.insert(strategiesTable).values({ id: strategy, module: 'oidc',
      displayName: 'Member sign-in', isEnabled: true, registration: false, config })
    if (inserted.rowCount !== 1) throw Error('Cannot seal Wiki issuer strategy')
    await authentication.activateStrategies()
    for (const name of Object.keys(members).sort()) {
      const id = await users.createUser({ name, email: `${name}@p0.home.arpa`, groups: [handbook] })
      const changed = await wiki.db.update(usersTable).set({ auth: { [strategy]: { id: members[name]!, p0Issuer: ISSUER } } }).where(eq(usersTable.id, id))
      if (changed.rowCount !== 1) throw Error('Cannot seal Wiki subject')
    }
  } else {
    const passwords = [process.env.WIKI_ALICE, process.env.WIKI_BOB, process.env.WIKI_VISITOR]
    if (!passwords.every(password => hex.test(password ?? '')) || new Set(passwords).size !== 3) throw Error('Invalid sealed Wiki native roster')
    for (const [i, name] of [...LOGIN,'handbookvisitor'].entries()) {
      await users.createUser({ name, email: `${name}@p0.invalid`, password: passwords[i], groups: i < 2 ? [handbook] : [] })
    }
  }
  if (!await sites.updateSite(siteId, { hostname: HOST, config: {
    authStrategies: [{ id: strategy, order: 0, isVisible: true }],
    auth: { autoLogin: false, bypassUnauthorized: false, hideLocal: sso, loginRedirect: '/', logoutRedirect: '/' }
  } })) throw Error('Cannot seal Wiki site hostname and strategy')
  // Isolated token diagnostics only. Same settings service as Administration → API.
  // Do not create any token or change a member's grants at commissioning time.
  if (process.env.P0_WIKI_PERSONAL_API !== undefined) {
    if (!sso || process.env.P0_WIKI_PERSONAL_API !== 'disposable-v1' || !authentication.arePersonalTokensAllowed()) {
      throw Error('Invalid Wiki personal API profile')
    }
    wiki.config.api = { ...wiki.config.api, isEnabled: true }
    if (!await wiki.configSvc.saveToDb(['api'])) throw Error('Cannot save Wiki API setting')
  }
}

export async function boundPerson(wiki: any, site: string, strategy: any, profile: any) {
  if (!sso || wiki.sites[site]?.hostname !== HOST || !wiki.sites[site].isEnabled || strategy.module !== 'oidc' || strategy.registration ||
      profile.p0Issuer !== ISSUER || typeof profile.id !== 'string' || !uuid.test(profile.id) || strategy.id !== STRATEGY) {
    throw Error('ERR_REGISTRATION_DISABLED')
  }
  const rows = await wiki.db.select({ id: usersTable.id }).from(usersTable)
    .where(sql`${usersTable.auth} -> ${strategy.id} ->> 'p0Issuer' = ${ISSUER} and ${usersTable.auth} -> ${strategy.id} ->> 'id' = ${profile.id}`)
    .limit(2)
  if (rows.length !== 1) throw Error('ERR_REGISTRATION_DISABLED')
  const user = await wiki.models.users.getById(rows[0].id)
  if (!user?.isActive || !user.isVerified || user.isSystem) throw Error('ERR_REGISTRATION_DISABLED')
  return user
}

export function boundClaims(conf: { issuer?: string }, claims: { iss?: string, sub?: string }) {
  if (!sso || conf.issuer !== ISSUER || claims.iss !== ISSUER || typeof claims.sub !== 'string' || !uuid.test(claims.sub)) {
    throw Error('ERR_REGISTRATION_DISABLED')
  }
  // Never consult mutable email, name, group or avatar attributes for binding.
  return { id: claims.sub, email: '', p0Issuer: ISSUER }
}
