'use strict'
// Run only inside the journaled first-install unit. The stock wizard never
// listens on a service network, and an uncertain POST is never repeated.
const fs = require('node:fs')
const { spawn } = require('node:child_process')
const { setTimeout: delay } = require('node:timers/promises')
const { Client } = require('/wiki/node_modules/pg')
const loopback = 'http://127.0.0.1:3000'
async function waitFor (child, ready) {
  for (let i = 0; i < 180; i++) {
    if (child.exitCode !== null || child.signalCode) throw new Error('server stopped')
    try { if (await ready()) return } catch (_) {}
    await delay(500)
  }
  throw new Error('server unavailable')
}
async function main () {
  const { DB_USER, DB_PASS, BIND_IP, WIKI_ADMIN, WIKI_ORIGIN } = process.env
  if (DB_USER !== 'wikijs_migrate' || BIND_IP !== '127.0.0.1' || !WIKI_ADMIN || !WIKI_ORIGIN) throw new Error('invalid bootstrap environment')
  const db = new Client({ host: 'postgres', database: 'wikijs', user: DB_USER, password: DB_PASS,
    ssl: { ca: fs.readFileSync('/run/secrets/postgres-ca.pem'), rejectUnauthorized: true } })
  await db.connect()
  let child
  try {
    const fresh = await db.query("SELECT count(*)::int AS n FROM pg_tables WHERE schemaname = 'public'")
    if (fresh.rows[0].n !== 0) throw new Error('existing database')
    const childEnv = { ...process.env }; for(const key of ['WIKI_ADMIN','WIKI_ALICE','WIKI_BOB','WIKI_VISITOR']) delete childEnv[key]
    child = spawn(process.execPath, ['server'], { cwd: '/wiki', env: childEnv, stdio: 'ignore' })
    const get = path => fetch(loopback + path, { redirect: 'error', signal: AbortSignal.timeout(3000) })
    await waitFor(child, async () => (await get('/')).ok)
    const result = await fetch(loopback + '/finalize', { method: 'POST', redirect: 'error',
      signal: AbortSignal.timeout(120000), headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ adminEmail: 'wiki-admin@p0.invalid', adminPassword: WIKI_ADMIN, siteUrl: WIKI_ORIGIN, telemetry: false }) })
    if (!result.ok || (await result.json()).ok !== true) throw new Error('setup failed')
    await waitFor(child, async () => (await (await get('/healthz')).json()).ok === true)
    await db.query('BEGIN')
    // Apply the stock sideloader's key mapping once, not on every boot/restore.
    const strings = {}; const set = require('/wiki/node_modules/lodash/set')
    for (const [key, value] of Object.entries(JSON.parse(fs.readFileSync('/run/secrets/wikijs-en.json', 'utf8')))) {
      if (!key.includes('::')) set(strings, key.replace(':', '.'), value || key)
    }
    const locale = await db.query("UPDATE locales SET strings=$1 WHERE code='en'", [JSON.stringify(strings)])
    if (locale.rowCount !== 1) throw new Error('missing English locale')
    const changed = await db.query(`UPDATE groups SET permissions='[]', "pageRules"='[]' WHERE name='Guests' AND "isSystem"`)
    if (changed.rowCount !== 1) throw new Error('missing guest policy')
    const editor = await db.query(`UPDATE editors SET "isEnabled"=true WHERE key='ckeditor'`)
    if (editor.rowCount !== 1) throw new Error('missing visual editor')
    const roles = ['read:pages', 'write:pages', 'read:history']
    const rules = [['EXACT', 'home'], ['EXACT', 'handbook'], ['START', 'handbook/']].map(([match, path], i) =>
      ({ id: 'handbook-' + i, roles, match, path, deny: false, locales: [] }))
    const group = await db.query(`INSERT INTO groups (name, permissions, "pageRules", "createdAt", "updatedAt") VALUES ($1,$2,$3,$4,$4) RETURNING id`,
      ['Handbook editors', JSON.stringify(roles), JSON.stringify(rules), new Date().toISOString()])
    if (process.env.WIKI_NATIVE==='true') {
      const bcrypt=require('/wiki/node_modules/bcryptjs-then');
      const people=[['handbookalice',process.env.WIKI_ALICE,true],['handbookbob',process.env.WIKI_BOB,true],['handbookvisitor',process.env.WIKI_VISITOR,false]];
      if(people.some(([,p])=>!/^[a-f0-9]{64}$/.test(p||''))||new Set(people.map(([,p])=>p)).size!==3) throw Error('invalid private members');
      for(const [name,password,member] of people){
        const row=await db.query(`INSERT INTO users (email,name,"providerKey",password,"localeCode","defaultEditor","isActive","isVerified","createdAt","updatedAt")
          VALUES($1,$2,'local',$3,'en','markdown',true,true,$4,$4) RETURNING id`,[name+'@p0.invalid',name,await bcrypt.hash(password,12),new Date().toISOString()]);
        if(member)await db.query(`INSERT INTO "userGroups" ("userId","groupId") VALUES($1,$2)`,[row.rows[0].id,group.rows[0].id]);
      }
    } else {
      const bound = fs.existsSync('/run/secrets/wikijs-members.json');
      await db.query(`INSERT INTO authentication (key,"strategyKey","displayName","order","isEnabled",config,"selfRegistration","domainWhitelist","autoEnrollGroups")
        VALUES ('keycloak','keycloak','Member sign-in',1,true,'{}',$1,'{"v":[]}', $2)`, [!bound, JSON.stringify({ v: [group.rows[0].id] })]);
      if(bound){
        const entries=Object.entries(JSON.parse(fs.readFileSync('/run/secrets/wikijs-members.json','ascii')));
        const operator=entries.length===1&&entries[0][0]==='p0-operator';
        const lab=entries.length===2&&entries.every(([name])=>['handbookalice','handbookbob'].includes(name));
        if((!operator&&!lab)||new Set(entries.map(([,id])=>id)).size!==entries.length||entries.some(([,id])=>
            typeof id!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id)))throw Error('invalid handbook bindings');
        for(const [name,id] of entries){
          const row=await db.query(`INSERT INTO users(email,name,"providerKey","providerId","localeCode","defaultEditor","isActive","isVerified","createdAt","updatedAt")
            VALUES($1,$2,'keycloak',$3,'en','markdown',true,true,$4,$4) RETURNING id`,[name+'@p0.home.arpa',name,id,new Date().toISOString()]);
          await db.query(`INSERT INTO "userGroups" ("userId","groupId") VALUES($1,$2)`,[row.rows[0].id,group.rows[0].id]);
        }
      }
    }
    await db.query('COMMIT')
  } finally {
    if (child && child.exitCode === null) child.kill('SIGTERM')
    await db.end()
  }
}
main().catch(() => { console.error('Wiki.js initialization stopped; do not replay'); process.exitCode = 1 })
