'use strict';
// Scoped appliance contract, not the historical native-conflict predecessor.
const {createHash} = require('node:crypto');
const {need, one} = require('./guest_multi_origin.cjs');
const {authorization, authn, validCallback} = require('./guest_searxng.cjs');
const FILES = 'https://files.p0.home.arpa', AUTH = 'https://auth.p0.home.arpa';
const EDGE = 'https://keycloak-auth.p0.home.arpa', CALLBACK = EDGE + '/oauth2/callback';
const SESSION = EDGE + '/oauth2/auth';
const LOGIN = FILES + '/accounts/login/', MINE = FILES + '/my-libs/', SHARED = FILES + '/shared-libs/';
const LIB = 'Shift handoff', FILE = 'shift-note.txt';
const roles = ['owner', 'reader', 'outsider'];
const groupsFor = role => role === 'owner' ? ['operators','users'] : ['files-web'];
const uuid = s => typeof s === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}(?:-[a-f0-9]{4}){2}-[a-f0-9]{12}$/.test(s);
const hex = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const digest = s => createHash('sha256').update(s).digest('hex');
const keys = (o, list) => o && typeof o === 'object' && !Array.isArray(o) &&
  Object.keys(o).length === list.length && list.every(k=>Object.hasOwn(o,k));
function library(repo) { need(uuid(repo)); return FILES + '/library/' + repo + '/Shift%20handoff/'; }
function item(repo) { need(uuid(repo)); return FILES + '/lib/' + repo + '/file/' + FILE; }
function grant(repo) { need(uuid(repo)); return FILES + '/api2/repos/' + repo + '/dir/shared_items/?p=%2F'; }
function uploadLink(repo) { need(uuid(repo)); return FILES + '/api2/repos/' + repo + '/upload-link/?p=%2F&from=web'; }
function actorPin(site, actors) {
  need(uuid(site) && keys(actors, roles));
  for (const r of roles) {
    const a = actors[r];
    need(keys(a,['login','email','subject']) && typeof a.login === 'string' && /^[a-z][a-z0-9]{2,23}$/.test(a.login) &&
      a.email === a.login + (r === 'owner' ? '@p0.invalid' : '@p0.home.arpa') && uuid(a.subject));
  }
  for (const k of ['login','email','subject']) need(new Set(roles.map(r => actors[r][k])).size === 3);
  return digest(JSON.stringify(['p0-seafile-roster-v1', site,
    ...roles.map(r => [r, actors[r].login, actors[r].email, actors[r].subject, groupsFor(r)])]));
}
function input({phase, actors, site, original, journal}) {
  const binding = actorPin(site, actors);
  if (phase === 'install') need(original === null && typeof journal === 'function');
  else need(['reboot','restore'].includes(phase) && journal == null &&
    keys(original, ['binding','repo','fileUuid','sha256']) && original.binding === binding &&
    uuid(original.repo) && uuid(original.fileUuid) && hex(original.sha256));
  return binding;
}
// Exactly the stock library-root 'Share to user' multipart operation. Never
// authorize a public link, writable permission, or a second recipient/field.
function readerForm(body, email) {
  if (typeof body !== 'string' || body.length > 2048) return false;
  const [boundary] = body.split('\r\n');
  if (!/^--[-A-Za-z0-9]{8,80}$/.test(boundary)) return false;
  const expected = [['share_type','user'],['permission','r'],['username',email]].map(([k,v]) =>
    boundary + '\r\nContent-Disposition: form-data; name="' + k + '"\r\n\r\n' + v + '\r\n').join('') + boundary + '--';
  return body === expected || body === expected + '\r\n';
}

// OAuth2 Proxy's stock auth-only session read, not user-supplied upstream
// headers. The group mapper in IdentityRuntime uses full.path=false. The
// commissioned owner keeps operators+users; V4 adds *only* files-web to the
// two new identities. Treat duplicate headers/claims and extra groups as failure.
function verifyGateway(role, actor, status, h) {
  const names = ['user','preferred-username','email','groups'];
  need(keys(h,names) && names.every(k=>Array.isArray(h[k])));
  if (role === 'anonymous') {
    need(actor == null && status === 401 && names.every(k=>h[k].length === 0)); return;
  }
  need(roles.includes(role) && status === 202 && names.every(k=>h[k].length === 1 &&
    typeof h[k][0] === 'string' && h[k][0].length <= 128));
  need(h.user[0] === actor.subject && h['preferred-username'][0] === actor.login && h.email[0] === actor.email);
  const groups = h.groups[0].split(',').map(g=>g.trim()).sort();
  const expected = groupsFor(role);
  need(groups.length === expected.length && groups.every((g,i)=>g === expected[i]));
}

// Used by guest_multi_origin.fresh's CDP per-hop guard. The trusted outer
// transport still admits TLS, original first-use receipts and private custody.
function actorGate(role, phase, entry, reader, firstUse = null) {
  need(firstUse === null || (phase === 'install' && roles.includes(role)));
  need([...roles,'anonymous'].includes(role) && ['install','reboot','restore'].includes(phase));
  need(role === 'anonymous' ? entry === item(new URL(entry).pathname.split('/')[2]) : entry === LOGIN);
  let hop = 'entry', state, form, tab, posts = 0, native = false, loginSpent = false;
  let repo, upload, pending, refused = false;
  const spent = new Set();
  const authenticated = () => firstUse ? posts === 1 && firstUse.redeemed() : posts === 2;
  function policy(u, method, type, main, body) {
    const doc = main && type === 'Document', xhr = main && ['XHR','Fetch'].includes(type);
    if (u.origin === FILES && method === 'GET' && doc && u.href === entry && hop === 'entry') { hop = 'start'; return true; }
    if (u.origin === EDGE && doc && method === 'GET') {
      // The files GROUP route rewrites /oauth2/start *inside Caddy* on an
      // unauthenticated forward_auth; not the browser-visible ntfy entry rule.
      if (hop === 'check-gateway' && u.href === SESSION) { hop = 'gateway-requested'; return true; }
      if (role !== 'anonymous' && hop === 'idp' && authenticated() && validCallback(u,state)) { hop = 'callback'; return true; }
      return false;
    }
    if (u.origin === AUTH) {
      if (method === 'GET' && type !== 'Document') return u.pathname.startsWith('/resources/') || u.pathname === '/favicon.ico';
      if (hop === 'start' && doc && method === 'GET' && authorization(u,'p0v3-edge',CALLBACK,entry)) {
        state = u.searchParams.get('state'); hop = 'idp'; return true;
      }
      if (role === 'anonymous' || hop !== 'idp' || !doc) return false;
      if (firstUse && posts === 1) return firstUse.policy(u,method);
      if (posts === 1 && method === 'GET' && u.pathname === '/realms/p0v3/login-actions/authenticate' &&
        one(u.searchParams,'client_id','p0v3-edge') && one(u.searchParams,'tab_id',tab) && ['execution','tab_id'].every(k=>u.searchParams.getAll(k).length === 1 &&
          /^[A-Za-z0-9._~-]{1,4096}$/.test(u.searchParams.get(k))) && [...u.searchParams.keys()].every(k=>
          ['execution','tab_id','session_code','client_data','client_id'].includes(k))) return true;
      if (!authn(u.href)) return false;
      if (method === 'POST' && u.href === form && posts < 2) { form = null; posts++; return true; }
      return false;
    }
    if (role === 'anonymous' || u.origin !== FILES) return false;
    if (doc && method === 'GET' && u.href === LOGIN) {
      if (hop === 'callback') { hop = 'returned'; return true; }
      if (hop === 'gateway-bound') { hop = 'app'; return true; }
    }
    if (hop === 'returned' && !doc && method === 'GET' && main && u.pathname.startsWith('/media/')) return true;
    if (hop !== 'app' || !main) return false;
    const p = u.pathname;
    if (method === 'GET') {
      if (!doc && (p.startsWith('/media/') || p === '/favicon.ico' || /^\/avatars?\//.test(p))) return true;
      if (doc) return loginSpent && ([FILES+'/', FILES+'/libraries/', MINE, SHARED].includes(u.href) ||
        (repo && [library(repo), item(repo)].includes(u.href)));
      if (!xhr || !loginSpent) return false;
      if (['/api2/account/info/','/api/v2.1/repos/','/api/v2.1/groups/','/api/v2.1/notifications/',
        '/api/v2.1/activities/','/api2/beshared-repos/'].includes(p)) return true;
      if (role === 'owner' && phase === 'install' && u.href === FILES+'/api2/search-user/?q='+encodeURIComponent(reader)) return true;
      if (!repo) return false;
      const prefix = '/api/v2.1/repos/'+repo+'/';
      if ([prefix, prefix+'dir/', prefix+'file-participants/'].includes(p)) return true;
      if (role === 'owner' && u.href === grant(repo)+'&share_type=user') return true;
      return pending === 'upload' && (u.href === uploadLink(repo) || p === prefix+'file-uploaded-bytes/');
    }
    if (method === 'POST' && doc && u.href === LOGIN && native && !loginSpent) { loginSpent = true; native = false; return true; }
    if (phase === 'install' && role === 'owner' && loginSpent && xhr && pending) {
      let ok = false;
      if (pending === 'create' && method === 'POST' && u.href === FILES+'/api2/repos/?from=web') {
        ok = body === JSON.stringify({name:LIB, passwd:''});
      } else if (pending === 'upload') ok = method === 'POST' && u.href === upload;
      else if (pending === 'share') ok = method === 'PUT' && u.href === grant(repo) && readerForm(body,reader);
      if (ok) { spent.add(pending); pending = null; return true; }
    }
    return false;
  }
  return {
    policy(u, m, ...args) {
      let ok = false;
      try { ok = policy(u, m, ...args); } finally { if (!ok && !['GET','HEAD'].includes(m)) refused = true; }
      return !!ok;
    },
    edgeForm(url) {
      need(!form && role !== 'anonymous' && hop === 'idp' && posts < (firstUse ? 1 : 2) && authn(url));
      const actual=new URL(url).searchParams.get('tab_id');
      if (posts===0) tab=actual; else need(actual===tab);
      if (firstUse) firstUse.bindTab(tab);
      form = url;
    },
    callback(u) { return validCallback(u,state); },
    checkGateway() {
      need(role === 'anonymous' ? hop === 'idp' && posts === 0 : hop === 'returned' && authenticated());
      hop = 'check-gateway';
    },
    checked(actor,status,h) {
      need(hop === 'gateway-requested'); hop = 'unconfirmed'; verifyGateway(role,actor,status,h);
      hop = role === 'anonymous' ? 'anonymous-checked' : 'gateway-bound';
    },
    identityBound() { need(!refused && !form && hop === 'gateway-bound' && authenticated()); hop = 'identity-only'; },
    nativeForm(url) { need(url === LOGIN && hop === 'app' && !native && !loginSpent); native = true; },
    bind(id) { need(uuid(id) && (!repo || repo === id)); repo = id; },
    arm(action) { need(phase === 'install' && role === 'owner' && hop === 'app' && loginSpent && !pending &&
      ['create','upload','share'][spent.size] === action && (action === 'create' ? !repo : !!repo)); pending = action; },
    uploadTarget(url) {
      const prefix = FILES+'/seafhttp/upload-aj/';
      need(pending === 'upload' && !upload && typeof url === 'string' && url.startsWith(prefix));
      const token = url.slice(prefix.length); need(uuid(token) || /^(?:[a-f0-9]{32}|[a-f0-9]{40})$/.test(token));
      upload = url+'?ret-json=1'; return upload;
    },
    done() { need(!refused && !pending && !native && !form && (role === 'anonymous' ? hop === 'anonymous-checked' && posts === 0 :
      hop === 'app' && posts === 2 && loginSpent && spent.size === (role === 'owner' && phase === 'install' ? 3 : 0))); },
  };
}
module.exports = {FILES, AUTH, EDGE, CALLBACK, SESSION, LOGIN, MINE, SHARED, LIB, FILE, roles, uuid, hex, digest,
  keys, library, item, grant, uploadLink, actorPin, input, readerForm, actorGate};
