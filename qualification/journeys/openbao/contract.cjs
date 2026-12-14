'use strict';
// Canonical owner inputs and independent live readbacks. No administrative client.
const {createHash} = require('node:crypto');
const {isDeepStrictEqual: equal} = require('node:util');
const {routesFor} = require('../../journey_core/routes.cjs');
const origin = 'https://bao:8200', realm = '/realms/p0v3';
const human = 'keykeeper-bao-human', machine = 'keykeeper-bao-automation-example';
const control = 'keykeeper-bao-negative-control';
const oidc = 'keykeeper-oidc', jwt = 'keykeeper-jwt', role = 'principal';
const uiReturn = `${origin}/ui/vault/auth/${oidc}/oidc/callback`;
const cliReturn = 'http://127.0.0.1:8250/oidc/callback';
const kv = 'keykeeper-team-example', team = 'keykeeper-vault-members';
const session = 'keykeeper-session', member = 'keykeeper-vault-member';
const observe = 'qualification-bao-observer', assign = 'qualification-bao-membership-operator';
const reader = 'qualification-bao-record-reader';
const self = 'auth/token/lookup-self', revoke = 'auth/token/revoke-self', caps = 'sys/capabilities-self';
const group = id => `identity/group/id/${id}`, entity = id => `identity/entity/id/${id}`;
const policy = name => `sys/policies/acl/${name}`;
const digest = x => createHash('sha256').update(x).digest('hex');
const need = ok => { if (!ok) throw Error('native observation mismatch'); };
const uuid = x => typeof x === 'string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(x) && !/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(x);
const keys = (o, list) => need(o && equal(Object.keys(o).sort(), [...list].sort()));
const exact = (o, fields) => { for (const [k,v] of Object.entries(fields)) need(equal(o[k],v)); };
const empty = v => v == null || v === '' || equal(v,[]) || equal(v,{});
const absent = (o, fields) => { for (const key of fields) need(empty(o[key])); };
const sessionRules = {[self]:['read'], [revoke]:['update'], [caps]:['update']};
const appRules = {[kv+'/data/*']:['create','read','update'], [kv+'/metadata']:['list'], [kv+'/metadata/*']:['list','read']};
function paths(record) {
  need(typeof record==='string' && /^demos\/journey-[a-f0-9]{32}$/.test(record));
  return {data:`${kv}/data/${record}`, meta:`${kv}/metadata/${record}`, list:`${kv}/metadata/demos`,
    destroy:`${kv}/destroy/${record}`, remove:`${kv}/delete/${record}`};
}
function validate(f, mode) {
  keys(f,['schema','phase','case','profile','site','siteId','cluster','issuer','group','record','actors','accessors']);
  need(f.schema===1 && f.phase==='disposable-install' && f.case===mode && ['web','cli','agent'].includes(mode));
  need(['small-sso','integrated-sso','integrated-domain'].includes(f.profile));
  need(f.site===(f.profile==='integrated-domain'?'disposable':'scoped-arpa'));
  need(f.issuer===routesFor(f.site).issuer+realm);
  paths(f.record);
  const parity = mode==='agent';
  keys(f.actors,parity?['alice','agent']:['alice','bob']);
  keys(f.accessors,parity?[oidc,jwt]:[oidc]);
  const ids = [f.siteId,f.cluster,f.group];
  for (const a of Object.values(f.actors)) {
    keys(a,['sub','id','alias']); ids.push(a.sub,a.id,a.alias);
  }
  need(ids.every(uuid) && new Set(ids).size===ids.length);
  const mounts = Object.values(f.accessors);
  need(mounts.every(x=>typeof x==='string' && /^auth_[a-z0-9_-]{5,100}$/.test(x)) && new Set(mounts).size===mounts.length);
}
function render(rules) {
  return Object.entries(rules).map(([p,c])=>`path "${p}" { capabilities = ${JSON.stringify(c)} }\n`).join('');
}
function policies(f) {
  const {data} = paths(f.record), target = group(f.group);
  const watched = [self,'sys/auth',`sys/mounts/${kv}`,`${kv}/config`,target,...Object.values(f.actors).map(a=>entity(a.id)),
    ...Object.keys(f.accessors).flatMap(m=>[`auth/${m}/config`,`auth/${m}/role/${role}`]),
    ...[session,member,observe,assign,reader].map(policy)];
  return {[session]:render(sessionRules),[member]:render(appRules),
    [observe]:render(Object.fromEntries(watched.map(p=>[p,['read']]))),
    [reader]:render({[self]:['read'],[data]:['read']}),
    [assign]:render({[self]:['read']})+`path "${target}" {\n  capabilities = ["update"]\n  required_parameters = ["member_entity_ids"]\n  allowed_parameters = { "member_entity_ids" = [] }\n}\n`};
}
function authSpec(f,mount,ca) {
  const interactive = mount===oidc, client = interactive?human:machine;
  const config = {oidc_discovery_url:f.issuer, bound_issuer:f.issuer, oidc_discovery_ca_pem:ca,
    jwt_supported_algs:['RS256'], ...(interactive?{oidc_client_id:human,oidc_response_types:['code'],oidc_response_mode:'query'}:{})};
  const login = {role_type:interactive?'oidc':'jwt', user_claim:'sub', bound_audiences:[client], bound_claims_type:'string',
    bound_claims:interactive?{azp:human}:{azp:machine,typ:'Bearer'}, token_type:'service',token_policies:[session],
    token_no_default_policy:true,token_ttl:300,token_explicit_max_ttl:300,
    ...(interactive?{allowed_redirect_uris:[uiReturn,cliReturn]}:{bound_subject:f.actors.agent.sub,
      clock_skew_leeway:-1, expiration_leeway:-1,not_before_leeway:-1})};
  return {config,login};
}
function checkActor(actual,f,who,assigned) {
  const a=f.actors[who], groups=assigned?[f.group]:[];
  exact(actual,{id:a.id, name:'p0-keykeeper-'+digest(f.issuer+'\0'+a.sub),disabled:false,metadata:{issuer:f.issuer,subject:a.sub}});
  absent(actual,['policies','inherited_group_ids','merged_entity_ids']);
  for (const k of ['direct_group_ids','group_ids']) need(k in actual && equal(actual[k]??[],groups));
  need(actual.aliases.length===1);
  const alias=actual.aliases[0];
  exact(alias,{id:a.alias,name:a.sub,canonical_id:a.id,mount_accessor:f.accessors[who==='agent'?jwt:oidc]});
  absent(alias,['merged_from_canonical_ids']);
}
function checkGroup(g,f,members) {
  exact(g,{id:f.group,name:team,type:'internal',policies:[member]});
  absent(g,['parent_group_ids','member_group_ids','alias']);
  need('member_entity_ids' in g && equal([...(g.member_entity_ids??[])].sort(),members.map(w=>f.actors[w].id).sort()));
}
function checkSelf(info,f,who,assigned) {
  const a=f.actors[who];
  exact(info,{entity_id:a.id,type:'service',policies:[session],explicit_max_ttl:300,
    path:who==='agent'?`auth/${jwt}/login`:`auth/${oidc}/oidc/callback`});
  need(info.meta.role===role && Number.isInteger(info.ttl) && info.ttl>0 && info.ttl<=300);
  need(equal(info.identity_policies??[],assigned?[member]:[]) && empty(info.external_namespace_policies));
}
function capabilities(f,assigned) {
  const p=paths(f.record);
  return {...sessionRules, [p.data]:assigned?['create','read','update']:['deny'],[p.list]:assigned?['list','read']:['deny'],
    [p.meta]:assigned?['list','read']:['deny'],[p.remove]:['deny'],[p.destroy]:['deny'],
    [policy(member)]:['deny'],[group(f.group)]:['deny'],['secret/data/'+f.record]:['deny']};
}
function value(doc,v,expected) {
  exact(doc.metadata,{version:v,destroyed:false,deletion_time:''});
  need(equal(doc.data,{value:expected}));
}
function decision(response,status,message) {
  need(response.status===status);
  if (message) need(equal(response.body.errors,[message]) || (status===403 && message==='permission denied' &&
    equal(response.body.errors,['1 error occurred:\n\t* permission denied\n\n'])));
  return response.body;
}
module.exports={origin,realm,human,machine,control,oidc,jwt,role,uiReturn,cliReturn,kv,team,session,member,reader,assign,observe,
  self,revoke,caps,group,entity,policy,digest,need,uuid,keys,exact,empty,absent,paths,validate,policies,authSpec,checkActor,
  checkGroup,checkSelf,capabilities,value,decision,equal};
