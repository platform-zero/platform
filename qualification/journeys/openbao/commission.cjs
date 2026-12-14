'use strict';
// Pure fresh-install request builders for the independent custodian. Deliberately
// no HTTP client, token, init, unseal, bootstrap replay or generated identities.
const c=require('./contract.cjs');
const {need,uuid,oidc,jwt,role,kv}=c;
function check(source) {
  c.keys(source,['profile','phase','issuer','subjects']);
  need(source.phase==='disposable-install' && ['human','parity'].includes(source.profile));
  need(source.issuer==='https://auth.p0.home.arpa/realms/p0v3');
  c.keys(source.subjects,source.profile==='human'?['alice','bob']:['alice','agent']);
  const subs=Object.values(source.subjects);
  need(subs.every(uuid)&&new Set(subs).size===subs.length);
}
function authentication(source,issuerCa) {
  check(source);
  const parity=source.profile==='parity';
  const f={issuer:source.issuer,actors:parity?{agent:{sub:source.subjects.agent}}:{}};
  const requests=[{path:'sys/mounts/'+kv,body:{type:'kv',options:{version:'2'}}},
    {path:kv+'/config',body:{cas_required:true}}];
  for(const mount of parity?[oidc,jwt]:[oidc]) {
    const {config,login}=c.authSpec(f,mount,issuerCa);
    requests.push({path:'sys/auth/'+mount,body:{type:login.role_type}},
      {path:`auth/${mount}/config`,body:config,
        // The owner must inject this slot only into the private code exchange
        // configuration, never into case custody or a command argument.
        ...(mount===oidc?{requiredPrivateFields:{oidc_client_secret:'oidc-'+c.human}}:{})},
      {path:`auth/${mount}/role/${role}`,body:login});
  }
  return requests;
}
function identity(source,who) {
  check(source);need(Object.hasOwn(source.subjects,who));
  const issuer=source.issuer,subject=source.subjects[who];
  const name='p0-keykeeper-'+c.digest(issuer+'\0'+subject);
  return {path:'identity/entity/name/'+name,body:{name,metadata:{issuer,subject},policies:[]}};
}
function link(source,who,entity,mounts) {
  const expected=identity(source,who).body;
  c.exact(entity,{name:expected.name,metadata:expected.metadata,disabled:false});
  c.absent(entity,['policies','aliases','merged_entity_ids','group_ids','direct_group_ids','inherited_group_ids']);
  const path=who==='agent'?jwt:oidc,mount=mounts[path+'/'];
  need(uuid(entity.id)&&mount.type===(path===jwt?'jwt':'oidc')&&/^auth_[a-z0-9_-]{5,100}$/.test(mount.accessor));
  return {path:'identity/entity-alias',body:{name:source.subjects[who],canonical_id:entity.id,mount_accessor:mount.accessor}};
}
function assignment(source,entities,mounts,members) {
  check(source);c.keys(entities,Object.keys(source.subjects));
  need(c.equal(members,['alice'])); // No default membership, and no grant inferred from login.
  const ids=new Set();
  for(const [who,entity] of Object.entries(entities)) {
    const expected=link(source,who,{...entity,aliases:[]},mounts).body;
    need(entity.aliases.length===1);
    const alias=entity.aliases[0];c.exact(alias,expected);c.absent(alias,['merged_from_canonical_ids']);
    need(uuid(alias.id));ids.add(entity.id);ids.add(alias.id);
  }
  need(ids.size===2*Object.keys(entities).length);
  return {path:'identity/group/name/'+c.team,body:{name:c.team,type:'internal',policies:[c.member],
    member_entity_ids:members.map(w=>entities[w].id)}};
}
function policyInputs(f) {
  c.validate(f,f.case);
  return Object.entries(c.policies(f)).map(([name,policy])=>({path:c.policy(name),body:{policy}}));
}
module.exports={authentication,identity,link,assignment,policyInputs};
