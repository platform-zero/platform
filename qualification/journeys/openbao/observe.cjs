'use strict';
const c=require('./contract.cjs');
const {need,exact,decision,absent,empty}=c;

// The observer has no KV permission. The independent KV reader has only a single
// record. Neither the browser, CLI nor workload gets any of these three clients.
async function technical(client,name) {
  const info=decision(await client('GET',c.self),200).data;
  exact(info,{policies:[name],type:'service'});
  absent(info,['identity_policies','external_namespace_policies','entity_id']);
  need(Number.isInteger(info.ttl)&&info.ttl>0&&info.ttl<=900&&info.explicit_max_ttl>0&&info.explicit_max_ttl<=900);
}
function inspection(f, {observer,reader}, ca) {
  const read=async p=>decision(await observer('GET',p),200).data;
  async function checkRoster(members) {
    c.checkGroup(await read(c.group(f.group)),f,members);
    for (const [who,a] of Object.entries(f.actors)) c.checkActor(await read(c.entity(a.id)),f,who,members.includes(who));
  }
  async function bindings() {
    await technical(observer,c.observe);
    await technical(reader,c.reader);
    for(const [name,text] of Object.entries(c.policies(f))) {
      const policy=await read(c.policy(name));
      need(policy.name===name && policy.policy.trim()===text.trim() && !policy.templated);
    }
    const mount=await read('sys/mounts/'+c.kv);
    need(mount.type==='kv' && mount.options.version==='2');
    need((await read(c.kv+'/config')).cas_required===true);
    const mounts=await read('sys/auth');
    if(!f.actors.agent) need(!mounts[c.jwt+'/']);
    for(const [m,accessor] of Object.entries(f.accessors)) {
      const {config,login}=c.authSpec(f,m,ca);
      exact(mounts[m+'/'],{accessor,type:login.role_type});
      const auth=await read(`auth/${m}/config`);
      exact(auth,config);
      absent(auth,['default_role','jwks_url','jwt_validation_pubkeys']);
      if(m===c.jwt) need(empty(auth.oidc_client_id));
      const role=await read(`auth/${m}/role/${c.role}`);
      exact(role,login);
      absent(role,['groups_claim','token_bound_cidrs','claim_mappings','oauth2_metadata','oidc_scopes']);
      need(!role.verbose_oidc_logging&&!role.token_period&&!role.token_num_uses&&!role.token_policies_template_claims&&!role.user_claim_json_pointer);
      if(m===c.oidc) need(empty(role.bound_subject)&&(!role.callback_mode||role.callback_mode==='client'));
    }
    await checkRoster(['alice']);
  }
  return {bindings,checkRoster};
}
function fixture(f, {observer,operator,reader}, ca) {
  const {bindings,checkRoster}=inspection(f,{observer,reader},ca);
  const transitions=f.case==='agent'?[['alice','agent'],['agent'],['alice','agent'],['alice']]:[[],['alice']];
  let step=-1, attempted=false;
  async function authorize() {
    need(!attempted);attempted=true;
    await bindings();
    await technical(operator,c.assign);
    const absentRecord=await reader('GET',c.paths(f.record).data);
    need(absentRecord.status===404 && !absentRecord.body.data);
    step=0;
  }
  async function set(members) {
    const index=step;
    need(index>=0 && index<transitions.length && c.equal(members,transitions[index]));
    step=-1; // only an acknowledged operation and complete readback can re-arm the next change
    await checkRoster(index===0?['alice']:transitions[index-1]);
    const member_entity_ids=members.map(w=>f.actors[w].id);
    const reply=await operator('POST',c.group(f.group),{member_entity_ids});
    need(reply.status===204 || (reply.status===200 && reply.body.data.id===f.group));
    await checkRoster(members);
    step=index+1;
  }
  async function corroborate(values) {
    for(const [i,v] of values.entries()) {
      const result=await reader('GET',c.paths(f.record).data+`?version=${i+1}`);
      c.value(decision(result,200).data,i+1,v);
    }
    c.value(decision(await reader('GET',c.paths(f.record).data),200).data,values.length,values.at(-1));
  }
  return {authorize,set,corroborate};
}
module.exports={fixture,inspection};
