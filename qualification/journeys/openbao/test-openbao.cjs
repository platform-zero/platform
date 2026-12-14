'use strict';
// Deterministic protocol doubles except for synthetic values, IDs and ephemeral test signing keys.
// Never import an owner site, start a service or mint qualification evidence.
const test=require('node:test');
const assert=require('node:assert/strict');
const {randomUUID,generateKeyPairSync,sign}=require('node:crypto');
const c=require('./contract.cjs');
const cases=require('./scoped.json');
const {fixture}=require('./observe.cjs');
const {exercise,cas,stale,missing}=require('./exercise.cjs');
const {evidence,admission,project}=require('./run.cjs');
const b=require('./browser.cjs');
const {gate}=require('./web.cjs');
const cli=require('./cli.cjs');
const {agent,verifyAccess}=require('./agent.cjs');
const {Readable}=require('node:stream');
const fs=require('node:fs');
const path=require('node:path');
const {spawnSync}=require('node:child_process');

const actor=()=>({id:randomUUID(),alias:randomUUID(),sub:randomUUID()});
function model(mode) {
  const other=mode==='agent'?'agent':'bob';
  return {schema:1,phase:'disposable-install',case:mode,site:'scoped-arpa',profile:'small-sso',
    issuer:'https://auth.p0.home.arpa/realms/p0v3',siteId:randomUUID(),cluster:randomUUID(),group:randomUUID(),
    record:'demos/journey-'+'a'.repeat(32),actors:{alice:actor(),[other]:actor()},
    accessors:{[c.oidc]:'auth_oidc_12345678',...(mode==='agent'?{[c.jwt]:'auth_jwt_12345678'}:{})}};
}
const ok=data=>({status:200,body:{data}});
const no=()=>({status:403,body:{errors:['permission denied']}});
function simulation(mode,fault='') {
  const f=model(mode);c.validate(f,mode);
  const p=c.paths(f.record), data=[], calls=[],changes=[],events=[];
  const members=new Set(['alice']);
  const id=w=>f.actors[w].id;
  const details=n=>({data:{value:data[n-1]},metadata:{version:n,destroyed:false,deletion_time:''}});
  const rules=c.policies(f);
  const special=name=>ok({policies:[name],type:'service',ttl:500,explicit_max_ttl:800});
  const controls={
    async observer(method,path) {
      assert.equal(method,'GET');
      if(path===c.self) return special(c.observe);
      if(path===c.group(f.group)) return ok({id:f.group,name:c.team,type:'internal',policies:[c.member],
        member_entity_ids:[...members].map(id),parent_group_ids:fault==='parent'?[randomUUID()]:[],alias:{}});
      if(path==='sys/auth') return ok(Object.fromEntries(Object.entries(f.accessors).map(([m,accessor])=>[m+'/',
        {accessor:fault==='accessor'?'auth_new':accessor,type:m===c.oidc?'oidc':'jwt'}])));
      if(path==='sys/mounts/'+c.kv) return ok({type:'kv',options:{version:fault==='v1'?'1':'2'}});
      if(path===c.kv+'/config') return ok({cas_required:true});
      for(const m of Object.keys(f.accessors)) {
        const {config,login}=c.authSpec(f,m,'CA');
        if(path===`auth/${m}/config`) return ok(config);
        if(path===`auth/${m}/role/principal`) return ok(fault==='direct'?{...login,token_policies:[c.session,c.member]}:login);
      }
      for(const [name,policy] of Object.entries(rules)) if(path===c.policy(name)) return ok({name,
        policy:name===c.assign&&fault==='operator'?policy+'path "*" { capabilities = ["read"] }':policy});
      for(const [who,a] of Object.entries(f.actors)) if(path===c.entity(a.id)) {
        const groups=members.has(who)?[f.group]:[];
        return ok({id:a.id,name:'p0-keykeeper-'+c.digest(f.issuer+'\0'+a.sub),disabled:false,metadata:{issuer:f.issuer,subject:a.sub},
          group_ids:groups,direct_group_ids:groups,policies:[],aliases:[{id:a.alias,canonical_id:a.id,name:a.sub,
            mount_accessor:fault==='alias'?'guess':f.accessors[who==='agent'?c.jwt:c.oidc]}]});
      }
      throw Error('unexpected observer path');
    },
    async operator(method,path,body) {
      if(path===c.self) return special(c.assign);
      assert.equal(method,'POST');assert.equal(path,c.group(f.group));assert.deepEqual(Object.keys(body),['member_entity_ids']);
      members.clear();
      for(const item of body.member_entity_ids) members.add(Object.keys(f.actors).find(w=>id(w)===item));
      changes.push([...members]);
      if(fault==='group-lost') throw Error('dropped ack');
      return {status:204};
    },
    async reader(method,path) {
      assert.equal(method,'GET');
      if(path===c.self) return special(c.reader);
      assert.equal(path.split('?')[0],p.data);
      if(!data.length) return {status:404,body:{errors:[]}};
      return ok(details(Number(path.split('=')[1])||data.length));
    }
  };
  const owner=fixture(f,controls,'CA');
  async function login(who,kind) {
    const token=randomUUID(); let alive=true;
    calls.push(['login',who,kind]);
    async function call(method,path,body) {
      const yes=members.has(who);
      if(!alive || (fault==='expiry'&&who==='alice'&&!yes)) return no();
      if(path===c.self) return ok({id:token,entity_id:id(who),type:'service',policies:[c.session],identity_policies:yes?[c.member]:[],
        meta:{role:c.role},path:who==='agent'?`auth/${c.jwt}/login`:`auth/${c.oidc}/oidc/callback`,ttl:210,explicit_max_ttl:300});
      if(path===c.caps) return ok(c.capabilities(f,yes));
      if(path===p.data && method==='POST') {
        assert.equal(body.options.cas,data.length);calls.push(['update-denied',who,data.length]);
        if(fault==='redirect') return {status:302};
        if(fault==='wrong-denial') return {status:403,body:{errors:['expired']}};
        if(fault==='revocation' && who==='alice') return ok({version:3});
      }
      if(!yes) return no();
      if(path===p.data) return ok(details(data.length));
      if(path===p.list) return ok({keys:[f.record.slice(6)]});
      if(path===p.meta) return ok({versions:{...data},current_version:data.length});
      return no();
    }
    return {token,call,
      async save(n,v) {assert(members.has(who));assert.equal(data.length,n);data.push(v);if(fault==='lost') throw Error('lost write');},
      async reveal(n,v) {assert.equal(v,data[n-1]);},
      async reject(body,msg) {assert.equal(body.options?.cas,msg===stale?data.length-1:undefined);assert([stale,missing].includes(msg));},
      async logout() {alive=fault==='cache-only';},
      async logoutIssuer() {assert(!alive);calls.push(['issuer-logout',who]);}
    };
  }
  const idCase=Object.keys(cases).find(k=>cases[k].client===mode);
  const proof=evidence({fixture:f},idCase,row=>events.push(row));
  return {f,owner,controls,login,data,events,calls,changes,async run(){await exercise(f,owner,login,proof.mark);proof.complete();}};
}
for(const mode of ['web','cli','agent']) test(mode+': explicit memberships, real CAS numbers and redacted outcomes',async()=>{
  const s=simulation(mode);await s.run();const parity=mode==='agent';
  assert.deepEqual(s.changes,parity?[['alice','agent'],['agent'],['alice','agent'],['alice']]:[[],['alice']]);
  assert.deepEqual(s.calls.filter(x=>x[0]==='update-denied').map(x=>x.slice(1)),
    parity?[['agent',2],['alice',4],['agent',4]]:[['bob',2],['alice',2]]);
  assert.deepEqual(s.calls.filter(x=>x[0]==='login').map(x=>x[2]),['mfa','sso',parity?'workload':'mfa']);
  assert.equal(s.data.length,parity?4:2);
  assert.equal(s.events.at(-1).scored,false);
  for(const value of [...s.data,'https://','client_token','subject','callback','password']) assert(!JSON.stringify(s.events).includes(value));
});
for(const fault of ['v1','alias','accessor','direct','parent','operator','expiry','redirect','wrong-denial','revocation','lost','group-lost','cache-only'])
  test('stop without retry: '+fault,async()=>{
    const s=simulation('web',fault);await assert.rejects(s.run());
    assert(!s.events.some(r=>r.status==='diagnostic-complete'));
    if(['alias','accessor','direct','parent','operator'].includes(fault)) assert.equal(s.calls.length,0);
    if(fault==='lost') assert.equal(s.data.length,1);
    if(['group-lost','revocation','expiry'].includes(fault)) assert.deepEqual(s.changes,[[]]);
  });

test('membership changes require the exact next transition and stop on lost acknowledgement',async()=>{
  const s=simulation('web','group-lost');
  await assert.rejects(s.owner.set([]));
  await s.owner.authorize();
  await assert.rejects(s.owner.set(['alice']));
  assert.deepEqual(s.changes,[]);
  await assert.rejects(s.owner.set([]));
  await assert.rejects(s.owner.authorize());
  await assert.rejects(s.owner.set([]));
  await assert.rejects(s.owner.set(['alice']));
  assert.deepEqual(s.changes,[[]]);
});

test('the runner blocks missing custody without opening evidence or leaking arguments',()=>{
  for(const key of Object.keys(cases)) {
    const r=spawnSync(process.execPath,[path.join(__dirname,'run.cjs'),key,'a'.repeat(64),'/nonexistent/unavailable'],
      {encoding:'utf8',stdio:['ignore','pipe','pipe','ignore','ignore'],env:{},timeout:5000});
    assert.equal(r.status,2);assert.equal(r.stdout,'');
    assert.equal(r.stderr,'OpenBao blocked or incomplete; no credit. Do not replay.\n');
  }
});

test('native grants, role bindings and discovery match the principal v2 references',()=>{
  const source=name=>fs.readFileSync(path.join(__dirname,'../../../graph/components/openbao/principals-v2',name),'utf8');
  const f=model('agent');
  for(const [kind,m] of [['human',c.oidc],['machine',c.jwt]]) {
    const spec=c.authSpec(f,m,'CA');
    const auth=JSON.parse(source(kind+'-auth.json'));
    const role=JSON.parse(source(kind+'-role.json'));
    if(kind==='human')role.allowed_redirect_uris[0]=c.uiReturn;
    else role.bound_subject=f.actors.agent.sub;
    assert.deepEqual(spec.login,role);
    assert.deepEqual(spec.config,{...auth,oidc_discovery_url:f.issuer,bound_issuer:f.issuer,oidc_discovery_ca_pem:'CA'});
  }
  const normalize=text=>text.replace(/#[^\n]*/g,'').replace(/\s/g,'');
  for(const [name,file] of [[c.member,'application-role.hcl'],[c.session,'session.hcl']])
    assert.equal(normalize(c.policies(f)[name]),normalize(source(file)));
});

test('owner requests require original mount, no implicit grant, no machine on human selection',()=>{
  const setup=require('./commission.cjs');
  for(const mode of ['web','agent']) {
    const f=model(mode), who=Object.keys(f.actors);
    const source={phase:f.phase,issuer:f.issuer,profile:mode==='web'?'human':'parity',
      subjects:Object.fromEntries(who.map(w=>[w,f.actors[w].sub]))};
    const steps=setup.authentication(source,'offline CA');
    assert.equal(steps.some(s=>s.path==='sys/auth/'+c.jwt),mode==='agent');
    assert(!steps.some(s=>/init|unseal|token\/create/.test(s.path)));
    assert.throws(()=>setup.authentication({...source,phase:'restore'},'CA'));
    const mounts=Object.fromEntries(Object.entries(f.accessors).map(([m,accessor])=>[m+'/',{type:m===c.oidc?'oidc':'jwt',accessor}]));
    const entities={};
    for(const w of who) {
      const e={...setup.identity(source,w).body,id:f.actors[w].id,disabled:false};
      const alias=setup.link(source,w,e,mounts).body;
      entities[w]={...e,aliases:[{...alias,id:f.actors[w].alias}]};
    }
    assert.throws(()=>setup.assignment(source,entities,mounts));
    assert.throws(()=>setup.assignment(source,entities,mounts,who));
    assert.deepEqual(setup.assignment(source,entities,mounts,['alice']).body.member_entity_ids,[f.actors.alice.id]);
    mounts[c.oidc+'/'].accessor='auth_recreated';
    assert.throws(()=>setup.assignment(source,entities,mounts,['alice']));
  }
});

test('cold readback fails before login on drift, accepts no operator and never mutates',async()=>{
  const {verifyOriginal}=require('./cold.cjs');
  const s=simulation('web');s.data.push('fixture-one','fixture-two');
  const {f,controls,login}=s;
  const oracle={fixture:f,versions:s.data.map(c.digest)};
  const target={phase:'isolated-cold-restore',siteId:randomUUID(),cluster:f.cluster,issuer:f.issuer,issuerCa:'CA',
    subjects:{alice:f.actors.alice.sub,bob:f.actors.bob.sub}};
  const clients={observer:controls.observer,reader:controls.reader};
  await assert.rejects(verifyOriginal(oracle,target,controls,login));
  await assert.rejects(verifyOriginal({...oracle,versions:[c.digest('substitute'),oracle.versions[1]]},target,clients,login));
  await assert.rejects(verifyOriginal(oracle,{...target,cluster:randomUUID()},clients,login));
  const alias=simulation('web','alias');
  const other=alias.f;
  await assert.rejects(verifyOriginal({...oracle,fixture:other},{...target,cluster:other.cluster,
    subjects:{alice:other.actors.alice.sub,bob:other.actors.bob.sub}},
    {observer:alias.controls.observer,reader:alias.controls.reader},login));
  assert.deepEqual(s.calls,[]);
  assert.equal(await verifyOriginal(oracle,target,clients,login),oracle);
  assert.deepEqual(s.data,['fixture-one','fixture-two']);assert.deepEqual(s.changes,[]);
  assert(!s.calls.some(x=>x[0]==='update-denied'));
});

test('one exact same-frame UI permit, PUT on edit, poisoned on ambiguous response',async()=>{
  const endpoint=c.origin+'/v1/'+c.paths(model('web').record).data;
  const permit=gate(endpoint), frame={}, page={mainFrame:()=>frame,waitForResponse:async fn=>{
    await new Promise(resolve=>setImmediate(resolve));assert(fn({request:()=>r}));
    return {status:()=>n?500:200,json:async()=>({data:{version:1}})};
  }};
  let n=0;
  const r={method:()=>n?'PUT':'POST',headers:()=>({'x-vault-token':'fake'}),frame:()=>frame,redirectedFrom:()=>null,postDataJSON:()=>cas(n,'synthetic')};
  permit.bind('fake',page);
  const save=()=>permit.once(page,cas(n,'synthetic'),()=>permit.guard(r,new URL(endpoint)));
  await save();n++;await assert.rejects(save);await assert.rejects(save);
  assert.throws(()=>permit.guard(r,new URL(endpoint)));
});

test('strict PKCE, client, issuer, state and callback; CLI reads the private stderr pipe',async()=>{
  const url=new URL(require('../../journey_core/routes.cjs').issuer+c.realm+'/protocol/openid-connect/auth');
  const state='s'.repeat(20);
  url.search=new URLSearchParams({client_id:c.human,redirect_uri:c.cliReturn,scope:'openid',response_type:'code',
    state,nonce:'n'.repeat(20),code_challenge:'z'.repeat(43),code_challenge_method:'S256'});
  assert.equal(await cli.prompt(Readable.from(['login\n    '+url.href.slice(0,25),url.href.slice(25)+'\n'])),url.href);
  for(const key of ['state','redirect_uri','code_challenge','client_id']) assert.throws(()=>b.checkAuthorization(url.href+'&'+key+'=x',c.cliReturn));
  for(const raw of [url.href.replace('S256','plain'),url.href+'&prompt=login',url.href.replace(url.hostname,'elsewhere.invalid')])
    assert.throws(()=>b.checkAuthorization(raw,c.cliReturn));
  assert.equal(b.checkCallback(c.cliReturn+'?state='+state+'&code=x',c.cliReturn,state),'x');
  assert.throws(()=>b.checkCallback(c.uiReturn+'?state='+state+'&code=x',c.cliReturn,state));
  assert.throws(()=>b.checkCallback(c.uiReturn+'?state=wrong&code=x',c.uiReturn,state));
  const env=cli.environment('/sandbox');assert(!('BAO_TOKEN' in env));assert.equal(env.BAO_MAX_RETRIES,'0');
  assert(!cli.loginArgs.some(a=>a.includes('token')||a.includes('secret')));
  const msg=`URL: PUT ${c.origin}/v1/example\nCode: 403. Errors:\n\n* 1 error occurred:\n\t* permission denied\n\n`;
  c.decision(cli.failure(msg,'example'),403,'permission denied');assert.throws(()=>cli.failure(msg,'other'));
});

test('no custody substitution, duplicate principals, operator, restore or unrelated credentials',()=>{
  const f=model('web');c.validate(f,'web');
  const user=user=>({user,password:randomUUID(),secret:'A'.repeat(user.length+18)});
  const body={alice:user('baoalice'),bob:user('baobob'),reader:randomUUID(),operator:randomUUID(),observer:randomUUID()};
  const raw=JSON.stringify(body);project(raw,{projectionSha256:c.digest(raw),fixture:f});
  for(const input of [{...body,root:'forbidden'},{...body,reader:body.operator}]) {
    const bad=JSON.stringify(input);assert.throws(()=>project(bad,{projectionSha256:c.digest(bad),fixture:f}));
  }
  for(const change of [{phase:'restore'},{group:f.actors.alice.id},{issuer:'http://auth.p0.home.arpa'}, {actors:{...f.actors,bob:f.actors.alice}}])
    assert.throws(()=>c.validate({...f,...change},'web'));
  assert.throws(()=>admission('{}','0'.repeat(64),'openbao.version-secret',1));
});

test('real RS256 workload verification and negative-client/role controls precede login',async()=>{
  const f=model('agent');const key=generateKeyPairSync('rsa',{modulusLength:2048});
  const keys=[{...key.publicKey.export({format:'jwk'}),use:'sig',alg:'RS256',kid:'fixture'}];
  const now=Math.floor(Date.now()/1000);
  const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
  function signed(client,extra={}) {
    const input=encode({alg:'RS256',kid:'fixture'})+'.'+encode({iss:f.issuer,sub:client===c.machine?f.actors.agent.sub:randomUUID(),
      azp:client,typ:'Bearer',aud:client,iat:now-1,exp:now+90,...extra});
    return input+'.'+sign('RSA-SHA256',Buffer.from(input),key.privateKey).toString('base64url');
  }
  for(const change of [{azp:c.human},{exp:now},{exp:now+180},{typ:'ID'},{aud:[c.machine,c.human]},{iss:'other'}])
    assert.throws(()=>verifyAccess(signed(c.machine,change),keys,f.issuer,c.machine,now));
  const paths=[];const api={
    idp:async(m,p,body)=>({status:200,body:p==='certs'?{keys}:{token_type:'Bearer',access_token:signed(body.get('client_id'))}}),
    public:async(m,path,body)=>{
      paths.push(path);assert.equal(body.role,'principal');
      if(paths.length===1)return {status:400,body:{errors:['error validating token: mismatch']}};
      if(paths.length===2)return {status:400,body:{errors:['role with oidc role_type is not allowed']}};
      return {status:200,body:{auth:{client_token:'separate',entity_id:f.actors.agent.id,token_policies:[c.session]}}};
    }, session:t=>{assert.equal(t,'separate');}
  };
  await agent(api,f,{[c.machine]:randomUUID(),[c.control]:randomUUID()});
  assert.deepEqual(paths,[c.jwt,c.oidc,c.jwt].map(m=>`auth/${m}/login`));
});
