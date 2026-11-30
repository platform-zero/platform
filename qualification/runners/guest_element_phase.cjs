'use strict';
// Internal phase body for the existing v2 lifecycle. Not an admission point, issuer,
// MAS linker, credential store, browser launcher or receipt writer.
const C=require('./guest_element_contract.cjs'), ui=require('./guest_element_ui.cjs');
const {fresh}=require('./guest_multi_origin.cjs');
const {installJournal,businessLane}=require('./guest_element_writes.cjs');
const auth='https://auth.p0.home.arpa',mas='https://matrix-auth.p0.home.arpa';
const origins=[C.chat,C.matrix,mas,auth];
function policyFor(phase,mxid,lane,peerPolicy) {
  let setup=false, started=false, refused=false, storageId=null;const spent=new Set();
  const gate={begin(){C.need(phase==='install'&&!started);started=setup=true;},end(){C.need(setup && ['room_keys/version','m.secret_storage.key','m.secret_storage.default_key'].every(k=>spent.has(k)));setup=false;}};
  function allow(u,m,type,main,body,committed){
    if (!main) return false;
    if(!origins.includes(u.origin) || u.username || u.password || u.hash)return false;
    const path=u.pathname,read=m==='GET'||m==='HEAD';
    if(u.origin!==C.matrix) {
      if (u.origin===C.chat && (!read || path.startsWith('/_matrix/')))return false;
      // No MAS link/registration form submits. Only already-bound native login;
      // a product that asks for more is a dependency stop, not another click.
      if(u.origin===mas && !read && !(m==='POST' && path==='/oauth2/token'))return false;
      if(u.origin===auth && !read && !(m==='POST' && (path==='/realms/p0v3/login-actions/authenticate' ||
        (phase==='install' && path==='/realms/p0v3/login-actions/required-action'))))return false;
      // Only the reviewed original OIDC/first-use binding may authorize issuer actions.
      return peerPolicy(u,m,type,main,body,committed)===true;
    }
    if (new URL(committed).origin!==C.chat) return false;
    if(!main || path.startsWith('/_synapse/') || type==='Document') return false;
    if(read || m==='OPTIONS')return peerPolicy(u,m,type,main,body,committed)===true;
    const prefix='/_matrix/client/v3/';if(!path.startsWith(prefix))return false;
    const tail=path.slice(prefix.length);
    if (/^(createRoom$|join\/|rooms\/)/.test(tail))return lane.allow(u,m,body);
    const ad='user/'+encodeURIComponent(mxid)+'/account_data/', name=tail.startsWith(ad)?tail.slice(ad.length):'';
    // No DELETE, signing-key reset, room-key deletion or version replacement. The
    // per-account bootstrap writes are possible only inside that role's spent UI intent.
    const bootstrap=m==='POST' && ['keys/device_signing/upload','room_keys/version'].includes(tail) ? tail : m==='PUT' &&
      /^(m\.secret_storage\.(default_key|key\.[A-Za-z0-9_-]{1,128})|m\.megolm_backup\.v1|m\.cross_signing\.(master|self_signing|user_signing))$/.test(name)?name.replace(/^m\.secret_storage\.key\..+$/,'m.secret_storage.key'):null;
    if(bootstrap){
      if(!setup||spent.has(bootstrap)||typeof body!=='string'||body.length>65536||peerPolicy(u,m,type,main,body,committed)!==true)return false;
      const data=JSON.parse(body);
      if(bootstrap==='keys/device_signing/upload'){
        if(!data || Object.keys(data).sort().join(',')!=='master_key,self_signing_key,user_signing_key' ||
          !['master','self_signing','user_signing'].every(usage=>{const k=data[usage+'_key'];if(!k || k.user_id!==mxid || k.usage?.length!==1 || k.usage[0]!==usage || Object.keys(k.keys??{}).length!==1)return false;
            const [[name,value]]=Object.entries(k.keys);return /^[A-Za-z0-9+/]{43}$/.test(value)&&name==='ed25519:'+value;}))return false;
      }
      if(bootstrap==='room_keys/version' && !(data.algorithm==='m.megolm_backup.v1.curve25519-aes-sha2' && /^[A-Za-z0-9+/]{43}=?$/.test(data.auth_data?.public_key)))return false;
      if(bootstrap==='m.secret_storage.key'){if(data.algorithm!=='m.secret_storage.v1.aes-hmac-sha2')return false;storageId=name.slice('m.secret_storage.key.'.length);}
      if(bootstrap==='m.secret_storage.default_key' && !(storageId && data.key===storageId))return false;
      spent.add(bootstrap);return true;
    }
    // Sync/device authentication is not a chat record. Do not turn the external
    // login policy into a catch-all Matrix write/registration grant.
    const session=m==='POST' && ['keys/query','keys/claim','keys/upload','keys/signatures/upload','user_directory/search'].includes(tail);
    const housekeeping=phase==='install' && m==='PUT' && (tail==='room_keys/keys' || /^sendToDevice\/m\.room\.encrypted\/[A-Za-z0-9._~-]+$/.test(tail));
    return (session||housekeeping) && peerPolicy(u,m,type,main,body,committed)===true;
  }
  return {gate, policy(...args){
    // Do not publish transient typing/read receipts just by opening a room.
    if(refused)return false;
    const [u,m]=args;if(u.origin===C.matrix && ['POST','PUT'].includes(m) &&
      /^\/_matrix\/client\/v3\/rooms\/[^/]+\/(typing\/[^/]+|read_markers|receipt\/m\.read(?:\.private)?\/[^/]+)$/.test(u.pathname))return false;
    let ok=false;try{ok=allow(...args);}catch{ok=false;}finally{if(!ok&&!['GET','HEAD','OPTIONS'].includes(args[1]))refused=true;}return ok;},
    finish(){lane.consumed();C.need(!setup&&!refused);}};
}
function executionPin(binding) {
  // Input from qualified-runner's checked disposable v2 invocation. Shape checking
  // here does not replace that admission or authorize calling this on an existing site.
  C.need(binding?.case==='element--workflow--web--browser');
  const pins=['manifestSha256','sourceClosureSha256','imageSha256','chromiumSha256'].map(k=>binding[k]);
  C.need(pins.every(C.digest));return C.pin([binding.case,...pins]);
}
function phaseInput({phase,site,actors,original,originalPin,journalRoot,binding}) {
  const execution=executionPin(binding),bindings=C.identityPins(site,actors);
  if(phase==='install') C.need(original===null && originalPin===null && typeof journalRoot==='string');
  else {
    C.need(['reboot','restore'].includes(phase) && journalRoot==null && C.digest(originalPin) && C.pin(original)===originalPin &&
      original.execution===execution && C.pin(original.bindings)===C.pin(bindings) && C.roomId(original.post.room) && C.eventId(original.post.event) &&
      original.post.sender===actors.creator.mxid && original.post.algorithm===C.algorithm && C.digest(original.post.cipher) && C.digest(original.members));
    C.independentAccounts(original.accounts);
  }
  return bindings;
}
async function chatPhase(input) {
  // original + originalPin independently retained by the v2 outer runner. link()
  // is a required dependency for each original subject, not a default login.
  const {phase,actors,original,browser,link,custody}=input, bindings=phaseInput(input), first=phase==='install';
  C.need(browser.contexts().length===0 && typeof link==='function' && typeof custody?.[first?'sealNew':'openOriginal']==='function');
  const journal=first?installJournal(input.journalRoot,phase):null, accounts={}, links={};
  let room=original?.post.room,post=original?.post,members=original?.members;
  async function person(role,fn) {
    const actor=actors[role], lane=businessLane(role,journal,actors), linked=links[role];
    const boundary=policyFor(phase,actor.mxid,lane,linked.policy);
    return fresh(browser,origins,C.matrix,boundary.policy,async page=>{
      // Native issuer actions and live MAS subject/native-account readback belong to
      // the link owner. A Keycloak cookie or matching preferred_username is insufficient.
      if(first)journal.spend('login-'+role);
      const observed=await linked.signIn(page);
      C.need([...Object.keys(C.registration),'upstreamSub','masSub','mxid'].every(k=>observed[k]===actor[k]));
      const keyHash=await ui.keys(page,role,actor.mxid,bindings[role],journal,original?.accounts[role],custody,boundary.gate);
      accounts[role]={keyHash,...await ui.device(page,actor.mxid,original?.accounts[role])};
      await fn(page,lane);boundary.finish();
    },true);
  }
  try {
    for(const r of C.roles){ // obtain all three reviewed handlers before any browser or business write
      links[r]=await link(r,phase);C.need(typeof links[r]?.policy==='function' && typeof links[r].signIn==='function');
    }
    async function read(page,role,curve) {
      C.need(C.pin(await ui.readTile(page,room,post.event,actors.creator.mxid,curve))===C.pin(post) &&
        await ui.members(page,room,actors)===members);
      accounts[role].sessionBackup=await ui.backedSession(page,post,actors[role].mxid);
      await ui.roster(page,actors);
    }
    if(first) await person('creator',async (a,aw)=>{
      room=await ui.create(a,aw);await ui.invite(a,aw,room,actors.member.mxid);
      await person('member',async (b,bw)=>{
        await ui.join(b,bw,room,actors);members=await ui.members(b,room,actors);
        C.need(members===await ui.members(a,room,actors));const sent=await ui.send(a,aw,room);
        post=await ui.readTile(b,room,sent,actors.creator.mxid,accounts.creator.curve);
        await read(b,'member',accounts.creator.curve);
      });
      await read(a,'creator',accounts.creator.curve);
    });
    else { // Independent readback: no other active case device to share keys.
      for(const role of ['member','creator'])await person(role,p=>read(p,role,original.accounts.creator.curve));
    }
    await person('nonmember',p=>ui.denied(p,room,actors.nonmember.mxid));
    C.independentAccounts(accounts);C.need(browser.contexts().length===0);
    const witness={execution:executionPin(input.binding),bindings,accounts,members,post};if(!first)C.need(C.pin(witness)===input.originalPin);
    return witness; // private phase input to the real outer verifier; not an appliance receipt
  } catch {throw Error('element-chat-phase-incomplete');} finally {journal?.close();}
}
module.exports={chatPhase,phaseInput,policyFor,executionPin};
