'use strict';
// In-memory page/issuer/SPA observations ONLY. No listener, client or cookie.
// Run from the temporary merged tree. The phase, IPC, gates, forms, task actions
// and oracle comparisons are production code. Never return a canned phase result.
const fs=require('node:fs'), path=require('node:path'), assert=require('node:assert/strict');
const base=path.resolve(process.argv[2]), file=process.argv[3], fault=process.argv[4];
const {journey}=require(path.join(base,'guest_donetick_driver.cjs'));
const APP='https://donetick.p0.home.arpa', HOME=APP+'/', AUTH='https://auth.p0.home.arpa', EDGE='https://keycloak-auth.p0.home.arpa';
const cb=EDGE+'/oauth2/callback', actions=AUTH+'/realms/p0v3/login-actions/';
const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
const read=async()=>JSON.parse((await lines.next()).value);
async function control(){
 const packet=await read(); const state=fs.existsSync(file)?JSON.parse(fs.readFileSync(file)):{};
 const before=JSON.stringify(state), seen=new Set(); let r;
 const ask=async m=>{if(m.enter)r=m.enter;process.stdout.write(JSON.stringify(m)+'\n');return (await read()).value;};
 async function open(browser,_orig,_issuer,policy,work){
  const role=r,actor=packet.people[r],first=packet.phase==='install' && !seen.has(r);seen.add(r);
  let doc=HOME,id=0,after=false, pending=[],filter='',dialog='',field={},shown=0;
  const frame={},ctx={pages:()=>[p]}, fields={};
  const auth=AUTH+'/realms/p0v3/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:cb,response_type:'code',
    state:'nonce',code_challenge_method:'S256',code_challenge:'x'.repeat(43),scope:'openid email groups profile'});
  const required=exec=>actions+'required-action?client_id=p0v3-edge&tab_id=t&session_code=s&execution='+exec;
  const form=()=>doc===auth||doc.startsWith(actions+'authenticate')?actions+'authenticate?client_id=p0v3-edge&execution=abc&tab_id=t&session_code=s':doc.replace('&mode=manual','');
  function allow(url,m,type){assert.ok(policy(new URL(url),m,type,true),'unexpected '+type+' '+m+' hop');}
  function reply(url,status=200,m='GET',type='Document',body={},prev=null){
    allow(url,m,type);const req={method:()=>m,resourceType:()=>type.toLowerCase(),isNavigationRequest:()=>type==='Document',redirectedFrom:()=>prev,
      frame:()=>frame,url:()=>url,response:async()=>res};
    const res={url:()=>url,status:()=>status,request:()=>req,json:async()=>body,fromServiceWorker:()=>false,frame:()=>frame,
      headerValue:async k=>k==='location'?HOME:null,headerValues:async k=>{
       const v={'x-auth-request-user':fault==='actor'&&role==='assignee'?packet.people.owner.subject:actor.subject,'x-auth-request-email':actor.email,
         'x-auth-request-preferred-username':actor.login,'x-auth-request-groups':{owner:'users,operators',assignee:'dt-web',nonmember:'dt-web',visitor:''}[role]}[k];return v?[v]:[];}};
    pending=pending.filter(([match,resolve])=>{if(match(res)){resolve(res);return false;}return true;});return res;
  }
  function returned(){const prev=reply(cb+'?code=abc&state=nonce',302).request();after=true;doc=HOME;return reply(HOME,role==='visitor'?403:200,'GET','Document',{},prev);}
  const urlList=APP+'/lists/14',urlTask=APP+'/chore/28',api=APP+'/api/v1/chores/28';
  async function go(url){
    doc=url;if(url===HOME && !after){reply(url,302);doc=auth;return reply(auth);}
    if(url.startsWith(actions+'action-token')){reply(url);return returned();}
    if(url===urlTask && role==='nonmember'){const shell=reply(url);reply(api,404,'GET','Fetch',{error:'Chore not found'});return shell;}
    return reply(url,role==='visitor'&&url===HOME?403:url===EDGE+'/oauth2/auth'?202:200);
  }
  const render=s=>{
    if(s==='Email verification')return doc===required('VERIFY_EMAIL');
    if(s==='Request pending')return state.pending===actor.login;
    if(s==='Chore not found')return role==='nonmember'&&doc===urlTask;
    if(s===state.description)return role!=='nonmember'&&doc===urlTask;
    return true;
  };
  function loc(key,name='',root=''){
   const k=key+' '+String(name); let row='';const selector=()=>(key.includes(':visible,')?(id===1?'kc-passwd-update-form':'kc-totp-settings-form'):key.slice(1));
   const l={waitFor:async opts=>{if(opts?.state!=='hidden'){assert.ok(render(name));if(root.includes('Completed by'))assert.equal(name,state.author);}},
     count:async()=>role==='visitor'&&key.includes('password')||role==='nonmember'&&[state.task,state.description,state.note,state.list].includes(name)?0:1,
     getAttribute:async a=>a==='id'?selector():a==='aria-selected'?'true':key==='a#mode-manual'?required('CONFIGURE_TOTP')+'&mode=manual':name===state.list?urlList:name===state.task?urlTask:null,
     getByRole:(k,v={})=>loc(k,v.name||'',root+'/'+key+' '+name),getByText:s=>loc('text',s,root+'/'+key+' '+name),locator:s=>loc(s,'',key),
     filter:({has})=>{row=has.label; if(root.includes('History'))assert.equal(row,state.note);return l;},label:name,
     inputValue:async()=>key==='textbox'&&name==='Circle code'?'circle123':'',
     innerText:async()=>'A'.repeat(24),allInnerTexts:async()=>['A link has been sent to your address '+actor.email+'.'],
     evaluate:async(fn,arg)=>fn(key.includes('type=submit')?{hasAttribute:()=>false}:{action:form(),method:'post',target:'',ownerDocument:{URL:doc},querySelectorAll:()=>{
       const el={form:null,disabled:false,readOnly:false,getClientRects:()=>[1]};return [el];}},arg),
     fill:async v=>{field[name||key]=v;}, click:async()=>{
       if(key==='a#mode-manual'){doc=await l.getAttribute('href');reply(doc);return;}
       if(key.includes('type=submit')){
         reply(form(),200,'POST');id++;
         if(id===1)doc=first?required('UPDATE_PASSWORD'):form();
         else if(first && id===2)doc=required('CONFIGURE_TOTP'); else if(first)doc=required('VERIFY_EMAIL');else returned();return;
       }
       if(name instanceof RegExp && key==='button'){
         assert.equal(field['input[name=username]'],actor.login);assert.ok(field['input[name=password]']);
         reply(APP+'/api/v1/auth/login',200,'POST','Fetch');reply(APP+'/api/v1/chores/',200,'GET','Fetch',{res:[]});return;
       }
       if(key==='tab'){
         filter=name;if(name==='History'){assert.ok(state.note);reply(api+'/history',200,'GET','Fetch',{res:[{notes:state.note,id:91}]});}return;
       }
       if(key==='link'){
         if(name==='Lists'){doc=APP+'/lists';}
         else if(name==='Circle'){doc=APP+'/circle';}
         else if(name===state.list){doc=urlList;}
         else if(name===state.task){if(root.includes('tabpanel')){
           assert.equal(state.assignee,packet.people.assignee.login);assert.equal(filter,state.note?'Completed':'Assigned to me');}doc=urlTask;}
         else assert.fail('unavailable link');reply(doc);return;
       }
       const writes={'Request to join':['/circles/join','assignee'],Approve:['/circles/members/approve','owner'],
         'Confirm completion':['/chores/28/do','assignee']};
       if(writes[name]){const [u,who]=writes[name];assert.equal(role,who);reply(APP+'/api/v1'+u,200,'POST','Fetch');
         if(name==='Request to join'){assert.equal(field['Circle code'],'circle123');state.pending=actor.login;}
         if(name==='Approve'){assert.equal(state.pending,packet.people.assignee.login);state.member=state.pending;}
         if(name==='Confirm completion'){assert.equal(state.assignee,actor.login);assert.ok(!state.note);state.note=field['Completion note'];state.author=actor.login;}return;}
       if(['New list','New task','Edit task'].includes(name)){dialog=name;return;}
       if(key==='option'){assert.equal(name,state.member);fields.assignee=name;return;}
       if(name==='Save'){assert.equal(role,'owner');const pair={'New list':['/lists/','POST'],'New task':['/chores/','POST'],'Edit task':['/chores/28','PUT']}[dialog];
         reply(APP+'/api/v1'+pair[0],200,pair[1],'Fetch');
         if(dialog==='New list')state.list=field['List name'];if(dialog==='New task'){state.task=field['Task name'];state.description=field.Description;}
         if(dialog==='Edit task')state.assignee=fields.assignee;dialog='';return;}
       if(name==='Account' && fault==='write' && packet.phase!=='install')reply(api+'/do',200,'POST','Fetch');
     }};
   // Use actual nativeSubmit validation JS with minimal DOM fields, not a login RPC.
   if(key.startsWith('#'))l.evaluate=async(fn,arg)=>{const f={action:form(),method:'post',target:'',ownerDocument:{URL:doc}};
     f.querySelectorAll=()=>[{form:f,getClientRects:()=>[1],disabled:false,readOnly:false}];return fn(f,arg);};
   return l;
  }
  const p={context:()=>ctx,mainFrame:()=>frame,url:()=>doc,goto:go,locator:s=>loc(s),getByText:s=>loc('text',s),getByRole:(k,v)=>loc(k,v.name),keyboard:{press:async()=>{}},
    waitForURL:async u=>assert.ok(typeof u==='function'?u(new URL(doc)):doc===u),waitForResponse:match=>new Promise(resolve=>pending.push([match,resolve]))};
  const result=await work(p);assert.equal(pending.length,0);return result;
 }
 const o=await journey({contexts:()=>[]},packet,ask,open);
 if(packet.phase==='install')fs.writeFileSync(file,JSON.stringify(state),{flag:'wx',mode:0o600});else assert.equal(before,JSON.stringify(state));
 process.stdout.write(JSON.stringify({original:o})+'\n');
}
control().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());
