'use strict';
// Disposable source-copy only. Stub Chromium DOM/CDP, issuer, TLS and native
// request I/O. The real first-use witness, grant broker, runner guards, reader
// submit listener and exclusivity/receipt checks are NOT replaced.
const assert=require('node:assert/strict'), fs=require('node:fs'), {createHash}=require('node:crypto');
const F=require('./test_guest_ntfy_fixture.cjs'), {journey}=require('./guest_ntfy_driver.cjs'), {witness}=require('./guest_ntfy_identity.cjs');
const {AUTH,EDGE,HOME,GROUP,CALLBACK,ROSTER}=require('./guest_ntfy_edge.cjs');
const issuer=AUTH+'/realms/p0v3',account=issuer+'/account/',oidc=issuer+'/protocol/openid-connect/';
const action=x=>issuer+'/login-actions/required-action?client_id=p0v3-edge&tab_id=tab&session_code=sc&execution='+x;
const login=F.formURL, next=CALLBACK+'?code=one&state=state';
const local=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
const recv=async()=>JSON.parse((await local.next()).value),send=o=>process.stdout.write(JSON.stringify(o)+'\n');
function identity(p){
 let page,ctx,listener,allowed=false,cookie=false,step=0,url='about:blank',wants=[]; const role=p.role;
 const hop=async(s,m='GET',t='Document',body)=>{allowed=false;await listener({requestId:'i',frameId:'root',resourceType:t,request:{url:s,method:m,headers:{},postData:body}});assert(allowed);};
 const response=(u,status=200,from=null,h={},data=null,m='GET')=>{const q={url:()=>u,redirectedFrom:()=>from,frame:()=>page,isNavigationRequest:()=>true,method:()=>m,response:async()=>r,headerValue:async k=>k==='cookie'?'_p0v3_edge=mock':null};
 const r={url:()=>u,frame:()=>page,status:()=>status,request:()=>q,headerValue:async k=>h[k]??null,json:async()=>data,fromServiceWorker:()=>false};wants=wants.filter(f=>!f(r));return r;};
 const ret=async(from)=>{await hop(next);const c=response(next,302,from,{location:HOME});await hop(HOME);cookie=true;url=HOME;return response(HOME,200,c.request());};
 function form(sel){const change=sel.includes('passwd'),totp=sel.includes('settings');const dest=change?action('UPDATE_PASSWORD'):totp?action('CONFIGURE_TOTP'):login;
 const el={ownerDocument:{URL:url},action:dest,method:'post',target:'',querySelectorAll(q){const name=q.split('"')[1];return [{name,form:el,getClientRects:()=>[1]}];}};
 return {waitFor:async()=>{},evaluate:(f,v)=>f(el,v),locator:()=>({count:async()=>1,evaluate:f=>f({hasAttribute:()=>false}),click:async()=>{
 await hop(dest,'POST');if(p.phase!=='install'){if(++step===2)await ret(null);else url=login;return;}
 const act=['UPDATE_PASSWORD','CONFIGURE_TOTP','VERIFY_EMAIL'][step++];url=action(act);await hop(url);}})};}
 page={url:()=>url,mainFrame:()=>page,context:()=>ctx,on(){},waitForResponse:f=>new Promise(ok=>wants.push(r=>{if(f(r)){ok(r);return true;}})),
 waitForURL:async cond=>assert(typeof cond==='string'?cond===url:cond(new URL(url))),
 goto:async u=>{await hop(u);url=u;
 if(u===HOME){const h=response(u,302),s=EDGE+'/oauth2/start?rd='+encodeURIComponent(HOME);await hop(s);const e=response(s,302,h.request());url=F.authURL().href;await hop(url);return response(url,200,e.request());}
 if(u===GROUP)return response(u,202,null,{'x-auth-request-user':p.actors[role].subject,'x-auth-request-preferred-username':ROSTER[role],'x-auth-request-groups':'ntfyweb'});
 if(u.startsWith(issuer+'/login-actions/action-token?')) {
   if(role!=='subscriber')return ret(response(u,302,null,{location:next}).request());
   const finish=issuer+'/login-actions/required-action?client_id=p0v3-edge&tab_id=tab&client_data=fixture';
   const original=response(u,302,null,{location:finish}).request();await hop(finish);
   return ret(response(finish,302,original,{location:next}).request());
 }
 assert.equal(u,account);const v='v'.repeat(48),challenge=createHash('sha256').update(v).digest('base64url');const authorize=oidc+'auth?'+new URLSearchParams({client_id:'account-console',redirect_uri:account,response_type:'code',scope:'openid',state:'acct-state',code_challenge_method:'S256',code_challenge:challenge});await hop(authorize);
 await hop(account+'?code=acct-code&state=acct-state');await hop(oidc+'token','POST','Fetch',new URLSearchParams({client_id:'account-console',grant_type:'authorization_code',code:'acct-code',redirect_uri:account,code_verifier:v}).toString());response(oidc+'token',200,null,{}, {token_type:'bearer',access_token:'control-principal-'+role},'POST');return response(account);},
 getByRole:()=>({waitFor:async()=>{}}),locator:s=>{
 if(s.includes('form:visible,')){const id=step===1?'kc-passwd-update-form':'kc-totp-settings-form';return {...form(id),getAttribute:async()=>id};}
 if(s==='a#mode-manual')return {getAttribute:async()=>url+'&mode=manual',click:async()=>{url+='&mode=manual';await hop(url);}};
 if(s.includes('secret-key'))return {innerText:async()=>role==='subscriber'?'A'.repeat(32):'B'.repeat(32)};
 if(s==='p.instruction')return {allInnerTexts:async()=>['Message has been sent to your address '+p.actors[role].email+'.']};return form(s);}};
 let alive=false;ctx={setDefaultTimeout(){},setDefaultNavigationTimeout(){},cookies:async()=>cookie?[{name:'_p0v3_edge',value:'mock',httpOnly:true,secure:true,sameSite:'Lax',domain:'.p0.home.arpa',path:'/',expires:Date.now()/1000+99}]:[],routeWebSocket:async()=>{},newPage:async()=>page,on(){},route:async()=>{},newCDPSession:async()=>({on:(_,f)=>listener=f,send:async n=>{allowed=n==='Fetch.continueRequest';if(n==='Page.getFrameTree')return {frameTree:{frame:{id:'root'}}};}}),pages:()=>[page],close:async()=>{alive=false;}};
 return {contexts:()=>alive?[ctx]:[],newContext:async()=>{alive=true;return ctx;}};
}
async function main(){const mode=process.argv[2];if(mode==='fixture'){send({route:F.selectedRoutesJson,ca:F.ca,leaf:F.binding.nativeLeafSha256,sub:F.subject,grants:F.secrets});return;}
 const p=await recv();if(mode==='identity'){const result=await witness(identity(p),p,async(op,detail={})=>{send({role:p.role,op,...detail});return (await recv()).value;});send(result);return;}
 const external=(op,d)=>JSON.parse(require('node:child_process').execFileSync('/usr/bin/python3',['-IB',__dirname+'/model_db.py',op],{input:JSON.stringify(d),env:{...process.env,CONTROL_PHASE:p.phase},timeout:4000}));
 const store={phase:p.phase,root:p.root,posts:0,polls:0,self:[],event:null};const opt={password:{},publisher:p.publisher?.password,external};
 if(p.phase!=='install'){const [id,event,topic,message,time,expires]=external('rows',{})[0];store.event={id,event,topic,message,time,expires};}
 F.nativeMock({mock:{method:(obj,key,fn)=>{obj[key]=fn;}}},store,opt);
 await journey(F.scenario(store,opt),p,async(role,op)=>{send({role,op});const v=(await recv()).value;if(op==='issuer-password')opt.password[role]=v;return v;});assert.equal(store.posts,p.phase==='install'?1:0);send({status:'phase-witness-written'});
}
main().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());
