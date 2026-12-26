'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const {launch,credential,issuerStep,returningStep,origin:route,issuer}=require('../../journey_core/browser.cjs');
const {accountPage,logout}=require('../keycloak/web.cjs');
const {readFileSync,writeFileSync}=require('node:fs'),{join}=require('node:path');
const origin=route('social'),callback='/auth/auth/openid_connect/callback';
const sso=process.env.PW_SOCIAL_MODE==='sso',states={owner:{},reader:{},outsider:{},nonmember:{}}, binds=sso?JSON.parse(readFileSync(join(process.env.PW_SITE,'social-bindings'))):null;
const cast=process.env.PW_CASE_ROSTER??'original';
const phone=['--phone-enroll','--phone-readback'].includes(process.argv[2])||(cast==='social-phone'&&process.argv[2]==='commission');
assert(cast==='original'||(sso&&cast===(phone?'social-phone':'social-web')));
const {fixture,mailbox,accountEmail}=require('../../journey_core/fixtures.cjs');
const {principal,partner,visitor}=fixture('mastodon',cast);
const alt='Blue parcel with a yellow label';let stage='startup',tag='Parcel '+randomUUID().slice(0,8),grant=null;
function actor(role){return grant?grant[role]:credential(role,'issuer');}
const mark=require('../../full_stack/client-stage.cjs').clientMarker('mastodon');
const labels=new Map([['compose','compose'],['publish','publish'],['recipient conversations','recipient-open'],
 ['recipient reply','recipient-reply'],['authenticated nonrecipient','nonrecipient'],['warm issuer and cold Mastodon','account-return'],
 ['excluded subject','excluded'],['native refusal and issuer logout','logout']]);
function at(s){stage=s;if(!phone&&labels.has(s))mark(labels.get(s));console.log('stage:',s);}
async function api(p,path){return p.evaluate(async path=>{const {meta}=JSON.parse(document.getElementById('initial-state').textContent);if(!meta.access_token||!meta.me)throw Error('No native session');const r=await fetch(path,{headers:{Authorization:'Bearer '+meta.access_token}});return {status:r.status,data:await r.json()}},path);}
const {oneReply,verifyReply}=require('./reply.cjs');
const replies=new WeakMap();
async function context(b,role){
 const ctx=await b.newContext({viewport:{width:1450,height:950},locale:'en-US',serviceWorkers:'block'});
 let posted=false;
 await ctx.route('**/*',r=>{
   const req=r.request(),u=new URL(req.url());
   if(u.origin!==origin)return (sso&&u.origin===issuer)?r.continue():r.abort();
   if(req.method()==='POST'&&u.pathname==='/api/v1/statuses'){
     if(posted||u.search)return r.abort();
     posted=true;
     const data=req.postDataJSON();
     if(role==='reader'&&!phone){
       const pending=replies.get(req.frame());
       if(!pending?.intent.accept(data))return r.abort();
       pending.request=req;mark('reply-request');
     }else if(role!=='owner'||data.visibility!=='direct'||data.status!==`@${partner} ${tag}`||data.in_reply_to_id||data.media_ids?.length!==1)return r.abort();
   }
   return r.continue();
 });return ctx;
}
async function reply(reader,sender,post){
 assert(!phone);assert.match(post.mentions[0].id,/^[1-9][0-9]*$/);
 const marker=`Received ${tag}`,intent=oneReply(post,`@${principal} ${marker}`),frame=reader.mainFrame();
 const pending={intent};replies.set(frame,pending);
 let result;
 try{
   mark('reply-submit');
   const nonce=randomUUID();
   const [response,{status,text}]=await Promise.all([
    reader.waitForResponse(r=>r.request()===pending.request&&r.url()===origin+'/api/v1/statuses'),
    reader.evaluate(async ({body,nonce})=>{
     const {meta}=JSON.parse(document.getElementById('initial-state').textContent);
     if(!meta.access_token||!meta.me)throw Error('No native session');
     const r=await fetch('/api/v1/statuses',{method:'POST',redirect:'error',headers:{Authorization:'Bearer '+meta.access_token,'Content-Type':'application/json',Accept:'application/json','Idempotency-Key':nonce},body:JSON.stringify(body)});
     // Drain the original fetch. Chromium can defer loadingFinished while
     // the page leaves a streamed response body unread.
     return {status:r.status,text:await r.text()};
    },{body:intent.body,nonce})
   ]);
   mark('reply-status');
   assert.equal(response.request().frame(),frame);assert.equal(status,response.status());
   assert.equal(await response.request().headerValue('idempotency-key'),nonce);
   if(![200,201].includes(status)){
    mark(status>=500?'reply-server-error':status>=400?'reply-client-error':'reply-unexpected');
    throw Error('Reply refused');
   }
   mark('reply-finish');assert.equal(await response.finished(),null);
   mark('reply-json');assert.equal(await response.text(),text);result=JSON.parse(text);
 }finally{replies.delete(frame);}
 mark('reply-response');verifyReply(result,post,marker);
 return {result,marker};
}
async function delivered(op,sender,post,{result,marker}){
 // A committed status can precede its asynchronous conversation update.
 // Poll only the sender's read-only inbox, never the recipient POST.
 mark('reply-feed');const until=supervision.until(performance.now(),30000);
 await op.read('delivery',async()=>{
   const feed=await api(sender,'/api/v1/conversations');assert.equal(feed.status,200);
   assert(performance.now()<until);
   return feed.data.filter(c=>c.last_status?.id===result.id);
 },matches=>{
   if(!matches.length)return true;
   assert.equal(matches.length,1);verifyReply(matches[0].last_status,post,marker);return false;
 },()=>sender.waitForTimeout(500));
 mark('reply-render');await sender.goto(origin+'/conversations');
 await sender.locator('.conversation').filter({hasText:marker}).waitFor();
 mark('reply-reopen');const reopened=await api(sender,'/api/v1/statuses/'+result.id);assert.equal(reopened.status,200);
 assert.equal(reopened.data.id,result.id);verifyReply(reopened.data,post,marker);
 return result;
}
async function oidc(ctx,role,{warm=false,excluded=false}={}) {
 if(!phone&&!warm)mark(role+'-oidc');
 const p=await ctx.newPage(), id=actor(role);p.setDefaultTimeout(supervision.limit(20000));let pkce=false,status=0,posts=0,authorization=0;const steps=[];
 p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;
   if(u.origin===issuer&&u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='mastodon-web'&&q.get('code_challenge_method')==='S256'&&q.get('redirect_uri')===origin+callback&&!!q.get('nonce')&&!!q.get('state');
   if(u.origin===issuer&&u.pathname.includes('/login-actions/')&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))posts++;
 });
 p.on('response',r=>{const u=new URL(r.url());if(u.origin===origin&&u.pathname===callback&&u.searchParams.has('code'))status=r.status();
   if(u.origin===origin&&u.pathname==='/auth/auth/openid_connect')authorization=r.status();if(r.request().isNavigationRequest())steps.push(r.status());});
 await p.goto(origin+'/auth/sign_in');
 const enrolling=process.argv[2]==='--phone-enroll';
 if(enrolling)mark('enroll-start');
 const start=p.locator('a[href$="/auth/auth/openid_connect"], form[action$="/auth/auth/openid_connect"] [type=submit]').first();await start.waitFor();await start.click();
 if(enrolling)mark('enroll-issuer');
 const deadline=supervision.until(performance.now(),90000);
 for(let i=0;i<supervision.polls(240)&&performance.now()<deadline;i++) {const u=new URL(p.url());if(status&&u.origin===origin)break;
   if(u.origin===issuer&&!warm){
     if(grant)await returningStep(p,id.user,states[role]);
     else await issuerStep(p,role,id,states[role],origin);
   }
   if(steps.at(-1)>=400&&u.origin===origin)break;await p.waitForTimeout(250);
 }
 console.log('Social OIDC',role,JSON.stringify({pkce,status,posts,warm,authorization,steps:steps.slice(-6)}));
 if(enrolling)mark('enroll-callback');
 if(grant&&!warm)assert(posts===1&&states[role].submitted&&states[role].otpSubmitted);
 assert(pkce&&(warm?posts===0:posts>0));assert.equal(new URL(p.url()).origin,origin);
 if(excluded)assert.equal(status,403);else assert([302,303].includes(status));return p;
}
async function whoami(p,role,handle){
 if(process.argv[2]==='--phone-enroll')mark('enroll-subject');
 const home=await p.goto(origin+'/home');const path=new URL(p.url()).pathname;
 console.log('Social home',role,JSON.stringify({status:home.status(),path:['/home','/auth/sign_in','/auth/setup','/','/explore'].includes(path)?path:'other',initial:await p.locator('#initial-state').count()}));
 await p.locator('#initial-state').waitFor({state:'attached'});const r=await api(p,'/api/v1/accounts/verify_credentials');assert.equal(r.status,200);assert.equal(r.data.acct,handle);assert.equal(r.data.bot,false);if(sso)assert.equal(r.data.id,binds[handle].id);return r.data.id;
}
async function login(b,role,handle,observe){const ctx=await context(b,role);
 if(observe)ctx.on('response',observe);
 if(sso){at(role+' OIDC'); const p=await oidc(ctx,role);await whoami(p,role,handle);return p;}
 const p=await ctx.newPage();p.setDefaultTimeout(supervision.limit(16000));const id=credential(role,'native');at(role+' open login');const landing=await p.goto(origin+'/auth/sign_in');console.log('native login HTTP',landing.status());at(role+' fill credentials');await p.locator('#user_email').fill(id.user);await p.locator('#user_password').fill(id.password);at(role+' submit credentials');await Promise.all([p.waitForURL(u=>u.pathname!=='/auth/sign_in'),p.locator('form#new_user [type=submit]').click()]);at(role+' account readback');await whoami(p,role,handle);return p;}
async function ssoControls(b,postId){
 at('warm issuer and cold Mastodon');const c=await context(b,'owner'),id=actor('owner');
 const fresh=grant?{...id,lastCode:states.owner.lastCode,singleLogin:true}:states.owner;
 const a=await accountPage(c,id,fresh,false,{email:accountEmail(principal)});assert.equal(a.subject,binds[principal].sub);
 assert(!(await c.cookies(origin)).some(c=>c.name==='_mastodon_session'));
 const p=await oidc(c,'owner',{warm:true});await whoami(p,'owner',principal);assert.equal((await api(p,'/api/v1/statuses/'+postId)).status,200);
 at('excluded subject');const ex=await context(b,'nonmember'),unknown=actor('nonmember');
 const denied=await accountPage(ex,unknown,states.nonmember,!grant,{role:'nonmember',email:mailbox(unknown.user)});
 if(grant)assert.equal(denied.subject,unknown.subject);
 const witness=await ex.newPage();const signIn=await witness.goto(origin+'/auth/sign_in');assert.equal(signIn.status(),200);
 await oidc(ex,'nonmember',{warm:true,excluded:true});
 // The callback tab can be a Chromium error document. A separate normal
 // origin tab in the same context reads the exact resource without a token.
 const appDenial=await witness.evaluate(async path=>(await fetch(path,{cache:'no-store',headers:{Accept:'application/json'}})).status,'/api/v1/statuses/'+postId);
 console.log('Social unbound exact status',appDenial);assert([401,403,404].includes(appDenial));await ex.close();
 at('native refusal and issuer logout');
 const nativeStatus=await p.evaluate(async()=>(await fetch('/auth/sign_in',{method:'POST',body:new URLSearchParams(),redirect:'manual'})).status);assert.equal(nativeStatus,403);
 await logout(a.page);assert.equal((await api(p,'/api/v1/statuses/'+postId)).status,200);
 at('Mastodon logout and issuer re-challenge');
 await p.goto(origin+'/settings/profile');
 const exit=p.locator('a[href^="/auth/sign_out"], form[action^="/auth/sign_out"] [type=submit]').first();
 const returned=p.waitForResponse(r=>new URL(r.url()).pathname==='/auth/sign_out' && ['POST','DELETE'].includes(r.request().method()));
 await exit.click();const signedOff=(await returned).status();console.log('Social native logout',signedOff);assert([302,303,204].includes(signedOff));
 await p.waitForURL(u=>u.origin===origin&&u.pathname!=='/settings/profile');
 const sessionPage=await p.goto(origin+'/auth/sign_in');assert.equal(sessionPage.status(),200);
 const after=await p.evaluate(async path=>(await fetch(path,{cache:'no-store',headers:{Accept:'application/json'}})).status,'/api/v1/statuses/'+postId);
 assert([401,403,404].includes(after));await p.locator('a[href$="/auth/auth/openid_connect"], form[action$="/auth/auth/openid_connect"] [type=submit]').first().click();await p.locator('#username').waitFor();assert.equal(new URL(p.url()).origin,issuer);
 return {returningAccount:binds[principal].id,subject:a.subject,unboundCallback:403,unboundStatus:appDenial,nativeStatus,separateSignouts:true};
}
async function main(){const b=await launch(origin);try{
 at('poster login');const p=await login(b,'owner',principal);at('compose');await p.goto(origin+'/publish');
 const newer=p.locator('form[role="dialog"]').filter({has:p.getByPlaceholder(/^(What would you like to say\?|Add your recipients and your message\.)$/)}).filter({visible:true});
 const older=p.locator('form.compose-form').filter({has:p.locator('textarea.autosuggest-textarea__textarea')}).filter({visible:true});
 await newer.or(older).first().waitFor();const current=await newer.count()===1, form=(current?newer:older).first();
 if(current){
   at('select private message');await form.getByRole('button',{name:/^(Public|Public, hidden from search|Followers \(\+ mentions\))$/}).click();
   await p.getByRole('menuitem',{name:'Convert to private message',exact:true}).click();
   const message=form.getByPlaceholder('Add your recipients and your message.',{exact:true});
   await message.fill(`@${partner} ${tag}`);
   await form.getByText('Visible to mentions, including people you reply to. Not encrypted.',{exact:true}).waitFor();
 }else{
   await form.locator('.compose-form__input textarea.autosuggest-textarea__textarea').fill(`@${partner} ${tag}`);
   at('select private mention');await form.getByTitle('Change post privacy').click();const selector=p.locator('.visibility-dropdown').first();if(await selector.isVisible())await selector.locator('button').first().click();await p.getByRole('option',{name:/private mention/i}).click();const save=p.getByRole('button',{name:'Save',exact:true});if(await save.isVisible())await save.click();await form.getByTitle('Change post privacy').filter({hasText:/private mention/i}).waitFor();
 }
 at('attach image');const bytes=await p.evaluate(()=>{const c=document.createElement('canvas');c.width=96;c.height=64;const x=c.getContext('2d');x.fillStyle='#245ca8';x.fillRect(0,0,96,64);x.fillStyle='#ffdb44';x.fillRect(25,20,48,24);return c.toDataURL('image/png').split(',')[1]});await form.locator('input[type=file]').setInputFiles({name:'parcel.png',mimeType:'image/png',buffer:Buffer.from(bytes,'base64')});at('edit attachment alt text');await form.getByRole('button',{name:current?'Add alt text':'ALT',exact:true}).click();
 const confirm=p.getByRole('button',{name:/^(apply|save|done)$/i});
 const dialog=p.getByRole('dialog').filter({has:p.locator('textarea')}).filter({has:confirm}).last();
 await dialog.locator('textarea').fill(alt);await dialog.getByRole('button',{name:/^(apply|save|done)$/i}).click();
 const op=require('../../journey_core/progress.cjs').journey('mastodon.private-mention');
 at('publish');const [created]=await op('publish',()=>Promise.all([p.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/statuses'&&r.request().method()==='POST'),form.getByRole('button',{name:current?'Send':'Post',exact:true}).click()]));console.log('publish HTTP',created.status());assert([200,201].includes(created.status()));const post=await created.json();console.log('publish readback',{id:/^\d+$/.test(post.id),direct:post.visibility==='direct',author:post.account?.acct===principal,recipient:post.mentions?.length===1&&post.mentions[0].acct===partner,media:post.media_attachments?.length===1,image:post.media_attachments?.[0]?.type==='image',description:post.media_attachments?.[0]?.description===alt});assert.match(post.id,/^\d+$/);assert.equal(post.visibility,'direct');assert.equal(post.account.acct,principal);assert.deepEqual(post.mentions.map(a=>a.acct),[partner]);assert.equal(post.media_attachments.length,1);const media=post.media_attachments[0];assert.equal(media.type,'image');assert.equal(media.description,alt);
 const {reader,seen,acceptedRequest}=await op('receive',()=>receive(b,post,tag));
 assert.equal(seen.data.media_attachments[0].id,media.id);const image=reader.getByRole('img',{name:alt,exact:true}).first();await image.waitFor();await reader.waitForFunction(alt=>[...document.images].some(i=>i.alt===alt&&i.complete&&i.naturalWidth>0),alt);
 await require('../../journey_core/review.cjs')(reader,origin);
 at('recipient reply');const sent=await op('reply',()=>reply(reader,p,post));
 const response=await delivered(op,p,post,sent);
 const denial=await op('denial',()=>exclude(b,post,tag,undefined,response));op.finish();const controls=sso?await ssoControls(b,post.id):{};console.log(JSON.stringify({journey:'mastodon-private-mention',mode:process.env.PW_SOCIAL_MODE,status:post.id,author:post.account.acct,recipient:partner,attachment:media.id,acceptedRequest,nonrecipient:denial.status,...controls}));
 }finally{await b.close();}}
async function receive(b,post,tag,observe,{reverse=false}={}){
 const sender=reverse?partner:principal;
 at('recipient conversations');const reader=await login(b,reverse?'owner':'reader',reverse?principal:partner,observe);at('recipient inbox discovery');await reader.goto(origin+'/conversations');let acceptedRequest=false;
 for(let i=0;i<supervision.polls(24);i++){
   const conv=await api(reader,'/api/v1/conversations');assert.equal(conv.status,200);
   if(conv.data.some(c=>c.last_status?.id===post.id))break;
   if(!acceptedRequest){const requests=await api(reader,'/api/v1/notifications/requests');assert.equal(requests.status,200);
     const request=requests.data.find(r=>r.account?.id===post.account.id);
     if(request){at('recipient reviews filtered sender');await reader.goto(origin+'/notifications/requests');
       await reader.locator('.notification-request__link').filter({hasText:'@'+sender}).click();
       await reader.waitForURL(origin+'/notifications/requests/'+request.id);
       const [accepted]=await Promise.all([reader.waitForResponse(r=>new URL(r.url()).pathname===`/api/v1/notifications/requests/${request.id}/accept`),reader.getByRole('button',{name:'Accept',exact:true}).click()]);assert(accepted.ok());acceptedRequest=true;await reader.goto(origin+'/conversations');}}
   await reader.waitForTimeout(1500);
 }
 at('recipient opens conversation');await reader.reload();const conversation=reader.locator('.conversation').filter({hasText:tag}).first();for(let i=0;i<supervision.polls(7)&&!await conversation.isVisible();i++){await reader.waitForTimeout(1500);if(i===3)await reader.reload();}await conversation.waitFor();const feed=await api(reader,'/api/v1/conversations');assert.equal(feed.status,200);assert(feed.data.some(c=>c.last_status?.id===post.id));await conversation.locator('.conversation__avatar').click();const seen=await api(reader,'/api/v1/statuses/'+post.id);assert.equal(seen.status,200);assert.equal(seen.data.account.id,post.account.id);assert.equal(seen.data.visibility,'direct');
 return {reader,seen,acceptedRequest};
}
async function exclude(b,post,tag,observe,response){
 at('authenticated nonrecipient');const outsider=await login(b,'outsider',visitor,observe);assert.equal(new URL(post.url).origin,origin);const denial=await api(outsider,'/api/v1/statuses/'+post.id);assert.equal(denial.status,404);if(response)assert.equal((await api(outsider,'/api/v1/statuses/'+response.id)).status,404);await outsider.goto(post.url);assert.equal(await outsider.getByText(tag,{exact:false}).count(),0);return denial;
}
async function retirePhone(b){
 // The poster revokes only the independently identified Android authorization
 // through Mastodon's own Authorized Applications screen, never by label.
 const app=readFileSync(join(process.env.PW_SITE,'phone-app-id'),'ascii');assert.match(app,/^[1-9][0-9]{0,19}$/);
 mark('social-account');const p=await login(b,'reader',partner);
 mark('social-applications');const list=origin+'/oauth/authorized_applications',target=list+'/'+app;
 assert.equal((await p.goto(list)).status(),200);assert.equal(p.url(),list);
 const links=p.locator('.applications-list__item a[data-method="delete"]');
 assert.equal(await links.count(),1);const control=links.first();
 assert.equal(await control.evaluate(a=>a.href),target);const prompt=await control.getAttribute('data-confirm');assert(prompt);
 let accepted=false,issued=null;
 await p.route(list+'/**',route=>{
   const r=route.request(),body=new URLSearchParams(r.postData()||'');
   if(issued||r.frame()!==p.mainFrame()||!r.isNavigationRequest()||r.url()!==target||r.method()!=='POST'||
      body.get('_method')!=='delete'||!body.get('authenticity_token'))return route.abort();
   issued=r;return route.continue();
 });
 p.once('dialog',async d=>{if(d.type()!=='confirm'||d.message()!==prompt)return d.dismiss();accepted=true;await d.accept();});
 mark('social-revoke');const result=p.waitForResponse(r=>r.request()===issued,{timeout:supervision.limit(25000)});
 await control.click();mark('social-submit');const response=await result;
 assert(accepted&&issued&&[302,303].includes(response.status()));assert.equal(new URL(response.headers().location,target).href,list);
 mark('social-retired');await p.waitForLoadState('domcontentloaded');assert.equal((await p.goto(list)).status(),200);
 assert.equal(p.url(),list);assert.equal(await links.count(),0);await p.context().close();
}
async function phoneReadback(marker){
 assert.match(marker,/^Phone parcel [a-f0-9]{12}$/);
 if(process.env.PW_CA_RETURN_PHONE){
   assert.equal(process.env.PW_CA_RETURN_PHONE,'mastodon.phone-mention');assert.equal(cast,'social-phone');
   assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
   grant=JSON.parse(readFileSync(join(process.env.PW_SITE,'grant.json'),'utf8'));
   assert.equal(grant.binding.journey,process.env.PW_CA_RETURN_PHONE);assert.equal(marker,'Phone parcel '+grant.tag);
   for(const [role,user] of Object.entries({owner:principal,reader:partner,outsider:visitor})){
     assert.equal(grant[role].user,user);assert.equal(grant[role].subject,binds[user].sub);
     states[role]={...grant[role],singleLogin:true};
   }
 }
 const b=await launch(origin);try {
   at('phone mention: independent recipient');const p=await login(b,'owner',principal);await p.goto(origin+'/conversations');let status;
   let acceptedPhoneRequest=false;
   for(let i=0;i<supervision.polls(36);i++){
     const conv=await api(p,'/api/v1/conversations');assert.equal(conv.status,200);
     status=conv.data.map(c=>c.last_status).find(v=>v?.account?.acct===partner&&v.content?.includes(marker));if(status)break;
     const reqs=await api(p,'/api/v1/notifications/requests');assert.equal(reqs.status,200);
     const req=reqs.data.find(v=>v.account?.acct===partner);if(req){
       if(acceptedPhoneRequest){await p.waitForTimeout(1000);continue;}
       acceptedPhoneRequest=true;
       await p.goto(origin+'/notifications/requests');await p.locator('.notification-request__link').filter({hasText:'@'+partner}).click();
       await p.waitForURL(origin+'/notifications/requests/'+req.id);const accepted=p.waitForResponse(r=>new URL(r.url()).pathname===`/api/v1/notifications/requests/${req.id}/accept`);
       await p.getByRole('button',{name:'Accept',exact:true}).click();assert((await accepted).ok());await p.goto(origin+'/conversations');
     }
     await p.waitForTimeout(1000);
   }
   assert(status);assert.match(status.id,/^\d+$/);assert.equal(status.visibility,'direct');assert.deepEqual(status.mentions.map(v=>v.acct),[principal]);
   if(sso)assert.equal(status.account.id,binds[partner].id);
   if(grant)mark('social-reopen');
   await p.reload();await p.locator('.conversation').filter({hasText:marker}).first().waitFor();
   const reopened=await api(p,'/api/v1/statuses/'+status.id);assert.equal(reopened.status,200);assert.equal(reopened.data.id,status.id);assert(reopened.data.content.includes(marker));
   if(grant)mark('social-denial');
   at('phone mention: independent nonrecipient');const out=await login(b,'outsider',visitor);const denied=await api(out,'/api/v1/statuses/'+status.id);assert.equal(denied.status,404);
   if(grant)await retirePhone(b);
   console.log(JSON.stringify({journey:'mastodon-stock-private-mention',mode:process.env.PW_SOCIAL_MODE,status:status.id,author:partner,recipient:principal,marker,nonrecipient:404}));
 }finally{await b.close();}
}
async function phoneEnroll(){
 assert(sso);const b=await launch(origin);try{
   at('enroll disposable phone principal');await login(b,'reader',partner);
   const {secret,password,lastCode}=states.reader;assert(secret&&password&&lastCode);
   writeFileSync(join(process.env.PW_SITE,'mastodon-phone-profile'),JSON.stringify({secret,password,lastCode}),{flag:'wx',mode:0o600});
 }finally{await b.close();}
}
async function commission(names){
 assert(sso&&cast===(phone?'social-phone':'social-web')&&process.env.PW_CA_FRESH==='1');
 const b=await launch(origin),actors={};
 try{
  for(const [role,user] of Object.entries(names)){
   const id=actor(role);assert.equal(id.user,user);
   if(role==='nonmember'){
    mark('nonmember-oidc');const c=await context(b,role);
    const a=await accountPage(c,id,states[role],true,{role,email:mailbox(user)});
    actors[role]={subject:a.subject};await logout(a.page);await c.close();
   }else{
    const p=await login(b,role,user);await p.context().close();
   }
   const {password,secret}=states[role];assert(password&&secret);
   actors[role]={...actors[role],user,password,secret:secret.replace(/\s/g,'').toUpperCase()};
  }
  return actors;
 }finally{await b.close();}
}
async function returning(g){
 assert(!grant&&sso&&!phone&&cast==='social-web'&&!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
 assert.match(g.tag,/^[a-f0-9]{12}$/);grant=g;tag='Parcel '+g.tag;
 for(const role of Object.keys(states))states[role]={...grant[role],singleLogin:true};
 await main();
}
module.exports={origin,principal,partner,login,receive,exclude,commission,returning};
if(require.main===module)(process.argv[2]==='--phone-enroll'?phoneEnroll():process.argv[2]==='--phone-readback'?phoneReadback(process.argv[3]):main()).catch(e=>{console.error('Mastodon failed:',stage,e.name,(e.message.match(/net::ERR_[A-Z_]+|Target page.{0,45}closed|Execution context was destroyed|Failed to fetch|No native session|strict mode violation|Timeout \d+ms|Cannot read properties of null/)||[''])[0],String(e.stack).match(/web\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
