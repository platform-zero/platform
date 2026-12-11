'use strict';
// Use only the installed app's own Custom Tab and supported consent. Nothing
// from its OAuth redirect or token store is passed to the Web witnessing client.
const assert=require('node:assert/strict');
const {writeFileSync,readFileSync,unlinkSync}=require('node:fs'), {join}=require('node:path');
const {chromium}=require('../seafile/node_modules/playwright-core');
const {credential,issuerStep}=require('../seafile/browser.cjs');
const app='https://social.p0.home.arpa', issuer='https://auth.p0.home.arpa';
const pause=ms=>new Promise(r=>setTimeout(r,ms));
let step='tab';
async function run(){
 const port=Number(process.argv[2]);assert(Number.isInteger(port)&&port>0&&port<65536);
 const b=await chromium.connectOverCDP('http://127.0.0.1:'+port,{timeout:12000});
 const sso=process.env.PW_SOCIAL_MODE==='sso',actor=credential('reader',sso?'issuer':'native');
 const profile=join(process.env.PW_SITE,'mastodon-phone-profile');
 const state=sso?JSON.parse(readFileSync(profile,'utf8')):{};if(sso)unlinkSync(profile);
 const p=b.contexts().flatMap(c=>c.pages()).find(p=>[app,issuer].includes(new URL(p.url()).origin));assert(p);
 let native=false,upstream=false,consent=false,pkce=false,clientGrant=false,handoff=false,armed=false; p.setDefaultTimeout(12000);
 assert.equal(await p.evaluate(()=>window.isSecureContext),true);
 p.on('request',r=>{const u=new URL(r.url());const q=u.searchParams;
   if(u.origin===app&&u.pathname==='/oauth/authorize'&&r.method()==='POST'&&q.get('error')===null){consent=true;console.log('Mastodon stock consent submitted');}
   if(u.origin===issuer&&u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='mastodon-web'&&q.get('code_challenge_method')==='S256'&&q.get('redirect_uri')===app+'/auth/auth/openid_connect/callback';
   if(u.origin===issuer&&r.method()==='POST'&&new URLSearchParams(r.postData()||'').has('password'))upstream=true;
 });
 p.on('requestfailed',r=>{const u=new URL(r.url());if(u.origin!==app||u.pathname!=='/oauth/authorize')return;
   const error=r.failure()?.errorText;console.log('Mastodon stock consent transport',/^net::ERR_[A-Z_]+$/.test(error||'')?error:'other');
   if(consent&&r.method()==='POST'&&error==='net::ERR_ABORTED')handoff=true;});
 p.on('response',r=>{const u=new URL(r.url());if(u.origin!==app||u.pathname!=='/oauth/authorize'||r.request().method()!=='POST')return;
   const loc=r.headers().location;if(loc){const u=new URL(loc,app);if(u.protocol==='org.joinmastodon.android-auth:'&&u.hostname==='callback'&&u.searchParams.has('code'))clientGrant=true;}
   if(consent)console.log('Mastodon stock consent reply',JSON.stringify({status:r.status(),clientGrant}));
 });
 for(let end=Date.now()+155000;Date.now()<end&&!p.isClosed()&&!clientGrant&&!handoff;){
   const u=new URL(p.url());
   if(u.origin===issuer){assert(sso);step='issuer login';await issuerStep(p,'reader',actor,state,app,{androidDom:true});}
   else if(u.origin===app){
     const user=p.locator('#user_email'),password=p.locator('#user_password'),oidc=p.locator('a[href$="/auth/auth/openid_connect"], form[action$="/auth/auth/openid_connect"] [type=submit]').first();
     const approve=p.getByRole('button',{name:/^authorize$/i}).or(p.getByRole('button',{name:/^allow$/i})).first();
     if(await approve.isVisible()&&!armed){step='native OAuth consent';
       assert(await approve.evaluate(button=>{const form=button.form;return !!form&&form.method==='post'&&new URL(form.action).origin===location.origin&&new URL(form.action).pathname==='/oauth/authorize';}));
       armed=true;console.log('Mastodon stock consent visible');writeFileSync(join(process.env.PW_SITE,'mastodon-consent-ready'),'authorize\n',{flag:'wx',mode:0o600});}
     else if(sso&&!armed&&await oidc.isVisible()){step='Mastodon OIDC entrance';await oidc.evaluate(control=>control.click());}
     else if(!sso&&!native&&await user.isVisible()&&await password.isVisible()){
       step='native account field';await user.fill(actor.user);
       step='native password field';await password.fill(actor.password);
       step='native sign-in submit';native=true;
       await password.evaluate(input=>{const form=input.form; if(!form||form.method!=='post'||new URL(form.action).pathname!=='/auth/sign_in')throw Error('unexpected native sign-in form');form.requestSubmit();});
     }
   }else if(consent)break;else throw Error('unexpected Custom Tab origin');
   await pause(240);
 }
 // Android may consume the custom scheme before CDP can see the response.
 // The caller still requires the native timeline and a phone-only post.
 assert(consent&&(clientGrant||handoff)&&(sso?(upstream&&pkce&&!native):(native&&!upstream)));console.log(JSON.stringify({mastodonOAuthConsent:consent,issuerS256:pkce,nativeLogin:native}));
}
run().then(()=>process.exit(0)).catch(e=>{console.error('Mastodon phone login failed:',step,e.name,String(e.message).match(/net::ERR_[A-Z_]+|Execution context was destroyed|Target page.{0,45}closed|Timeout \d+ms|ERR_CERT_[A-Z_]+/)?.[0]||'',String(e.stack).match(/(?:phone-login|browser)\.cjs:\d+/)?.[0]||'');process.exit(1);});
