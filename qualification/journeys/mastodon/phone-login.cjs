'use strict';
const supervision=require('../../journey_core/progress.cjs');

// Use only the installed app's own Custom Tab and supported consent. Nothing
// from its OAuth redirect or token store is passed to the Web witnessing client.
const assert=require('node:assert/strict');
const {writeFileSync,readFileSync,unlinkSync}=require('node:fs'), {join}=require('node:path');
const {credential,origin,issuer}=require('../../journey_core/browser.cjs');
const {attach,issuerForm,drive}=require('../../journey_core/phone-tab.cjs');
const app=origin('social');
const pause=ms=>new Promise(r=>setTimeout(r,ms));
async function run(mark){
 const sso=process.env.PW_SOCIAL_MODE==='sso',returning=process.env.PW_CA_RETURN_PHONE;
 if(returning)assert(sso&&returning==='mastodon.phone-mention'&&process.env.PW_CASE_ROSTER==='social-phone'&&!process.env.PW_CA_FRESH);
 const actor=returning?{user:'socialphoneposter'}:credential('reader',sso?'issuer':'native');
 const profile=join(process.env.PW_SITE,'mastodon-phone-profile');
 const p=await attach(Number(process.argv[2]),sso?[app,issuer]:[app],mark);
 const state=sso?{...JSON.parse(readFileSync(profile,'utf8')),user:actor.user}:{};if(sso)unlinkSync(profile);
 let entered=false,native=false,upstream=false,consent=false,pkce=false,clientGrant=false,handoff=false,armed=false;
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
 for(let end=supervision.until(Date.now(),155000);Date.now()<end&&!p.isClosed()&&!clientGrant&&!handoff;){
   const u=new URL(p.url());
   if(u.origin===issuer){assert(sso);await issuerForm(p,state,mark);}
   else if(u.origin===app){
     const user=p.locator('#user_email'),password=p.locator('#user_password'),oidc=p.locator('a[href$="/auth/auth/openid_connect"], form[action$="/auth/auth/openid_connect"] [type=submit]').first();
     const approve=p.getByRole('button',{name:/^authorize$/i}).or(p.getByRole('button',{name:/^allow$/i})).first();
     if(await approve.isVisible()&&!armed){mark('tab-consent');
       assert(await approve.evaluate(button=>{const form=button.form;return !!form&&form.method==='post'&&new URL(form.action).origin===location.origin&&new URL(form.action).pathname==='/oauth/authorize';}));
       armed=true;console.log('Mastodon stock consent visible');writeFileSync(join(process.env.PW_SITE,'mastodon-consent-ready'),'authorize\n',{flag:'wx',mode:0o600});}
     else if(sso&&!entered&&!armed&&await oidc.isVisible()){
       mark('tab-entrance');entered=true;await oidc.evaluate(control=>control.click());
     }
     else if(!sso&&!native&&await user.isVisible()&&await password.isVisible()){
       mark('tab-native');await user.fill(actor.user);await password.fill(actor.password);
       native=true;
       await password.evaluate(input=>{const form=input.form; if(!form||form.method!=='post'||new URL(form.action).pathname!=='/auth/sign_in')throw Error('unexpected native sign-in form');form.requestSubmit();});
     }
   }else if(consent)break;else throw Error('unexpected Custom Tab origin');
   await pause(240);
 }
 // Android may consume the custom scheme before CDP can see the response.
 // The caller still requires the native timeline and a phone-only post.
 assert(consent&&(clientGrant||handoff)&&(sso?(upstream&&pkce&&!native):(native&&!upstream)));console.log(JSON.stringify({mastodonOAuthConsent:consent,issuerS256:pkce,nativeLogin:native}));
}
drive('mastodon',run);
