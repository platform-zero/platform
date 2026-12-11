'use strict';
// Drive the stock browser opened by SeaDroid. The app owns the polling token.
const assert=require('node:assert/strict');
const {chromium}=require('playwright-core');
const {credential,issuerStep,files}=require('./browser.cjs');
const {readFileSync,writeFileSync}=require('node:fs');
const path=require('node:path');
const issuer='https://auth.p0.home.arpa',complete=/^\/client-sso\/[a-f0-9]{60}\/complete\/$/;
let stage='connect';
async function run(){
 const port=Number(process.argv[2]),role=process.argv[3];assert(Number.isInteger(port)&&port>0&&port<65536);
 assert(['owner','reader','outsider'].includes(role));
 const file=path.join(process.env.PW_SITE,`files-${role}-enrolled`);
 let enrolled={};try{enrolled=JSON.parse(readFileSync(file,'ascii'));}catch(e){if(e.code!=='ENOENT')throw e;}
 const c=await chromium.connectOverCDP('http://127.0.0.1:'+port,{timeout:12000});
 let p;
 for(let n=0;n<60&&!p;n++){p=c.contexts().flatMap(k=>k.pages()).find(p=>[issuer,files].includes(new URL(p.url()).origin));if(!p)await new Promise(r=>setTimeout(r,300));}
 assert(p);p.setDefaultTimeout(12000);
 assert(await p.evaluate(()=>isSecureContext));let pkce=false,callback=0;
 const initial=new URL(p.url());
 if(initial.origin===issuer&&initial.pathname.endsWith('/openid-connect/auth')){const q=initial.searchParams;pkce=q.get('client_id')==='seafile-web'&&q.get('code_challenge_method')==='S256'&&q.get('redirect_uri')===files+'/oauth/callback/'&&!!q.get('nonce');}
 p.on('request',r=>{const u=new URL(r.url()),q=u.searchParams;if(u.origin===issuer&&u.pathname.endsWith('/openid-connect/auth'))pkce||=q.get('client_id')==='seafile-web'&&q.get('code_challenge_method')==='S256'&&q.get('redirect_uri')===files+'/oauth/callback/'&&!!q.get('nonce');});
 p.on('response',r=>{const u=new URL(r.url());if(u.origin===files&&u.pathname==='/oauth/callback/'&&u.searchParams.has('code'))callback=r.status();});
 const id=credential(role,'issuer');
 for(let until=Date.now()+155000;Date.now()<until;){
   const u=new URL(p.url());
   if(u.origin===issuer){stage='issuer';await issuerStep(p,role,id,enrolled,files,{androidDom:true});}
   else if(u.origin===files&&complete.test(u.pathname)){
     stage='native client consent';assert(pkce&&callback===302);const accept=p.getByRole('button',{name:'Yes',exact:true});
     await accept.waitFor();await accept.evaluate(el=>{if(el.form?.method!=='post'||new URL(el.form.action).origin!==location.origin)throw Error('unexpected confirmation form');el.click();});
     await p.getByText(/the client has logged in/i).waitFor();
     writeFileSync(file,JSON.stringify(enrolled),{mode:0o600});console.log('SeaDroid browser consent and issuer S256 verified');return;
   }else if(u.origin===files&&callback>=400)throw Error('files callback refused');
   await new Promise(r=>setTimeout(r,250));
 }
 throw Error('no native client confirmation');
}
run().then(()=>process.exit(0)).catch(e=>{console.error('SeaDroid SSO failed:',stage,e.name,String(e.stack).match(/(?:phone-sso|browser)\.cjs:\d+/)?.[0]||'');process.exit(1);});
