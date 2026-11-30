'use strict';
const {launch, fresh, need} = require('./guest_multi_origin.cjs');
const {wikiPhase} = require('./guest_wikijs_phase.cjs');
const {installJournal} = require('./guest_wikijs_journal.cjs');
const {authorization, returned} = require('./guest_wikijs_login.cjs');
const [pw,elf,mode] = process.argv.slice(2), wiki='https://wiki.p0.home.arpa', auth='https://auth.p0.home.arpa';
const origins=[wiki,auth], realm='/realms/p0v3';
const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
const recv=async()=>JSON.parse((await lines.next()).value), send=x=>process.stdout.write(JSON.stringify(x)+'\n');
async function run(){
 const browser=await launch(pw,elf,origins);
 try {
  if(mode==='untrusted') {
   for(const o of origins){const p=await browser.newPage();try{await p.goto(o);throw Error('trusted');}catch(e){need(String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID'));}finally{await p.close();}}
   send({untrusted:true});return;
  }
  const {phase,root,originalPin}=await recv(); const first=phase==='install';
  const gates={}, log=first?installJournal(root,phase):null;
  const journal=first?async action=>{log(action);if(['home','publish','improve'].includes(action)){const g=gates[action==='improve'?'member-b':'member-a'];need(!g.write);g.write=action;}send({intent:action});need((await recv()).ok===true);}:null;
  async function ask(role,op,extra={}){send({role,op,...extra});const {value}=await recv();need(typeof value==='string');return value;}
  const custody={observe:(role,label)=>send({role,observed:label}),password:r=>ask(r,'password'),replacement:r=>ask(r,'replacement'),enrollTotp:(r,seed)=>ask(r,'enroll',{seed}),originalTotp:r=>ask(r,'otp'),
   verificationLink:async r=>{const url=await ask(r,'link');gates[r].link=url;return url;},armForm:(r,url)=>{need(!gates[r].form);gates[r].form=url;}};
  const withPage=(role,fn)=>{
   const g=gates[role]={}; send({enter:role});
   function policy(u,method,type,main,body){
    const doc=type==='Document', p=u.pathname;
    if(u.origin===auth){
     if(role==='anonymous')return false;
     if(method==='GET' && !doc)return p.startsWith('/resources/') || p.startsWith(realm+'/');
     if(!doc || !main)return false;
     if(method==='POST'){if(u.href!==g.form)return false;g.form=null;return true;}
     if(method!=='GET')return false;
     if(p===realm+'/protocol/openid-connect/auth'){need(!g.state);g.state=authorization(u.href);return true;}
     if(p===realm+'/login-actions/action-token'){if(!g.link || u.href!==g.link)return false;g.link=null;return true;}
     return !!g.state && [realm+'/login-actions/authenticate',realm+'/login-actions/required-action'].includes(p) && u.searchParams.get('client_id')==='wikijs';
    }
    if(u.origin!==wiki)return false;
    if(method==='GET' && !doc)return !p.startsWith('/finalize');
    if(method==='GET' && main && doc){
     if(p==='/login/keycloak/callback'){need(g.state && !g.returned);returned(u.href,g.state);g.returned=true;return true;}
     return !u.search && ['/','/en/home','/e/en/home','/login','/login/keycloak','/en/handbook/shift-log','/e/en/handbook/shift-log','/h/en/handbook/shift-log'].includes(p);
    }
    if(method!=='POST' || doc || p!=='/graphql' || u.search || !body || body.length>131072)return false;
    return [].concat(JSON.parse(body)).every(op=>{
     if(typeof op.query!=='string' || /\bsubscription\b/.test(op.query))return false;
     if(!/\bmutation\b/.test(op.query))return /^\s*(?:query\b|\{)/.test(op.query);
     const w=g.write,v=op.variables; if(!first || !w || !v || v.path!==(w==='home'?'home':'handbook/shift-log') || v.locale!=='en' || v.editor!=='ckeditor')return false;
     if(!new RegExp('pages\\s*\\{\\s*'+(w==='improve'?'update':'create')+'\\s*\\(').test(op.query))return false;
     g.write=null;return true;
    });
   }
   return fresh(browser,origins,wiki,policy,async page=>{const result=await fn(page);need(!g.form && !g.link && !g.write && (role==='anonymous' || g.returned));return result;});
  };
  const pin=await wikiPhase({phase,withPage,custody,journal,originalPin});send({pin});
 }finally{await browser.close();}
}
run().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());
