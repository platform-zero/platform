'use strict';
// Namespace subprocess, never imports a browser profile or an operator-supplied URL.
const {launch,fresh,need}=require('./guest_multi_origin.cjs');
const {signIn,loginGate,origins}=require('./guest_donetick_login.cjs');
const {assignedBrowserPhase,taskUI,text,recoveryRead,oracle,binding}=require('./guest_donetick_tasks.cjs');
const [AUTH,,APP]=origins;
async function journey(browser,input,ask,open=fresh){
  const {phase,original,site,people}=input, first=phase==='install', seen=new Set();
  need(first ? original===null : ['reboot','restore'].includes(phase));
  const b=binding(site,people); if(!first)oracle(original,b);
  async function actor(role,fn){
    const firstUse=first&&!seen.has(role);seen.add(role);
    const g=loginGate(role,firstUse);await ask({enter:role});
    need(browser.contexts().length===0);
    const value=await open(browser,origins,AUTH,g.policy,async page=>{
      await signIn(page,g,role,people[role],firstUse,(op,extras={})=>ask({role,op,...extras}));
      const result=await fn(page,g.tasks);g.status();return result;
    },'donetick');
    need(browser.contexts().length===0); await ask({leave:role});return value;
  }
  const o=await assignedBrowserPhase({phase,original,site,people,intent:first?action=>ask({intent:action}):null},actor);
  await actor('nonmember',async(page,bind)=>{
    let invalid=false;bind((u,m,t,main)=>{const ok=main && recoveryRead(u.href,m,o);
      if(!ok && !['GET','HEAD'].includes(m))invalid=true;return ok;});
    const t=text(o.nonce);await taskUI(page,people.nonmember.login).identity();
    await page.getByRole('heading',{name:/^(My chores|Chores|Tasks)$/i}).waitFor();
    async function privateAbsent(){for(const v of Object.values(t))need(await page.getByText(v,{exact:false}).count()===0);}
    await privateAbsent();const path=APP+'/api/v1/chores/'+o.task.split('/').pop();
    const [read,doc]=await Promise.all([page.waitForResponse(r=>r.url()===path && r.frame()===page.mainFrame() &&
      !r.fromServiceWorker() && !r.request().redirectedFrom() && r.request().method()==='GET' &&
      ['xhr','fetch'].includes(r.request().resourceType())),page.goto(o.task,{waitUntil:'domcontentloaded'})]);
    need(doc?.url()===o.task && doc.status()===200 && !doc.request().redirectedFrom() && read.status()===404);
    const denied=await read.json();need(Object.keys(denied).join()==='error' && denied.error==='Chore not found');
    await page.getByText(/^(?:Chore|Task) not found[.!]?$/i).waitFor();await privateAbsent();need(!invalid && page.url()===o.task);
  });
  await actor('visitor',async()=>{}); // signIn checks the subject/group headers AND original document 403.
  need(seen.size===4);return o;
}
function channel(){
  const lines=require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
  const recv=async()=>{const s=(await lines.next()).value;need(typeof s==='string'&&s.length<=16384);return JSON.parse(s);};
  return {recv,send:p=>process.stdout.write(JSON.stringify(p)+'\n')};
}
async function serve(browser,{recv,send},open=fresh){
  const o=await journey(browser,await recv(),async msg=>{
    send(msg);const r=await recv();need(Object.keys(r).join()==='value');return r.value;
  },open);
  send({original:o});
}
async function run(){
  const [pw,elf,mode]=process.argv.slice(2);need(process.argv.length===5 && ['untrusted','run'].includes(mode));
  const ipc=channel(),browser=await launch(pw,elf,origins);
  try{
    if(mode==='untrusted'){
      for(const o of origins)await fresh(browser,[o],o,(u,m)=>u.href===o+'/' && m==='GET',async p=>{
        let denied=false;try{await p.goto(o+'/');}catch(e){denied=String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID');}need(denied);});
      ipc.send({untrusted:3});return;
    }
    await serve(browser,ipc);
  }finally{await browser.close();}
}
if(require.main===module)run().catch(()=>{process.exitCode=1;}).finally(()=>process.stdin.destroy());
module.exports={serve,channel};
