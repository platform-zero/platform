'use strict';
const {launch,chat,login,create,invite,accept,send,received,denied,fresh,note}=require('./client.cjs');
function assertMode(direct,sso){if(direct&&sso)throw Error('conflicting modes');}
const assert=require('node:assert/strict'),fs=require('node:fs'),{join}=require('node:path');
const {users,statePath,mxid}=require('./client.cjs');
const key='element.encrypted-reply';
const file=n=>join(process.env.PW_SITE,n);
const save=(n,s)=>fs.writeFileSync(file(n),s,{mode:0o600,flag:'wx'});
async function run(){
  const mode=process.argv[2],installed=['returning','commission'].includes(mode);
  const phase=installed?require('../../full_stack/client-stage.cjs').clientMarker('element'):()=>{};
  const mark=s=>phase('chat-'+s);mark('start');
  let grant=null;
  if(installed){
    assert(process.env.PW_CASE_ROSTER==='original'||(mode==='commission'&&['chat-phone','call-web','call-phone'].includes(process.env.PW_CASE_ROSTER)));assert.equal(process.argv.length,3);
    if(mode==='returning'){
      assert(!process.env.PW_CA_FRESH&&!process.env.PW_MAIL_PORT);
      grant=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));
      assert.equal(grant.binding.journey,key);assert.match(grant.tag,/^[a-f0-9]{12}$/);
      assert.deepEqual(Object.keys(users).map(role=>grant[role].subject),grant.binding.subjects);
      for(const [role,user] of Object.entries(users))assert.equal(grant[role].user,user);
    }else assert.equal(process.env.PW_CA_FRESH,'1');
  }
  const started=performance.now(), browser=await launch(chat);
  try {
    if(mode==='commission'){
      const actors={};
      for(const [role,user] of Object.entries(users)){
        const flow=require('./mas-receipt.cjs').witness();
        const p=await login(browser,role,{observe:flow.observe,commission:true,progress:mark});flow.check();
        const {password,secret}=JSON.parse(fs.readFileSync(statePath(role),'utf8'));
        actors[role]={user,password,secret:secret.replace(/\s/g,'').toUpperCase()};await p.context().close();
      }
      save('enrolled.json',JSON.stringify(actors));return;
    }
    const sso=grant||process.argv.includes('--sso')?await require('./sso.cjs').returning(browser,grant,mark):null;
    const direct=process.argv.includes('--direct');assertMode(direct,sso);
    async function member(role){
      mark(role==='member-b'?'reader':'outsider');const flow=grant?require('./mas-receipt.cjs').witness():null;
      const page=await login(browser,role,{direct,grant,observe:flow?.observe,progress:mark});
      if(grant){flow.check();assert.equal(await require('./sso.cjs').who(page),mxid(role));}return page;
    }
    note('sign in three separate accounts');const a=sso?.page||await login(browser,'member-a',{direct}),b=await member('member-b'),v=await member('nonmember');
    const step=require('../../journey_core/progress.cjs').journey('element.encrypted-reply');
    mark('create');const name=grant?'Private project '+grant.tag:fresh('Private project'), room=await step('create-room',()=>create(a,name));
    mark('invite');await step('invite',()=>invite(a,room,'member-b'));mark('accept');await step('accept',()=>accept(b,name,room));
    note('exchange');const hello=fresh('Agenda'),reply=fresh('Confirmed');mark('send');const e1=await step('send',()=>send(a,room,hello));await step('delivered',()=>received(b,hello,e1));
    mark('reply');const e2=await step('reply',()=>send(b,room,reply));await step('read-reply',()=>received(a,reply,e2));
    await require('../../journey_core/review.cjs')(a,chat);
    mark('denial');const status=await step('denial',()=>denied(v,room,[hello,reply]));step.finish();mark('finish');const ended=sso?await require('./sso.cjs').finish(sso):null;
    if(grant){mark('receipt');save('conversation',[room,e1,e2,''].join('\n'));save('observed',key+'\n');return;}
    console.log(JSON.stringify({journey:sso?'element-mas-return':direct?'element-direct':'element-web',...sso?.receipt,...ended,room,events:[e1,e2],outsider:status,seconds:+((performance.now()-started)/1000).toFixed(1),result:'pass'}));
  } finally { await browser.close(); }
}
run().catch(e=>{const frame=e.stack?.match(/(?:sso|client|web|browser)\.cjs:\d+/);console.error('FAIL',e.name,frame?.[0]||'browser');process.exitCode=1;});
