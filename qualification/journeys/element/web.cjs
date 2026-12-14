'use strict';
const {launch,chat,login,create,invite,accept,send,received,denied,fresh,note}=require('./client.cjs');
function assertMode(direct,sso){if(direct&&sso)throw Error('conflicting modes');}
async function run(){
  const started=performance.now(), browser=await launch(chat);
  try {
    const sso=process.argv.includes('--sso')?await require('./sso.cjs').returning(browser):null;
    const direct=process.argv.includes('--direct');assertMode(direct,sso);
    note('sign in three separate accounts');const a=sso?.page||await login(browser,'member-a',{direct}),b=await login(browser,'member-b',{direct}),v=await login(browser,'nonmember',{direct});
    const name=fresh('Private project'), room=await create(a,name);await invite(a,room,'member-b');await accept(b,name,room);
    note('exchange');const hello=fresh('Agenda'),reply=fresh('Confirmed');const e1=await send(a,room,hello);await received(b,hello,e1);const e2=await send(b,room,reply);await received(a,reply,e2);
    await require('../../journey_core/review.cjs')(a,chat);
    const status=await denied(v,room,[hello,reply]);const ended=sso?await require('./sso.cjs').finish(sso):null;
    console.log(JSON.stringify({journey:sso?'element-mas-return':direct?'element-direct':'element-web',...sso?.receipt,...ended,room,events:[e1,e2],outsider:status,seconds:+((performance.now()-started)/1000).toFixed(1),result:'pass'}));
  } finally { await browser.close(); }
}
run().catch(e=>{const frame=e.stack?.match(/(?:sso|client|web|browser)\.cjs:\d+/);console.error('FAIL',e.name,frame?.[0]||'browser');process.exitCode=1;});
