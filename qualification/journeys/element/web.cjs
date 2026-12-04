'use strict';
const {launch,chat,login,create,invite,accept,send,received,denied,fresh,note}=require('./client.cjs');
async function run(){
  const started=performance.now(), browser=await launch(chat);
  try {
    note('sign in three separate accounts');const a=await login(browser,'member-a'),b=await login(browser,'member-b'),v=await login(browser,'nonmember');
    const name=fresh('Private project'), room=await create(a,name);await invite(a,room,'member-b');await accept(b,name,room);
    note('exchange');const hello=fresh('Agenda'),reply=fresh('Confirmed');const e1=await send(a,room,hello);await received(b,hello,e1);const e2=await send(b,room,reply);await received(a,reply,e2);
    const status=await denied(v,room,[hello,reply]);console.log(JSON.stringify({journey:'element-web',room,events:[e1,e2],outsider:status,seconds:+((performance.now()-started)/1000).toFixed(1),result:'pass'}));
  } finally { await browser.close(); }
}
run().catch(e=>{const frame=e.stack?.match(/(?:client|web|browser)\.cjs:\d+/);console.error('FAIL',e.name,frame?.[0]||'browser');process.exitCode=1;});
