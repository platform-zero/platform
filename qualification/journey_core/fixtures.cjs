'use strict';
const assert=require('node:assert/strict');
const fixtures=require('./fixtures.json');
function fixture(app,cast=process.env.PW_CASE_ROSTER??'original'){
  assert(Object.hasOwn(fixtures,app)&&Object.hasOwn(fixtures[app],cast),'unknown disposable resource binding');
  return Object.freeze(structuredClone(fixtures[app][cast]));
}
const identity=fixture('identity','original');
function mailbox(actor){
  assert(typeof actor==='string'&&/^[a-z][a-z0-9_-]{1,63}$/.test(actor),'invalid disposable mailbox actor');
  return `${actor}@${identity.mailDomain}`;
}
function accountEmail(actor){return actor===identity.owner?identity.ownerEmail:mailbox(actor);}
function mailActors(delivery=process.env.PW_SOGO_DELIVERY){
  assert([undefined,'sso','shared'].includes(delivery),'unexpected mail fixture');
  return fixture('sogo',delivery==='shared'?'shared':'delivery');
}
module.exports={fixture,identity,mailbox,accountEmail,mailActors};
