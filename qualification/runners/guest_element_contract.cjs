'use strict';
// Internal to a fresh, opted-in Element v2 case. No actor or room is provisioned here.
const {createHash} = require('node:crypto');
const {need} = require('./guest_multi_origin.cjs');
const chat = 'https://chat.p0.home.arpa', server = 'matrix.p0.home.arpa', matrix = 'https://' + server;
const roles = Object.freeze(['creator','member','nonmember']);
const title = 'Supply cupboard', text = 'The spare chalk is on the second shelf.';
const algorithm = 'm.megolm.v1.aes-sha2';
// GuestFederationSiteInputs -> MatrixIdentityRuntime.serverInputs, not recovered from a redirect.
const registration=Object.freeze({issuer:'https://auth.p0.home.arpa/realms/p0v3',upstreamClient:'matrix-mas',
  providerId:'01HFVBY12TMNTYTBV8W921M5FA',masIssuer:'https://matrix-auth.p0.home.arpa/',elementClient:'01J00000000000000000000001'});
const hash = value => createHash('sha256').update(value).digest('hex');
const digest = v => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const id = (s, re) => typeof s === 'string' && s.length <= 255 && re.test(s);
const roomId = s => id(s, /^![A-Za-z0-9_-]+(?::matrix\.p0\.home\.arpa)?$/);
const eventId = s => id(s, /^\$[A-Za-z0-9_+/-]+$/);
const deviceId = s => id(s, /^[A-Za-z0-9_-]{1,128}$/);
const pub = s => id(s, /^[A-Za-z0-9+/]{43}=?$/);
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value !== null && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])]));
  return value;
}
const pin = v => hash(JSON.stringify(canonical(v)));
function identityPins(site, actors) {
  need(id(site,/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/) && actors && Object.keys(actors).length === roles.length);
  // Trusted inputs from the lifecycle's original MAS/upstream link readback, not username inference.
  for (const role of roles) {
    const a = actors[role];
    need(a && Object.entries(registration).every(([k,v])=>a[k]===v) &&
      id(a.mxid, /^@[a-z0-9._=-]+:matrix\.p0\.home\.arpa$/) &&
      [a.upstreamSub,a.masSub].every(v=>id(v,/^[A-Za-z0-9-]{8,80}$/)));
  }
  for (const k of ['mxid','upstreamSub','masSub']) need(new Set(roles.map(r=>actors[r][k])).size===3);
  return Object.fromEntries(roles.map(r=>{const a=actors[r];return [r,pin([site,r,registration,a.upstreamSub,a.masSub,a.mxid])];}));
}
function keyPin(key) {
  need(typeof key==='string' && key.length<=80);
  const compact=key.replace(/\s/g,'');need(/^[1-9A-HJ-NP-Za-km-z]{40,60}$/.test(compact));
  return hash(compact); // compare across roles too; oracle binds each hash to its own role/link pin
}
function deviceWitness(info, originalDevice) {
  need(deviceId(info.current) && deviceId(info.original) && (originalDevice ?
    info.original===originalDevice && info.current!==originalDevice : info.original===info.current));
  need([info.ed,info.curve,info.master,info.backupKey].every(pub) && id(info.version,/^[1-9][0-9]*$/) &&
    info.signed===true && info.verified===true && info.version===info.active && info.trusted===true && info.matches===true);
  return {device:info.original, curve:info.curve, devicePin:pin([info.original,info.ed,info.curve]),
    accountPin:pin([info.master,info.version,info.backupKey]),masterPin:hash(info.master),backupPin:pin([info.version,info.backupKey])};
}
function independentAccounts(accounts) {
  for(const field of ['keyHash','devicePin','masterPin','backupPin','accountPin']) {
    const values=roles.map(r=>accounts[r][field]);need(values.every(digest) && new Set(values).size===roles.length);
  }
  const curves=roles.map(r=>accounts[r].curve);need(curves.every(pub) && new Set(curves).size===roles.length);
}
function eventWitness(row, room, creator, curve) {
  need(roomId(room) && row.room===room && eventId(row.id) && row.sender===creator && row.wire==='m.room.encrypted' &&
    row.algorithm===algorithm && row.senderKey===curve && pub(curve) && pub(row.session) && digest(row.cipher) &&
    row.type==='m.room.message' && row.msgtype==='m.text' && row.body===text && row.failed===false);
  return {room,event:row.id,sender:creator,algorithm,session:row.session,cipher:row.cipher};
}
function membership(row,actors) {
  const expected=[actors.creator.mxid,actors.member.mxid].sort();
  need(row.rules==='invite' && ['joined','invited','shared'].includes(row.history) && row.algorithm===algorithm &&
    row.joined.length===2 && row.invited.length===0 && expected.every((who,i)=>row.joined[i]?.who===who && eventId(row.joined[i].event)) &&
    row.joined[0].event!==row.joined[1].event);
  return pin(row);
}
module.exports={chat,matrix,server,title,text,roles,algorithm,registration,need,hash,pin,digest,roomId,eventId,identityPins,keyPin,deviceWitness,independentAccounts,eventWitness,membership};
