'use strict';
// The only content write in the lane. Install-only, one attempt including on
// transport loss. This helper is in the host's *isolated relay namespace*.
const {save} = require('./guest_ntfy_records.cjs');
const os = require('node:os');
const https = require('node:https');
const tls = require('node:tls');
const {randomBytes} = require('node:crypto');
const {TOPIC,CASE,HASH,MARK,sha,need,keys,bound,oracle} = require('./guest_ntfy_oracle.cjs');
const NATIVE = 'ntfy-native.p0.home.arpa';
const user = 'ntfy-publisher';
const now = () => Math.floor(Date.now() / 1000);
function publishIntent(b,message) {
    bound(b); need(MARK.test(message),'publish-marker');
    return {schemaVersion:1, case:CASE, phase:'install', operation:'POST_ONCE',
        installIntentSha256:b.installIntentSha256, siteId:b.siteId, rosterSha256:b.rosterSha256,
        host:NATIVE, topic:TOPIC, bodySha256:sha(message)};
}
function intent(dir,b,message) { save(dir,'ntfy-publish.intent',publishIntent(b,message)); }
function grant(g) {
    need(keys(g,['username','password','caPem','caSha256','leafDerSha256']) && g.username === user &&
        typeof g.password === 'string' && /^[a-f0-9]{64}$/.test(g.password) &&
        typeof g.caPem === 'string' && g.caPem.length <= 8192 &&
        /^-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----\r?\n?$/.test(g.caPem) &&
        sha(g.caPem) === g.caSha256 && typeof g.leafDerSha256 === 'string' && HASH.test(g.leafDerSha256), 'publisher-custody');
}
// Shared TLS transport for an original native self-read, NOT a browser topic
// read. Personal grants have no POST path in this runner.
function native(g, message=null, personal=null) {
    const sending=message!==null;
    need(!(sending && personal),'personal-read-only');
    return new Promise((resolve,reject) => {
        const fail = () => reject(Error('publish-uncertain'));
        const req = https.request({hostname:NATIVE, port:443, servername:NATIVE, family:4,
            lookup:(_h,_o,cb) => cb(null,'127.0.0.1',4), agent:false,
            method:sending?'POST':'GET', path:sending?'/'+TOPIC:'/v1/account',
            rejectUnauthorized:true, minVersion:'TLSv1.2', ca:g.caPem,
            checkServerIdentity:(name,cert) => tls.checkServerIdentity(name,cert) ||
                (name !== NATIVE || !cert.subjectaltname?.split(', ').includes('DNS:'+NATIVE) ||
                 sha(cert.raw) !== g.leafDerSha256 ? Error('publisher-tls') : undefined),
            signal:AbortSignal.timeout(15000), ...(personal?{}:{auth:user+':'+g.password}),
            headers:sending?{'Content-Type':'text/plain; charset=utf-8','Content-Length':Buffer.byteLength(message),
                'X-Cache':'yes','X-Firebase':'no'}:{Accept:'application/json',...(personal?{Authorization:'Bearer '+personal}:{})}}, res => {
            // Node https does not follow redirects. Cap before parsing; discard
            // response bytes and underlying exception details on every failure.
            if (res.statusCode !== 200 || res.headers.location || !/^application\/json\b/.test(res.headers['content-type'] ?? '')) {
                res.destroy(); fail(); return;
            }
            let n = 0; const parts = [];
            res.on('error', fail);
            res.on('aborted', fail);
            res.on('data', chunk => {
                n += chunk.length;
                if (n > (sending?4096:32768)) { res.destroy(); fail(); } else parts.push(chunk);
            });
            res.on('end', () => {
                try { resolve(JSON.parse(Buffer.concat(parts).toString('utf8'))); } catch { fail(); }
            });
        });
        req.on('error',fail); req.end(message);
    });
}
function isolated() {
    const nics = os.networkInterfaces();
    need(process.getuid() !== 0 && process.getuid() === process.geteuid() && Object.keys(nics).length === 1 &&
        nics.lo?.some(ip => ip.address === '127.0.0.1') && nics.lo.every(ip => ip.internal), 'publisher-namespace');
}
const PEOPLE=Object.freeze({subscriber:'ntfy-subscriber',nonsubscriber:'ntfy-visitor'});
async function verifyPerson(b,caPem,role,token) {
    bound(b); need(Object.hasOwn(PEOPLE,role) && typeof caPem==='string' && sha(caPem)===b.nativeCaSha256 &&
        typeof token==='string' && /^tk_[A-Za-z0-9]{29}$/.test(token) && sha(token)===b[role+'TokenSha256'],'personal-custody');
    isolated();
    const self=await native({caPem,leafDerSha256:b.nativeLeafSha256},null,token);
    need(self?.role==='user' && self.username===PEOPLE[role],'wrong-native-self');
}
async function publishOnce(phase, dir, b, g, ready) {
    need(phase === 'install', 'no-recovery-publish');
    grant(g); bound(b); isolated();
    need(g.caSha256===b.nativeCaSha256 && g.leafDerSha256===b.nativeLeafSha256 && typeof ready==='function','publisher-binding');
    const message = 'Private handover notice [ntfy-'+randomBytes(16).toString('hex')+']';
    intent(dir,b,message);
    const self = await native(g);
    need(self?.username===user && self.role==='user','wrong-publisher');
    // The native self-read is asynchronous. Refuse before POST if the
    // committed, watched reader was lost while waiting for that response.
    ready();
    const start = now();
    const sent = await native(g,message);
    need(sent?.message === message && Number.isSafeInteger(sent.time) && sent.time >= start-60, 'publish-ack');
    return oracle(b,sent,now());
}
module.exports = {publishOnce,publishIntent,intent,grant,verifyPerson};
