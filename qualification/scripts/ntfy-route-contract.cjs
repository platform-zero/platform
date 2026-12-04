'use strict';
// Public topology of ONLY the two selected ntfy routes. The owner independently
// pins the exact compiled pair and projects its actual per-boot effective-config
// readback from the selected Caddy. A response header/status is not that proof.
const {createHash} = require('node:crypto');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const PAGE_SHA = 'f0c8d0384404eb0782501c5035f1821def37383fa71e53f66b3ffd010a4cbaf1';
const SCRIPT_SHA = '8cb36174af0c77d4813a14d7a1c9749fd5b5b4e55671161ae0e67ca4e81d8683';
function need(ok, label) { if (!ok) throw Error(label); }
function keys(obj, names) {
    return obj !== null && typeof obj === 'object' && !Array.isArray(obj) &&
        Object.keys(obj).length === names.length && names.every(k => Object.hasOwn(obj, k));
}
const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function routes(raw,pin){
    need(typeof raw==='string' && Buffer.byteLength(raw)<=49152 && sha(raw)===pin,'unbound-effective-route');
    const pair=JSON.parse(raw);
    function sub(doc,host){
        need(eq(doc.match,[{host:[host]}]) && doc.handle.length===1 && doc.handle[0].handler==='subroute','selected-host');
        return doc.handle[0].routes;
    }
    const bare=r=>eq(r.handle,[{handler:'static_response',status_code:403}]);
    const [web,native]=pair;need(pair.length===2,'route-count');
    const w=sub(web,'ntfy.p0.home.arpa'),n=sub(native,'ntfy-native.p0.home.arpa');
    need(w.length===7 && bare(w[1]) && bare(w[2]) && bare(w[3]) && bare(w[6]) &&
        eq(w[1].match,[{query:{auth:['*']}}]) && eq(w[2].match,[{query:{authorization:['*']}}]) &&
        eq(w[3].match,[{header:{Upgrade:['*']}}]),'edge-refusals');
    const stripped=w[0].handle[0].request.delete;
    need(stripped.includes('Remote-Groups') && stripped.includes('X-Webservices-SSO-Subject') && !stripped.includes('Authorization'),'untrusted-identity');
    const gate=w[4].handle[0],permitted=w[5],a=permitted.handle[0].routes;
    need(gate.handler==='reverse_proxy' && eq(gate.upstreams,[{dial:'auth-gateway:4180'}]) &&
        gate.rewrite?.method==='GET' && gate.rewrite?.uri==='/oauth2/auth' &&
        eq(gate.headers.request.delete,['Authorization']) && !Object.hasOwn(gate.headers.request.set,'Authorization') &&
        eq(gate.handle_response[0].match.status_code,[2]) && eq(gate.handle_response[1].match.status_code,[401,403]) &&
        eq(gate.handle_response[1].routes.at(-1).handle,[{handler:'static_response',status_code:401}]) &&
        a.length===5 && bare(a[4]),'group-before-native');
    const patterns=permitted.match[0].header_regexp;
    const groups=patterns['Remote-Groups'].pattern;
    const prefix='(^|.*[,\\s])(', suffix=')([,\\s].*|$)';
    const names=groups.slice(prefix.length,-suffix.length).split('|');
    need(groups.startsWith(prefix) && groups.endsWith(suffix) && names.includes('ntfyweb') &&
        names.every(g=>['ntfyweb','admins','operators'].includes(g)) && patterns['X-Webservices-SSO-Subject'].pattern===
        '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$','missing-scoped-admission');
    const deleted=a[0].handle[0].request.delete;
    need(deleted.includes('Cookie') && !deleted.includes('Authorization') &&
        eq(n[0].handle[0].request.delete,['Cookie']),'cookie-not-native');
    for(const [asset,path,pin] of [[a[1],'/',PAGE_SHA],[a[2],'/p0-ntfy-client.js',SCRIPT_SHA]]){
        need(eq(asset.match[0].method,['GET']) && eq(asset.match[0].path,[path]) && asset.handle.length===1 &&
            asset.handle[0].handler==='static_response' && asset.handle[0].status_code===200 && sha(asset.handle[0].body)===pin,'route-asset');
    }
    const match=a[3].match[0],proxy=a[3].handle[0];
    need(eq(match.method,['GET']) && match.path_regexp.pattern==='^/[-_A-Za-z0-9]{1,64}/json$' &&
        match.header_regexp.Authorization.pattern==='^Bearer[[:space:]]tk_[A-Za-z0-9]{29}$' && a[3].handle.length===1 &&
        keys(proxy,['handler','upstreams','headers']) && proxy.handler==='reverse_proxy' && eq(proxy.upstreams,[{dial:'ntfy:8080'}]) &&
        eq(proxy.headers,{request:{set:{'X-Poll':['1']}}}),'unchanged-native-bearer');
    const peers=[];function walk(v){if(v && typeof v==='object'){if(v.handler==='reverse_proxy')peers.push(v);Object.values(v).forEach(walk);}}walk(n);
    need(peers.length>0 && peers.every(p=>eq(p.upstreams,proxy.upstreams)),'different-self-endpoint');
}
module.exports={routes};
