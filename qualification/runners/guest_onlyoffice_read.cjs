'use strict';
// Supplementary readback inside the original nonstaff author's Files page.
// Same-origin native session for metadata/link, NO credentials for the signed
// transfer. No APIRequestContext, native token mint or caller-selected host.
const {need}=require('./guest_multi_origin.cjs'), {uuid}=require('./guest_seafile_contract.cjs');
const {FILES,FILE}=require('./guest_onlyoffice_contract.cjs');
function readFileWith({nativeGet,transferGet}) {
  need(typeof nativeGet==='function' && typeof transferGet==='function');
  return async (repo,name)=>{
    need(uuid(repo) && name===FILE);const prefix='/api2/repos/'+repo+'/file/', query='?p=%2F'+FILE;
    async function body(get,path,max) {
      const r=await get(path,max);need(r.status===200 && r.path===path && r.redirected===false &&
        Buffer.isBuffer(r.bytes) && r.bytes.length>0 && r.bytes.length<=max);return r.bytes;
    }
    const meta=JSON.parse(await body(nativeGet,prefix+'detail/'+query,8192));
    need(meta.name===FILE && uuid(meta.file_uuid) && Number.isSafeInteger(meta.size) && meta.size>0 && meta.size<=1048576);
    const url=JSON.parse(await body(nativeGet,prefix+query,2048));
    need(typeof url==='string' && url.startsWith(FILES+'/seafhttp/files/'));
    const u=new URL(url);need(url===FILES+u.pathname && new RegExp('^/seafhttp/files/[a-f0-9-]{32,40}/Review\\.docx$').test(u.pathname));
    const bytes=await body(transferGet,u.pathname,meta.size);need(bytes.length===meta.size);
    return {repo,name,fileUuid:meta.file_uuid,bytes};
  };
}
function readGate(repo) {
  need(uuid(repo));let pending=null;
  return {arm(path) {need(!pending && ([`/api2/repos/${repo}/file/detail/?p=%2F${FILE}`,`/api2/repos/${repo}/file/?p=%2F${FILE}`].includes(path) ||
    /^\/seafhttp\/files\/[a-f0-9-]{32,40}\/Review\.docx$/.test(path)));pending=FILES+path;},
    consume(url) {if(url!==pending)return false;pending=null;return true;},done() {need(!pending);}};
}
function pageReader(page,gate) {
  const read=(credentials)=>async(path,max)=>{
    need(page.url()===FILES+'/my-libs/');gate.arm(path);
    const r=await page.evaluate(async({path,max,credentials})=>{
      if(location.href!=='https://files.p0.home.arpa/my-libs/')throw Error('not Files');
      const r=await fetch(path,{method:'GET',mode:'same-origin',redirect:'error',credentials,cache:'no-store',
        referrerPolicy:'no-referrer',signal:AbortSignal.timeout(10000)});
      if(r.url!==location.origin+path || !r.ok || r.redirected || Number(r.headers.get('content-length'))>max)throw Error('read refused');
      const reader=r.body.getReader();let n=0,data='';
      for (;;) {const {value,done}=await reader.read();if(done)break;n+=value.byteLength;
        if(n>max){await reader.cancel();throw Error('oversize read');}
        for(let i=0;i<value.length;i+=8192)data+=String.fromCharCode(...value.subarray(i,i+8192));
      }
      return {path,status:r.status,redirected:r.redirected,encoded:btoa(data)};
    },{path,max,credentials});
    gate.done();need(typeof r.encoded==='string' && r.encoded.length<=4*Math.ceil(max/3));return {...r,bytes:Buffer.from(r.encoded,'base64')};
  };
  return readFileWith({nativeGet:read('same-origin'),transferGet:read('omit')});
}
module.exports={readFileWith,readGate,pageReader};
