'use strict';
// Offline fixture only. A trusted page CDP session supplies the snapshots and
// observations; neither a claimed Origin nor an OPTIONS URL grants provenance.
const need=ok=>{if(!ok)throw Error('Fixture CORS request refused');};
const id=s=>typeof s==='string'&&s.length>0&&s.length<=128;
const fields=['frame','loader','url','revision'];
const same=(a,b)=>a&&b&&fields.every(k=>a[k]===b[k]);
const header=(headers, key, value)=>{
  const found=Object.entries(headers??{}).filter(([k])=>k.toLowerCase()===key);
  return found.length===1 && found[0][1]===value;
};
const noCredentialHeaders=headers=>Object.keys(headers??{}).every(k=>!['authorization','cookie','proxy-authorization'].includes(k.toLowerCase()));
const readURL=raw=>{
  need(typeof raw==='string'&&raw.length<=2048);
  const u=new URL(raw);
  need(u.href===raw&&['http:','https:'].includes(u.protocol)&&!u.username&&!u.password&&!u.hash);
  return u;
};

function fixturePreflight({snapshot,destination}) {
  need(snapshot&&id(snapshot.frame)&&id(snapshot.loader)&&Number.isSafeInteger(snapshot.revision)&&snapshot.revision>=0);
  const bound={...snapshot}, source=readURL(bound.url), target=readURL(destination);
  need(source.origin!==target.origin);
  const consumed=new Set();
  let parent,closed=false;
  const request=(r,m)=>r?.method===m&&r.url===destination&&r.hasPostData!==true&&r.postData===undefined&&noCredentialHeaders(r.headers);
  const parentRequest=n=>id(n.requestId)&&n.type==='Fetch'&&n.frameId===bound.frame&&n.loaderId===bound.loader&&
    n.documentURL===bound.url&&n.initiator?.type==='script'&&n.redirectResponse===undefined&&request(n.request,'GET')&&
    header(n.request.headers,'x-fixture','synthetic');
  return {
    inspect({current,paused,network}) {
      try {
        need(!closed&&same(current,bound)&&same(paused?.snapshot,bound)&&Array.isArray(network)&&network.length<=8);
        const e=paused.event,m=e?.request?.method;
        need(['GET','OPTIONS'].includes(m)&&!consumed.has(m)&&request(e.request,m)&&id(e.requestId)&&id(e.networkId)&&
          e.redirectedRequestId===undefined&&e.responseStatusCode===undefined&&e.responseErrorReason===undefined);
        function paired(requestId) {
          const matches=network.filter(row=>row?.event?.requestId===requestId);
          need(matches.length<=1);
          if(!matches.length)return null;
          need(same(matches[0].snapshot,bound));
          return matches[0].event;
        }
        const n=paired(e.networkId);
        if(!n)return null;
        need(request(n.request,m)&&n.redirectResponse===undefined);
        let p=n;
        if(m==='GET')need(e.frameId===bound.frame&&e.resourceType==='XHR');
        else {
          // In this pinned fixture OPTIONS has no matching committed loader.
          // Require exact Origin/shape *as well as* an independently bound parent.
          need(n.type==='Other'&&n.loaderId!==bound.loader&&n.initiator?.type==='preflight'&&
            id(n.initiator.requestId)&&n.initiator.requestId!==n.requestId&&
            header(n.request.headers,'origin',source.origin)&&
            header(n.request.headers,'access-control-request-method','GET')&&
            header(n.request.headers,'access-control-request-headers','x-fixture'));
          p=paired(n.initiator.requestId);
          if(!p)return null;
        }
        need(parentRequest(p)&&(!parent||parent===p.requestId));
        parent=p.requestId;
        consumed.add(m);
        closed=consumed.size===2;
        return {method:m,parent};
      } catch {closed=true;throw Error('Fixture CORS request refused');}
    },
  };
}

module.exports={fixturePreflight};
