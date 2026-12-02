'use strict';
// Offline only. Project one direct XHR/Fetch GET, using a trusted CDP session's
// observations. Unknown traffic types, methods and redirect chains stay closed.
const need = ok => { if (!ok) throw Error('Direct read provenance model refused'); };
const id = s => typeof s==='string' && s.length>0 && s.length<=128;
const fields = ['frame','loader','url','location'];

function directRead({expected, snapshot, current, pause, network}) {
    need(snapshot && current && fields.every(k=>snapshot[k]===current[k]) && id(snapshot.frame) && id(snapshot.loader));
    const {frame,loader,url,location}=snapshot;
    const source=new URL(url), view=new URL(location), dest=new URL(expected.url);
    need([source,view,dest].every(u=>['http:','https:'].includes(u.protocol) && !u.username && !u.password) &&
        source.href===url && view.href===location && dest.href===expected.url && !source.hash && !dest.hash);
    view.hash='';
    need(view.href===source.href && ['XHR','Fetch'].includes(expected.type) &&
        pause?.frameId===frame && id(pause.requestId) && id(pause.networkId) && pause.resourceType==='XHR' &&
        pause.redirectedRequestId===undefined && pause.responseErrorReason===undefined && pause.responseStatusCode===undefined &&
        pause.request?.method==='GET' && pause.request.url===dest.href && pause.request.hasPostData!==true &&
        pause.request.postData===undefined && Array.isArray(network) && network.length<=8);
    // Match by device-observed request identity, not type equivalence between
    // domains or order. Any duplicate sharing this identity is ambiguous.
    const found=network.filter(n=>n?.requestId===pause.networkId);
    need(found.length<=1);
    if(!found.length)return null;
    const n=found[0];
    need(n.frameId===frame && n.loaderId===loader && n.documentURL===url && n.type===expected.type &&
        n.redirectResponse===undefined && n.initiator?.type==='script' && n.request?.method==='GET' &&
        n.request.url===dest.href && n.request.hasPostData!==true && n.request.postData===undefined);
    return {type:n.type,frame,committedURL:url,committedLoader:loader,locationURL:location,destination:dest.href};
}

module.exports={directRead};
