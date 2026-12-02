'use strict';
// Lane-local variant of the private Chromium boundary: the generic fresh()
// intentionally rejects app Authorization. Here the only exception is the ONE
// unmodified header emitted by the admitted shipped script; never inject one.
const {parsed}=require('./guest_multi_origin.cjs');
const {APP,need}=require('./guest_ntfy_oracle.cjs');
const {AUTH,EDGE,HOME,POLL,SCRIPT}=require('./guest_ntfy_edge.cjs');
async function readerContext(browser,g,action) {
    const ctx=await browser.newContext({ignoreHTTPSErrors:false,acceptDownloads:false,serviceWorkers:'block'});
    let violation=false;
    try {
        ctx.setDefaultTimeout(15000);ctx.setDefaultNavigationTimeout(25000);
        await ctx.routeWebSocket('**/*',ws=>{violation=true;return ws.close();});
        const page=await ctx.newPage();
        ctx.on('page',p=>{if(p!==page){violation=true;void p.close().catch(()=>{});}});
        page.on('download',()=>{violation=true;});
        await ctx.route('**/*',async route=>{
            let ok=false;try{const r=route.request();ok=r.frame()===page.mainFrame() && [AUTH,EDGE,APP].includes(parsed(r.url()).origin);}catch{}
            if(!ok)violation=true;
            try{if(ok)await route.continue();else await route.abort();}catch{violation=true;}
        });
        // Playwright route does not guard every redirect. Inspect every CDP hop
        // before it can leave, including method, frame, postData and headers.
        const cdp=await ctx.newCDPSession(page), {frameTree}=await cdp.send('Page.getFrameTree');
        const root=frameTree.frame.id;
        let poll=null, pending=null, deadline;
        const decide=async(requestId,allow,headers)=>{
            try {await cdp.send(allow?'Fetch.continueRequest':'Fetch.failRequest',allow?{requestId,...headers&&{headers}}:
                {requestId,errorReason:'BlockedByClient'});}catch{violation=true;}
        };
        async function refusePoll(){
            violation=true;clearTimeout(deadline);
            if(pending){const {requestId}=pending;pending=null;await decide(requestId,false);}
        }
        async function matchPoll(){
            if(!pending || !poll?.network)return;
            const e=pending,r=e.request;
            let ok=false;
            try {
                // In the pinned Chromium, a stock JS Fetch pauses as XHR.
                // Only its exact trusted Network observation identifies Fetch.
                ok=!violation && !poll.released && e.networkId===poll.network &&
                    g.policy(parsed(r.url),r.method,'Fetch',e.frameId===root,r.headers,r.postData,!!e.redirectedRequestId);
            }catch{}
            clearTimeout(deadline);pending=null;
            if(ok)poll.released=true;else violation=true;
            await decide(e.requestId,ok); // no replacement headers on the original poll
        }
        // Enable transient script-initiator observation only after issuer login.
        // Retain only the committed loader and matching network ID, not traces.
        async function watchPoll(){
            need(!poll && !violation,'script-initiator');
            poll={loader:null,network:null,released:false,complete:false};
            const changed=id=>{if(id===root && !poll.complete)void refusePoll();};
            cdp.on('Page.frameNavigated',e=>changed(e.frame.id));
            cdp.on('Page.navigatedWithinDocument',e=>changed(e.frameId));
            cdp.on('Page.frameDetached',e=>changed(e.frameId));
            await cdp.send('Page.enable');
            const {frameTree:{frame}}=await cdp.send('Page.getFrameTree');
            need(!violation && frame.id===root && frame.url===HOME && typeof frame.loaderId==='string' && frame.loaderId.length>0,'script-initiator');
            poll.loader=frame.loaderId;
            cdp.on('Network.requestWillBeSent',async e=>{
                if(e.request.url!==POLL)return;
                if(poll.network!==null || e.frameId!==root || e.loaderId!==poll.loader || e.documentURL!==HOME || e.type!=='Fetch' ||
                    e.redirectResponse || e.request.method!=='GET' || e.initiator?.type!=='script' ||
                    e.initiator.stack?.callFrames?.[0]?.url!==SCRIPT || typeof e.requestId!=='string' || !e.requestId)return refusePoll();
                poll.network=e.requestId;
                await matchPoll();
            });
            await cdp.send('Debugger.enable',{maxScriptsCacheSize:0});await cdp.send('Network.enable');
            return ()=>{need(!violation && poll.released && !poll.complete,'script-initiator');poll.complete=true;};
        }
        cdp.on('Fetch.requestPaused',async e=>{
            let ok=false,headers;
            try{
                const r=e.request;
                if(Object.keys(r.headers).some(k=>k.toLowerCase()==='authorization')){
                    if(violation || !poll?.loader || pending || poll.released || r.url!==POLL || r.method!=='GET' ||
                        e.resourceType!=='XHR' || e.frameId!==root || !e.networkId || e.redirectedRequestId!==undefined ||
                        e.responseStatusCode!==undefined || e.responseErrorReason!==undefined){
                        await refusePoll();await decide(e.requestId,false);return;
                    }
                    pending=e;
                    deadline=setTimeout(()=>void refusePoll(),2000);
                    await matchPoll();return;
                }
                ok=!violation && g.policy(parsed(r.url),r.method,e.resourceType,e.frameId===root,
                    r.headers,r.postData,!!e.redirectedRequestId);
                headers=Object.entries(r.headers).filter(([k])=>k.toLowerCase()!=='referer').map(([name,value])=>({name,value}));
                headers.push({name:'Referer',value:''});
            }catch{ok=false;}
            if(!ok)violation=true;
            await decide(e.requestId,ok,headers);
        });
        await cdp.send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});
        const clean=()=>need(!violation && ctx.pages().length===1,'unexpected-transport');
        try {await action(page,clean,watchPoll);clean();}
        finally {clearTimeout(deadline);if(pending)await refusePoll();}
    }finally{await ctx.close();}
}
module.exports={readerContext};
