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
        let initiatorId=null,pausedId=null;
        // Enable transient script-initiator observation only after issuer login.
        // Keep only the ID; no traces, request bodies, stacks or script dumps.
        async function watchPoll(){
            cdp.on('Network.requestWillBeSent',e=>{
                if(e.request.url!==POLL)return;
                if(initiatorId!==null || e.frameId!==frameTree.frame.id || e.documentURL!==HOME || e.type!=='Fetch' ||
                    e.redirectResponse || e.request.method!=='GET' || e.initiator?.type!=='script' ||
                    e.initiator.stack?.callFrames?.[0]?.url!==SCRIPT)violation=true;
                initiatorId=e.requestId;
            });
            await cdp.send('Debugger.enable',{maxScriptsCacheSize:0});await cdp.send('Network.enable');
            return ()=>need(!violation && typeof initiatorId==='string' && initiatorId.length>0 && initiatorId===pausedId,'script-initiator');
        }
        cdp.on('Fetch.requestPaused',async e=>{
            let ok=false,headers;
            try{
                const r=e.request;
                ok=!violation && g.policy(parsed(r.url),r.method,e.resourceType,e.frameId===frameTree.frame.id,
                    r.headers,r.postData,!!e.redirectedRequestId);
                // In particular do not set/replace Authorization on continue.
                // The reader poll is allowed through with its ORIGINAL headers
                // and no Referer; all other admitted hops have no credential header.
                if(!Object.keys(r.headers).some(k=>k.toLowerCase()==='authorization')){
                    headers=Object.entries(r.headers).filter(([k])=>k.toLowerCase()!=='referer').map(([name,value])=>({name,value}));
                    headers.push({name:'Referer',value:''});
                }else if(ok){pausedId=e.networkId;}
            }catch{ok=false;}
            if(!ok)violation=true;
            try{await cdp.send(ok?'Fetch.continueRequest':'Fetch.failRequest',ok?{requestId:e.requestId,...headers&&{headers}}:
                {requestId:e.requestId,errorReason:'BlockedByClient'});}catch{violation=true;}
        });
        await cdp.send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});
        const clean=()=>need(!violation && ctx.pages().length===1,'unexpected-transport');
        await action(page,clean,watchPoll);clean();
    }finally{await ctx.close();}
}
module.exports={readerContext};
