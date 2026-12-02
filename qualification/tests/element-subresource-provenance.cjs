'use strict';
// Measure two ordinary scripted reads with pinned Chromium in the loopback-only
// namespace. Not a substitute for child-frame, service worker or Upgrade gating.
const assert=require('node:assert/strict'), http=require('node:http');
const {chromium}=require(process.argv[2]);
const listen=server=>new Promise((yes,no)=>server.once('error',no).listen(0,'127.0.0.1',()=>yes('http://127.0.0.1:'+server.address().port)));
const close=server=>new Promise(ok=>server.close(()=>ok()));
let step='startup', failedCheck='none';
const check=(label,ok)=>{if(!ok){failedCheck=label;throw Error('check refused');}};

(async()=>{
    const home=http.createServer(), other=http.createServer(); let browser;
    const hits=[];
    try {
        const a=await listen(home), b=await listen(other), homeURL=a+'/home', location=homeURL+'#fixture-view';
        const plans=[{path:a+'/fixture-xhr',label:'/fixture-xhr',type:'XHR',pauseType:'XHR',value:'fixture-xhr'},
            {path:b+'/fixture-fetch',label:'/fixture-fetch',type:'Fetch',pauseType:'XHR',value:'fixture-fetch'}];
        function handle(q,r,origin) {
            if(origin===a && q.url==='/home') {
                r.writeHead(200,{'Content-Type':'text/html'}).end('<a href="#fixture-view">View</a>');return;
            }
            const plan=plans.find(p=>p.path===origin+q.url);
            if(!plan||q.method!=='GET'){r.writeHead(404).end();return;}
            hits.push(q.url);
            const headers=origin===b?{'Access-Control-Allow-Origin':a}:{};
            if(origin===b && q.headers.origin!==a){r.writeHead(403).end();return;}
            r.writeHead(200,headers).end(plan.value);
        }
        home.on('request',(q,r)=>handle(q,r,a)); other.on('request',(q,r)=>handle(q,r,b));
        browser=await chromium.launch({executablePath:process.argv[3],headless:true,chromiumSandbox:true,
            args:['--no-proxy-server','--disable-quic']});
        const context=await browser.newContext({serviceWorkers:'block'});
        await context.routeWebSocket('**/*',s=>s.close());
        const page=await context.newPage(), cdp=await context.newCDPSession(page);
        await cdp.send('Page.enable');await cdp.send('Network.enable');
        const frame=(await cdp.send('Page.getFrameTree')).frameTree.frame.id;
        let committed, view, refusal=false;
        cdp.on('Page.frameNavigated',({frame:f})=>{if(f.id===frame) {committed={url:f.url,loader:f.loaderId};view=f.url;}});
        cdp.on('Page.navigatedWithinDocument',e=>{if(e.frameId===frame)view=e.url;});
        await page.goto(homeURL,{timeout:8000});
        const original=committed;assert.equal(original.url,homeURL);assert.ok(original.loader);
        await page.getByRole('link',{name:'View',exact:true}).click({timeout:8000});
        await page.waitForURL(location,{timeout:8000});assert.equal(view,location);assert.equal(committed,original);
        const paused=[], network=[], observed=[];
        const refuse=id=>cdp.send('Fetch.failRequest',{requestId:id,errorReason:'BlockedByClient'}).catch(()=>{});
        async function consider() {
            const i=observed.length, p=paused[i];
            if(!p||refusal)return;
            const e=p.event;
            try {
                const plan=plans[i];
                check('paused identity',plan && e.networkId && e.frameId===frame && p.committed===original);
                check('paused target',e.request.url===plan.path);
                const pauseType=['XHR','Fetch','Other','Preflight'].includes(e.resourceType)?e.resourceType:'unexpected';
                check('paused type '+pauseType,pauseType===plan.pauseType);
                check('paused request stage',e.redirectedRequestId===undefined && e.responseStatusCode===undefined);
                const matches=network.filter(n=>n.requestId===e.networkId && n.frameId===frame && n.type===plan.type &&
                    n.request.url===plan.path && n.request.method==='GET');
                if(!matches.length)return;
                check('paired observation count',matches.length===1);
                const [n]=matches;
                check('direct read',e.request.method==='GET' && n.redirectResponse===undefined);
                check('initiator type',n.initiator.type==='script');check('committed loader',n.loaderId===original.loader);
                check('document URL',n.documentURL===homeURL);
                check('fresh location',committed===original && view===location && p.view===view);
                check('no early forward',hits.length===i && hits.every((h,j)=>h===plans[j].label));
                observed.push(n.type);
                await cdp.send('Fetch.continueRequest',{requestId:e.requestId});
            } catch {refusal=true;await refuse(e.requestId);}
        }
        cdp.on('Network.requestWillBeSent',e=>{if(plans.some(p=>p.path===e.request.url)) {network.push(e);void consider();}});
        cdp.on('Fetch.requestPaused',e=>{
            if(refusal||paused.length>=plans.length){refusal=true;void refuse(e.requestId);return;}
            paused.push({event:e,committed,view});void consider();
        });
        await cdp.send('Fetch.enable',{patterns:[{urlPattern:'http://127.0.0.1:*/fixture-*',requestStage:'Request'}]});
        step='XHR';
        const xhr=await page.evaluate(url=>new Promise((ok,no)=>{
            const r=new XMLHttpRequest();r.open('GET',url);r.timeout=5000;
            r.onload=()=>r.status===200?ok(r.responseText):no(Error());r.onerror=r.ontimeout=()=>no(Error());r.send();
        }),plans[0].path);
        step='Fetch';
        const fetched=await page.evaluate(async url=>{
            const r=await fetch(url,{redirect:'error',credentials:'omit',signal:AbortSignal.timeout(5000)});
            if(!r.ok)throw Error();return r.text();
        },plans[1].path);
        assert.deepEqual([xhr,fetched],plans.map(p=>p.value));
        assert.equal(refusal,false);assert.deepEqual(observed,['XHR','Fetch']);assert.deepEqual(hits,plans.map(p=>p.label));
        console.log('PASS: synthetic XHR and Fetch pair to the committed URL/loader before forwarding; Fetch pauses label both XHR');
    }finally{if(browser)await browser.close();await Promise.all([home,other].map(close));}
})().catch(()=>{console.error(`Synthetic subresource provenance refused (${step}: ${failedCheck}); no compatibility claim.`);process.exitCode=1;});
