'use strict';
// Exercise the actual lane-local CDP gate against a synthetic HTTPS server, in
// the loopback-only harness. The tiny policy here is not the app/issuer guard.
const assert=require('node:assert/strict'),https=require('node:https');
const {tlsFixture,verifyFixture}=require('./loopback-fixture-tls.cjs');
const {launch}=require('../runners/guest_multi_origin.cjs');
const {readerContext}=require('../runners/guest_ntfy_context.cjs');
const {HOME,POLL,SCRIPT}=require('../runners/guest_ntfy_edge.cjs');
const origin=new URL(HOME).origin,host=new URL(HOME).hostname;
const deny=process.argv[4]==='ntfy-reader-deny';
const script=deny?origin+'/fixture-other.js':SCRIPT;
const scriptPath=new URL(script).pathname,pollPath=POLL.slice(origin.length);
const synthetic='Bearer loopback-fixture-only';
let stage='fixture startup';

(async()=>{
    const tls=tlsFixture(host);let browser,arrivals=0,checked=0,clicked=false;
    const server=https.createServer(tls,(req,res)=>{
        if(req.url===pollPath)arrivals++;
        if(req.method!=='GET'||req.headers.host!==host||req.socket.servername!==host){res.writeHead(403).end();return;}
        if(req.url===pollPath){
            if(req.headers.authorization!==synthetic || req.headers.referer){res.writeHead(403).end();return;}
            res.writeHead(200,{'Content-Type':'text/plain','Cache-Control':'no-store'}).end('fixture body');return;
        }
        if(req.url==='/'){
            res.writeHead(200,{'Content-Type':'text/html','Cache-Control':'no-store','Referrer-Policy':'no-referrer'}).end(
                `<button>Read fixture</button><output></output><script defer src="${scriptPath}"></script>`);return;
        }
        if(req.url===scriptPath){
            res.writeHead(200,{'Content-Type':'text/javascript','Cache-Control':'no-store'}).end(`
                document.querySelector('button').onclick=async()=>{
                    const out=document.querySelector('output');
                    try {
                        const r=await fetch(${JSON.stringify(pollPath)},{headers:{Authorization:${JSON.stringify(synthetic)}},
                            cache:'no-store',credentials:'same-origin',redirect:'error',signal:AbortSignal.timeout(7000)});
                        out.textContent=r.ok?await r.text():'unexpected response';
                    } catch(error) {out.textContent=error.name;}
                };`);return;
        }
        res.writeHead(req.url==='/favicon.ico'?204:404).end();
    });
    try {
        await new Promise((ok,no)=>server.once('error',no).listen(443,'127.0.0.1',ok));
        await verifyFixture(host,443,tls);
        browser=await launch(process.argv[2],process.argv[3],[origin]);
        const policy={policy(u,method,type,main,headers,body,redirect){
            if(!main||method!=='GET'||body!=null||redirect)return false;
            const auth=Object.entries(headers).filter(([k])=>k.toLowerCase()==='authorization');
            if(u.href===POLL){
                checked++;
                return type==='Fetch'&&checked===1&&auth.length===1&&auth[0][1]===synthetic;
            }
            return auth.length===0&&[HOME,script,origin+'/favicon.ico'].includes(u.href);
        }};
        const run=()=>readerContext(browser,policy,async(page,clean,watchPoll)=>{
            stage='document load';
            assert.equal((await page.goto(HOME,{waitUntil:'load',timeout:8000})).status(),200);
            clean();stage='committed reader';
            const proved=await watchPoll();
            stage='submit';await page.getByRole('button',{name:'Read fixture',exact:true}).click({timeout:8000});clicked=true;
            stage='observed outcome';const output=await page.waitForFunction(()=>document.querySelector('output').textContent||false,null,{timeout:8000});
            const result=await output.jsonValue();
            if(result!== (deny?'TypeError':'fixture body')) {
                stage=result==='TypeError'?'network error':result==='TimeoutError'?'request timeout':'unexpected fixture reply';
                throw Error('fixture outcome refused');
            }
            stage='proof';proved();clean();
        });
        if(deny)await assert.rejects(run(),{message:'script-initiator'});else await run();
        assert.equal(clicked,true);assert.equal(checked,deny?0:1);assert.equal(arrivals,deny?0:1);
        console.log(deny?'PASS: actual reader context refused a foreign script before policy or endpoint receipt':
            'PASS: actual reader context matched the initiating script and forwarded one unchanged synthetic request');
    }finally{if(browser)await browser.close();await new Promise(ok=>server.close(()=>ok()));}
})().catch(()=>{console.error(`Synthetic ntfy reader-context control refused (${stage}); no compatibility claim.`);process.exitCode=1;});
