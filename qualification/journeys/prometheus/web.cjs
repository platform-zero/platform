'use strict';
const {launch}=require('../../journey_core/browser.cjs'),{login,deniedNavigation}=require('../../journey_core/gateway.cjs');
const {expression,labels,readWindow}=require('./readback.cjs');
const {origin:route}=require('../../journey_core/routes.cjs');
let stage='start';
async function prepareReadback(b,origin,mark=()=>{}){
  stage='operator sign-in';mark('query-operator');const page=await login(b,origin+'/query','owner');
  stage='original table';mark('query-window');const end=Math.floor(Date.now()/1000)-1,first=await readWindow(page,origin,end);
  return {page,end,first};
}
async function run(){const origin=route('prometheus'),b=await launch(origin);try{
  const {page:p,end,first}=await prepareReadback(b,origin);
  stage='new query page';const repeat=await p.context().newPage();await repeat.goto(origin+'/query');await readWindow(repeat,origin,end,first);
  await require('../../journey_core/review.cjs')(repeat,origin);
  stage='excluded operator';const outsider=await login(b,origin+'/query','outsider',true);
  await deniedNavigation(outsider,origin+'/api/v1/query?'+new URLSearchParams({query:expression(end)}));
  console.log(JSON.stringify({journey:'prometheus-historical-table',labels,rangeEnd:end,samples:first.length,reopened:first.at(-1),excluded:403}));
}finally{await b.close();}}
module.exports={prepareReadback};
if(require.main===module)run().catch(e=>{console.error('Prometheus failed:',stage,e.name,String(e.stack).match(/(?:web|gateway|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
