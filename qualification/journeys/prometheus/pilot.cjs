'use strict';
const {readWindow,expression}=require('./readback.cjs');
module.exports=Object.freeze({
  ...require('../../journey_core/repeat.cjs').definition(__dirname),
  validate({end,first}){
    expression(end);
    if(!Array.isArray(first)||!first.length||!first.every(pair=>Array.isArray(pair)&&pair.length===2&&
      Number.isFinite(pair[0])&&pair[0]>end-60&&pair[0]<=end&&typeof pair[1]==='string'&&
      pair[1].trim()&&Number.isFinite(+pair[1])&&+pair[1]>=0))throw Error('missing sample witness');
    return {end,first};
  },
  prepare:(browser,plan,mark)=>require('./web.cjs').prepareReadback(browser,plan.origin,mark),
  async observe(page,plan,{end,first},mark){
    mark('query-page');await page.goto(plan.origin+'/query');
    mark('query-window');await readWindow(page,plan.origin,end,first);
  },
  allow({end},method,u,body){
    if(u.pathname==='/api/v1/query'){
      if(method!=='GET'&&method!=='POST')return false;
      if(method==='POST'&&u.searchParams.has('query'))return false;
      const params=method==='GET'?u.searchParams:new URLSearchParams(body);
      return params.getAll('query').length===1&&params.get('query')===expression(end);
    }
    if(method!=='GET'&&method!=='HEAD')return false;
    return u.pathname==='/query'||u.pathname==='/api/v1/status/buildinfo'||u.pathname==='/api/v1/status/flags'||
      /^\/(?:assets|static)\//.test(u.pathname)||u.pathname==='/favicon.ico';
  },
});
