'use strict';
// Check the browser's MAS sign-in without retaining the upstream code or state.
const assert=require('node:assert/strict');
const {issuer,origin}=require('../../journey_core/routes.cjs');
const realm='/realms/p0v3';
const mas=origin('matrix-auth'),callback='/upstream/callback/01HFVBY12TMNTYTBV8W921M5FA';

function witness(){
  let page,state,returned=false,invalid=false;
  function one(q,key){
    const values=q.getAll(key);
    return values.length===1?values[0]:null;
  }
  function observe(r){
    const u=new URL(r.url()),q=u.searchParams;
    const start=u.origin===issuer&&u.pathname===realm+'/protocol/openid-connect/auth';
    if(!start&&!(u.origin===mas&&u.pathname===callback))return;
    const next=one(q,'state');
    if(!r.isNavigationRequest()||r.frame()!==page.mainFrame()||r.method()!=='GET'||u.username||u.password||u.hash||
       !next||next.length>1024||!/^\S+$/.test(next))invalid=true;
    if(start){
      if(state||returned||one(q,'client_id')!=='matrix-mas'||one(q,'redirect_uri')!==mas+callback||
         one(q,'response_type')!=='code'||one(q,'code_challenge_method')!=='S256'||
         !/^[A-Za-z0-9_-]{43}$/.test(one(q,'code_challenge')||''))invalid=true;
      state=next;
    }else{
      if(!state||returned||state!==next||!/^\S{1,2048}$/.test(one(q,'code')||'')||q.has('error'))invalid=true;
      returned=true;
    }
  }
  return {
    observe(p){assert(!page);page=p;p.on('request',observe);},
    check(){
      page.off('request',observe);
      const ok=state&&returned&&!invalid;
      state=null;invalid=true;
      assert(ok,'unconfirmed MAS S256 return');
    },
  };
}

module.exports={witness};
