'use strict';
// Private diagnostic transport: no cookies, redirects, retry, proxy or application session.
const assert=require('node:assert/strict');
const https=require('node:https');
const path=require('node:path');
const fs=require('node:fs');
module.exports=function request(origin,method,resource,fields,expected=200){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');
  const target=new URL(resource,origin);
  const social=origin==='https://social.p0.home.arpa';
  const searchIssuer=origin==='https://auth.p0.home.arpa';
  const headers={Host:target.host,Accept:'application/json'};
  let body;
  const tasks=origin==='https://donetick-native.p0.home.arpa';
  if(tasks){
    assert.equal(method,'POST');assert(!target.search);
    assert(['/api/v1/auth/login','/api/v1/auth/logout','/api/v1/auth/refresh'].includes(target.pathname));
    assert.equal(expected,target.pathname.endsWith('/refresh')?401:200);
    body=JSON.stringify(fields);
    headers['Content-Type']='application/json';headers['Content-Length']=Buffer.byteLength(body);
  }else if(social||searchIssuer){
    const routes=searchIssuer?['/realms/p0v3/protocol/openid-connect/token']:['/api/v1/apps','/oauth/token','/oauth/revoke'];
    assert(method==='POST'&&routes.includes(target.pathname)&&!target.search);
    if(searchIssuer)assert(fields.client_id==='p0-search-native'&&fields.grant_type==='authorization_code');
    body=new URLSearchParams(fields).toString();
    headers['Content-Type']='application/x-www-form-urlencoded';headers['Content-Length']=Buffer.byteLength(body);
  }else{
    assert.equal(origin,'https://files.p0.home.arpa');assert.equal(fields,undefined);
  }
  if(!tasks)assert.equal(expected,200);
  assert(target.origin===origin&&target.protocol==='https:'&&!target.username&&!target.password&&!target.hash);
  return new Promise((resolve,reject)=>{
    const req=https.request({hostname:'127.0.0.1',port:Number(process.env.PW_WEB_PORT),servername:target.hostname,
      ca:fs.readFileSync(path.join(process.env.PW_SITE,searchIssuer?'identity-ca.pem':(social||tasks)?'edge-ca.pem':'seafile-ca.pem')),path:target.pathname+target.search,
      headers,method,agent:false},res=>{
      let raw='';res.setEncoding('utf8');res.on('data',s=>{raw+=s;if(raw.length>16384)res.destroy();});
      res.on('error',reject);res.on('end',()=>{
        if(res.statusCode!==expected){console.error('Client authorization status',res.statusCode);reject(Error('refused'));return;}
        try{resolve(JSON.parse(raw));}catch{reject(Error('invalid response'));}
      });
    });
    req.on('error',reject);req.setTimeout(15000,()=>req.destroy());req.end(body);
  });
};
