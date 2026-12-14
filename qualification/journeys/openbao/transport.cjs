'use strict';
const https=require('node:https');
const tls=require('node:tls');
const dns=require('node:dns').promises;
const c=require('./contract.cjs');
const {need,origin,decision}=c;

// Always TCP loopback at the original TLS authority. A private owner namespace
// supplies the forwards and browser trust. No proxies, redirects or retries.
function endpoint(origin,ca,leaf) {
  const target=new URL(origin);
  return (method,path,body,token)=>new Promise((resolve,reject)=>{
    need(path.startsWith('/') && !path.includes('..') && !path.includes('//'));
    const form=body instanceof URLSearchParams;
    const bytes=body===undefined?null:Buffer.from(form?body.toString():JSON.stringify(body));
    const headers={Host:target.host,Accept:'application/json',Connection:'close'};
    if(token) headers['X-Vault-Token']=token;
    if(bytes) {
      headers['Content-Type']=form?'application/x-www-form-urlencoded':'application/json';
      headers['Content-Length']=bytes.length;
    }
    const req=https.request({hostname:'127.0.0.1',servername:target.hostname,port:target.port||443,
      path,method,headers,agent:false,ca,rejectUnauthorized:true,minVersion:'TLSv1.2',
      checkServerIdentity:(name,cert)=>tls.checkServerIdentity(target.hostname,cert) ||
        (c.digest(cert.raw)===leaf?undefined:Error('unpinned peer'))},res=>{
      const parts=[];let n=0;
      res.on('error',reject);
      res.on('data',buf=>{n+=buf.length;if(n>1024*1024) res.destroy(Error('oversize'));else parts.push(buf);});
      res.on('end',()=>{
        try {
          need(res.complete && (res.statusCode<300 || res.statusCode>=400));
          const raw=Buffer.concat(parts);
          const body=raw.length?JSON.parse(raw):{};
          resolve({status:res.statusCode,body});
        } catch(e) {reject(e);}
      });
    });
    req.on('error',reject);
    req.setTimeout(15000,()=>req.destroy(Error('transport timeout')));
    req.end(bytes);
  });
}
function transport(f,trust) {
  const bao=endpoint(origin,trust.baoCa,trust.baoLeaf);
  const issuer=endpoint(new URL(f.issuer).origin,trust.issuerCa,trust.issuerLeaf);
  const session=token=>{
    need(typeof token==='string'&&/^[a-zA-Z0-9._-]{12,8192}$/.test(token));
    return (method,path,body)=>bao(method,'/v1/'+path,body,token);
  };
  const publicCall=(method,path,body)=>bao(method,'/v1/'+path,body);
  async function preflight() {
    const health=decision(await publicCall('GET','sys/health'),200);
    c.exact(health,{initialized:true,sealed:false,standby:false,cluster_id:f.cluster,version:'2.7.3'});
    const discovery=decision(await issuer('GET',c.realm+'/.well-known/openid-configuration'),200);
    const protocol=f.issuer+'/protocol/openid-connect/';
    c.exact(discovery,{issuer:f.issuer,authorization_endpoint:protocol+'auth',token_endpoint:protocol+'token',
      jwks_uri:protocol+'certs',end_session_endpoint:protocol+'logout'});
    need(discovery.code_challenge_methods_supported.includes('S256'));
    if(f.case==='cli') {
      const entries=await dns.lookup('bao',{all:true});
      need(entries.length && entries.every(e=>e.address==='127.0.0.1'));
    }
  }
  const authUrl=async redirect_uri=>decision(await publicCall('POST',`auth/${c.oidc}/oidc/auth_url`,
    {role:c.role,redirect_uri}),200).data.auth_url;
  const idp=(method,part,body)=>issuer(method,c.realm+'/protocol/openid-connect/'+part,body);
  return {preflight,session,public:publicCall,authUrl,idp};
}
module.exports={transport,endpoint};
