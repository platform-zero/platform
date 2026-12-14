'use strict';
const {createPublicKey,verify}=require('node:crypto');
const c=require('./contract.cjs');
const {need,decision,machine,control,jwt,oidc,role}=c;
const {cas}=require('./exercise.cjs');

function verifyAccess(raw,keys,issuer,client,now) {
  const parts=raw.split('.');
  need(parts.length===3 && parts.every(x=>/^[A-Za-z0-9_-]+$/.test(x)));
  const json=x=>JSON.parse(Buffer.from(x,'base64url'));
  const h=json(parts[0]); need(h.alg==='RS256' && h.kid && !h.crit);
  const matches=keys.filter(k=>k.kid===h.kid && k.use==='sig' && k.alg==='RS256' && k.kty==='RSA');
  need(matches.length===1);
  const key=createPublicKey({key:matches[0],format:'jwk'});
  need(key.asymmetricKeyDetails.modulusLength>=2048 && verify('RSA-SHA256',Buffer.from(parts.slice(0,2).join('.')),key,Buffer.from(parts[2],'base64url')));
  const p=json(parts[1]);
  need(p.iss===issuer && p.typ==='Bearer' && p.azp===client && c.uuid(p.sub));
  need(p.aud===client || c.equal(p.aud,[client]));
  need(Number.isSafeInteger(p.iat)&&Number.isSafeInteger(p.exp)&&p.iat<=now&&now<p.exp&&p.exp-p.iat<=120);
  need(p.nbf===undefined || (Number.isSafeInteger(p.nbf)&&p.nbf<=now));
  return p.sub;
}
async function agent(api,f,secrets) {
  const keys=decision(await api.idp('GET','certs'),200).keys;
  async function exchange(client) {
    const body=new URLSearchParams({grant_type:'client_credentials',client_id:client,client_secret:secrets[client]});
    const reply=decision(await api.idp('POST','token',body),200);
    need(reply.token_type==='Bearer'&&!reply.refresh_token);
    const token=reply.access_token;
    return {token,sub:verifyAccess(token,keys,f.issuer,client,Math.floor(Date.now()/1000))};
  }
  const login=(mount,token)=>api.public('POST',`auth/${mount}/login`,{role,jwt:token});
  const wrong=await exchange(control);
  need(!Object.values(f.actors).some(a=>a.sub===wrong.sub));
  const refused=decision(await login(jwt,wrong.token),400);
  need(!refused.auth && refused.errors.length===1 && /^error validating (token|claims):/.test(refused.errors[0]));
  const valid=await exchange(machine);
  need(valid.sub===f.actors.agent.sub);
  decision(await login(oidc,valid.token),400,'role with oidc role_type is not allowed');
  const auth=decision(await login(jwt,valid.token),200).auth;
  c.exact(auth,{entity_id:f.actors.agent.id,token_policies:[c.session]});
  const token=auth.client_token,call=api.session(token),data=c.paths(f.record).data;
  return {token,call,
    async save(n,v) {need(decision(await call('POST',data,cas(n,v)),200).data.version===n+1);},
    async reveal(n,v) {c.value(decision(await call('GET',data+'?version='+n),200).data,n,v);},
    async reject(body,error) {decision(await call('POST',data,body),400,error);},
    async logout() {decision(await call('POST',c.revoke,{}),204);}
  };
}
module.exports={agent,verifyAccess};
