'use strict';
// Only reviewed fixture profiles, never an arbitrary URL from a client or a redirect.
const assert=require('node:assert/strict');
const sites=require('./sites.json');
const endpoints=require('./endpoints.json');
function routesFor(name){
  assert(Object.hasOwn(sites,name),'unknown site profile');
  const {nativeZone}=sites[name];
  const hosts=Object.create(null);
  for(const [zone,labels] of Object.entries(endpoints)){
    const suffix=sites[name][zone];
    assert(typeof suffix==='string'&&/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(suffix));
    for(const label of labels){
      assert(/^[a-z][a-z0-9-]*$/.test(label)&&!Object.hasOwn(hosts,label));
      hosts[label]=`${label}.${suffix}`;
    }
  }
  function host(label){assert(Object.hasOwn(hosts,label),'unknown endpoint');return hosts[label];}
  const origin=label=>'https://'+host(label);
  const mode={files:'FILES',wiki:'WIKI',jellyfin:'JELLYFIN',groupware:'SOGO',social:'SOCIAL',planka:'BOARD',forgejo:'FORGEJO'};
  function hostsFor(url,office=false,env=process.env){
    const label=Object.keys(hosts).find(h=>url===origin(h));
    assert(label&&!['auth','keycloak-auth','matrix','matrix-auth','matrix-rtc','office','firefly-importer','files-native','ntfy-native'].includes(label),'unexpected browser entry');
    if(office){assert.equal(label,'files');return [...hostsFor(url,false,env),host('office')];}
    if(label==='alerts')return ['alerts','auth','keycloak-auth'].map(l=>`${l}.${nativeZone}`);
    if(label.endsWith('-native'))return [host(label)];
    if(Object.hasOwn(mode,label)){
      const value=env['PW_'+mode[label]+'_MODE'];
      if(value==='direct'||(!['files','wiki'].includes(label)&&value!=='sso'))return [host(label)];
      if(label!=='wiki'&&value==='sso')return [host(label),host('auth')];
    }
    const extra={chat:['matrix','matrix-auth'],firefly:['firefly-importer']};
    return [label,...(extra[label]||[]),'auth','keycloak-auth'].map(host);
  }
  return Object.freeze({origin,host,hostsFor,chat:origin('chat'),home:origin('home'),files:origin('files'),issuer:origin('auth'),gateway:origin('keycloak-auth'),ntfy:origin('ntfy')});
}
module.exports=Object.freeze({...routesFor(process.env.PW_JOURNEY_SITE??'disposable'),routesFor});
