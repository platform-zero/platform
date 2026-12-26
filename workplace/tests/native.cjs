'use strict';
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const path=require('node:path');
const {origin}=require('../../qualification/journey_core/browser.cjs');

// No inherited browser session, no grant on the command line, no diagnostic dump on failure.
module.exports=(service,{witness=false}={})=>async (token,...args)=>{
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');
  const payload=typeof args.at(-1)==='object'?args.pop():undefined;
  const lane=!witness && process.env.P0_NATIVE_LANE_FD;
  // Only the attached Matrix lane has a parent owning each native operation.
  // An inherited fd by itself is not proof of a running supervisor.
  const timeout=lane&&service==='matrix'
    ?require('../../qualification/journey_core/progress.cjs').limit(200000)
    :['jupyterhub','matrix'].includes(service)?200000:45000;
  const child=spawn(!lane && ['sogo','jupyterhub','jellyfin','wikijs'].includes(service)?process.env.P0_NATIVE_PYTHON:'/usr/bin/python3',['-IB',path.join(__dirname,'native.py'),lane?'--lane-client':'--client',service,...args],{
    stdio:['pipe','pipe','ignore','pipe',...(lane?[Number(lane)]:[])],timeout});
  const bytes=[];
  child.stdout.on('data',b=>bytes.push(b));
  const result=new Promise((resolve,reject)=>{
    child.on('error',reject);
    child.stdio[3].on('error',reject);
    child.stdin.on('error',reject);
    child.on('close',status=>{
      try {
        const data=JSON.parse(Buffer.concat(bytes).toString());
        assert.equal(status,data.error?1:0);
        resolve(data);
      }catch{reject(Error('native CLI failed'));}
    });
  });
  child.stdin.end(payload===undefined?undefined:JSON.stringify(payload));
  const label={seafile:'files',homeassistant:'home',jupyterhub:'notebooks',sogo:'groupware',mastodon:'social',wikijs:'wiki',searxng:'websearch','firefly-iii':'firefly',donetick:'donetick-native'}[service]??service;
  const grant={service,origin:origin(label),token};
  if(service==='forgejo'&&args[0]==='head'){
    grant.username=token.username;
    grant.token=token.token;
  }
  if(service==='wikijs'&&typeof token==='object'){
    grant.publishSite=token.publishSite;
    grant.token=token.token;
  }
  if(service==='matrix') Object.assign(grant,token);
  if(service==='jellyfin'){
    grant.device=token.device;
    grant.token=token.token;
  }
  if(service==='donetick')grant.auth='session';
  if(service==='sogo'){
    grant.username=token.user;
    grant.token=token.password;
  }
  if(service==='jupyterhub')grant.username=require('../../qualification/journeys/jupyterhub/web.cjs').roles['member-a'];
  if(service==='homeassistant')grant.helpers=['input_boolean.hall_switch'];
  child.stdio[3].end(JSON.stringify(grant));
  return result;
};
