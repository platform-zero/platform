#!/usr/bin/env node
'use strict';
// Patch ONLY a disposable source copy. Commissioning calls terminate at in-memory DTOs.
const {test,after,before}=require('node:test'),A=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),p=require('node:path');
const {execFileSync}=require('node:child_process'),C=require('./guest_grafana_contract.cjs');
const repo=p.resolve(__dirname,'../..'),base='compiler/compat/kotlin/net/datamancy/platform/GuestIngressInputs.kt';
let tmp,commission;
before(()=>{tmp=fs.mkdtempSync(p.join(os.tmpdir(),'gf-roster-'));fs.mkdirSync(p.dirname(p.join(tmp,base)),{recursive:true});fs.copyFileSync(p.join(repo,base),p.join(tmp,base));
  execFileSync('git',['apply','--whitespace=error',p.join(repo,'qualification/coordination/browser-audit/proposals/grafana-fresh-roster.patch')],{cwd:tmp});
  for(const f of ['guest_multi_origin','guest_grafana_contract','guest_grafana_phase'])fs.symlinkSync(p.join(__dirname,f+'.cjs'),p.join(tmp,'qualification/runners',f+'.cjs'));
  ({commission}=require(p.join(tmp,'qualification/runners/guest_grafana_commission.cjs')));});
after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
function inputs(){const people={},passwords={};for(const [i,r] of C.roles.entries()){passwords[r]=String(i).repeat(64);
 people[r]={login:'metric'+r,email:'metric'+r+'@p0.home.arpa',subject:'12345678-aaaa-4bcd-bcde-12345678900'+i,nativePasswordSha256:C.sha(passwords[r])};}
 const freshIntent={phase:'install',choice:'fresh-private-grafana-roster-v1',site:'12345678-abcd-4cde-b123-123456789123',
  case:'grafana--workflow--web--browser',policySha256:'a'.repeat(64),bundleSha256:'b'.repeat(64),peopleSha256:C.pin(people)};
 return {phase:'install',choice:freshIntent.choice,site:freshIntent.site,freshIntent,freshIntentSha256:C.pin(freshIntent),people,
  journalRoot:fs.mkdtempSync(p.join(tmp,'case-')),nativePassword:async r=>passwords[r]};}
function stub(i,{extra=false,lose=false}={}){const admin={login:'p0v3_private_operator',id:1,orgId:1,isGrafanaAdmin:true};
 const users=[{login:admin.login,userId:1,role:'Admin'}],writes=[];if(extra)users.push({userId:2,role:'Viewer'});
 return {writes,request:async(m,path,body)=>{if(m==='GET' && path==='/api/org/users')return {status:200,data:users};
  if(m==='GET' && path==='/api/user')return {status:200,data:admin};writes.push([m,path]);
  if(m==='POST' && path==='/api/admin/users'){const r=body.login===i.people.maintainer.login?'maintainer':'viewer';
   A.ok(fs.existsSync(p.join(i.journalRoot,'grafana-create-'+r+'.intent')));A.deepEqual(Object.keys(body).sort(),['email','login','name','password']);
   if(lose)throw Error('uncertain');const id=users.length+1;users.push({login:body.login,email:body.email,userId:id,role:'Viewer'});return {status:201,data:{id}};}
  A.equal(m,'PATCH');A.equal(path,'/api/org/users/2');A.deepEqual(body,{role:'Editor'});A.ok(fs.existsSync(p.join(i.journalRoot,'grafana-assign-editor.intent')));
  users[1].role='Editor';return {status:200,data:{}};}};}
test('fresh opt-in only: both native IDs read back; only fresh maintainer changes Viewer to Editor',async()=>{
 const i=inputs(),s=stub(i),actors=await commission({...i,request:s.request});A.ok(C.hex(C.binding(i.site,actors)));
 A.equal(actors.maintainer.nativeId,2);A.equal(actors.viewer.nativeId,3);A.deepEqual(s.writes,[['POST','/api/admin/users'],['PATCH','/api/org/users/2'],['POST','/api/admin/users']]);});
test('non-opt-in, recovery, existing membership and lost ACK cannot authorize enrollment or replay',async()=>{
 for(const opts of [{choice:'none'},{phase:'restore'},{phase:'reboot'},{freshIntentSha256:'f'.repeat(64)},{site:'12345678-abcd-4cde-b123-123456789999'}]){const i=inputs();let touched=false;
  await A.rejects(commission({...i,...opts,request:()=>{touched=true;}}));A.equal(touched,false);A.deepEqual(fs.readdirSync(i.journalRoot),[]);}
 const i=inputs(),e=stub(i,{extra:true});await A.rejects(commission({...i,request:e.request}));A.deepEqual(e.writes,[]);
 const s=stub(i,{lose:true});await A.rejects(commission({...i,request:s.request}));await A.rejects(commission({...i,request:s.request}));A.equal(s.writes.length,1);});
