'use strict';
const fs=require('node:fs'),path=require('node:path');
const {launch,credential,origin:route}=require('../../journey_core/browser.cjs'),{login}=require('../../journey_core/gateway.cjs');
const {transfer,gatewayOnly}=require('./web.cjs');
const origin=route('qbittorrent');let stage='start';
async function run(){const b=await launch(origin);try{
 const s=JSON.parse(fs.readFileSync(path.join(process.env.PW_SITE,'qbt-source')));s.torrent=Buffer.from(s.torrent,'base64');
 const enrolled={};stage='operator gateway';const owner=await login(b,origin,'owner',false,enrolled);
 stage='WebUI transfer';await transfer(owner,s,credential('owner','native'),name=>{stage=name;});await owner.context().close();
 stage='fresh gateway session';const separate=await login(b,origin,'owner',false,enrolled);
 stage='gateway-only denial';await gatewayOnly(separate,s.infoHash);
 }finally{await b.close();}}
run().catch(e=>{console.error('qBittorrent browser failed:',stage,e.name,String(e.stack).match(/(?:web|gateway|browser|client)\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
