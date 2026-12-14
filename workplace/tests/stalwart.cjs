'use strict';
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const {launch}=require('../../qualification/journey_core/browser.cjs');
const {origin,login,download}=require('../../qualification/journeys/sogo/mail-ui.cjs');
const {openMessage}=require('../../qualification/journeys/mailserver/web.cjs');
let stage='admission';
async function main(){
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');
  assert.equal(process.env.PW_SOGO_DELIVERY,'sso');
  const [control,receipt,extra]=fs.readFileSync(path.join(process.env.PW_SITE,'envelope-result'),'utf8').split('\n');
  assert.equal(extra,'');assert.match(control,/^local=250 relay=5\d\d$/);
  const {tag,messageId,accepted,unseen,otherAbsent}=JSON.parse(receipt);
  assert(unseen===true&&otherAbsent===true);console.log('IMAPS receipt verified, still unread, unrelated inbox excluded');
  assert(accepted===true);assert.match(tag,/^[a-f0-9]{16}$/);assert.match(messageId,/^<[\d.]+@p0\.home\.arpa>$/);
  const b=await launch(origin);
  try{
    stage='recipient SSO';const bob=await login(b,'reader');
    stage='private inbox';const url=await openMessage(bob,'bob','Inbox','Research handoff '+tag);
    await require('../../qualification/journey_core/review.cjs')(bob,origin);
    stage='independent MIME readback';const file=await download(bob,'Download message');
    execFileSync('python3',['-IB','-c',`from email import policy
from email.parser import BytesParser
import sys
with open(sys.argv[1],'rb') as f: m=BytesParser(policy=policy.default).parse(f)
assert not m.defects and m['Message-ID']==sys.argv[2]
assert m['Subject']=='Research handoff '+sys.argv[3]
assert str(m['From'])=='alice@p0.home.arpa' and str(m['To'])=='bob@p0.home.arpa'
assert m.get_body(('plain',)).get_content().strip()=='Meeting confirmed '+sys.argv[3]`,file,messageId,tag],{stdio:'ignore'});
    stage='other mailbox denied';const outside=await login(b,'outsider');
    const status=await outside.evaluate(async url=>(await fetch(url,{cache:'no-store',redirect:'error'})).status,url);
    assert.equal(status,403);
    console.log(JSON.stringify({journey:'stalwart.native-local',verifiedDelivery:true,otherMailbox:403,externalRelay:false}));
  }finally{await b.close();}
}
main().catch(e=>{console.error('Stalwart native failed:',stage,e.name,String(e.stack).match(/stalwart\.cjs:\d+/)?.[0]);process.exitCode=1;});
