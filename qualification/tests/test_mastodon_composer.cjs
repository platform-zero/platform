'use strict';
// No Playwright import, browser, network or product. Exercise the actual pre-wire
// policy, private no-clobber journal and stock composer event/ACK sequence.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {origin,people,custody,gate,message,statusRecord,sameRecord} = require('../runners/guest_mastodon_contract.cjs');
const {compose,readView,mastodonPhase} = require('../runners/guest_mastodon_phase.cjs');
const label = 'Harbor tide reading '+'a'.repeat(24), mediaId='123', statusId='456';
const s = {id:statusId,url:`${origin}/@labowner/${statusId}`,visibility:'direct',content:`<p>@socialrecipient ${label}</p>`,
  account:{id:'11',acct:people.poster,bot:false},mentions:[{id:'22',acct:people.recipient}],media_attachments:[{
    id:mediaId,type:'image',url:origin+'/system/media_attachments/files/123/original/tide.png',preview_url:origin+'/system/media_attachments/files/123/small/tide.png'}]};
const wire = {visibility:'direct',status:message(label),media_ids:[mediaId]};
function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(),'mastodon-control-')), store = custody(root);
  t.after(()=>{store.close(); fs.rmSync(root,{recursive:true});}); return {root,store};
}
test('the real composer arms both exclusive intents before their respective UI actions; lost ACK never resubmits',async t=>{
  for (const lost of [false,true]) {
    const {root,store} = fixture(t), g=gate('install','poster',store), observed=[]; let resolve, reject, predicate;
    const emit = (p,body,reply) => {
      const action = p === '/api/v2/media'?'upload':'publish';
      assert(fs.existsSync(`${root}/install-poster-${action}.intent`));
      assert.equal(g.policy(new URL(origin+p),'POST','XHR',true,body),true);
      const r = {url:()=>origin+p,status:()=>200,request:()=>({method:()=>'POST'}),json:()=>reply};
      assert(predicate(r)); observed.push(action);
      if (lost && action === 'publish') reject(Error('ack lost')); else resolve(r);
    };
    const input={count:async()=>1, setInputFiles:async data=>{assert.equal(data.name,'tide.png');assert.equal(data.buffer.subarray(1,4).toString(),'PNG');emit('/api/v2/media',null,{id:mediaId});}};
    const button={click:async()=>emit('/api/v1/statuses',JSON.stringify(wire),s)};
    const form={count:async()=>1,waitFor:async()=>{},getByRole:(role,o)=>{assert.equal(role,'button');assert(o.name.test('Publish'));return button;},
      locator:sel=>({'textarea:visible':{fill:async text=>assert.equal(text,message(label))},'.privacy-dropdown button:visible':{click:async()=>observed.push('audience')},'input[type=file]':input})[sel]};
    const page={locator:sel=>sel.startsWith('.compose-form')?form:{filter:o=>{assert(o.hasText.test('Specific people'));return {click:async()=>observed.push('direct')};}},
      waitForResponse:pred=>{predicate=pred;return new Promise((ok,no)=>{resolve=ok;reject=no;});}};
    if (lost) await assert.rejects(compose(page,'11',label,g),/ack lost/);
    else assert.deepEqual(await compose(page,'11',label,g),statusRecord(s,label));
    assert.deepEqual(observed,['audience','direct','upload','publish']);
    assert.equal(g.policy(new URL(origin+'/api/v1/statuses'),'POST','XHR',true,JSON.stringify(wire)),false);
    assert.throws(()=>gate('install','poster',store).arm('publish',{label,mediaId}),{code:'EEXIST'});
  }
});
test('reject wide visibility, wrong mentions, attachments and retries before POST',t=>{
  for (const change of [{visibility:'private'},{visibility:'public'},{status:wire.status+' @socialoutsider'},
      {media_ids:['777']},{scheduled_at:'tomorrow'},{poll:{}},{in_reply_to_id:'8'},{unknown:1}]) {
    const {store}=fixture(t),g=gate('install','poster',store); g.arm('publish',{label,mediaId});
    const post = body=>g.policy(new URL(origin+'/api/v1/statuses'),'POST','XHR',true,JSON.stringify(body));
    assert.equal(post({...wire,...change}),false); assert.equal(post(wire),false); assert.throws(()=>g.requireSent());
  }
});
test('no upload or publication by recipient, outsider, or on either recovery boot',t=>{
  const {store}=fixture(t);
  for(const phase of ['install','reboot','restore']) for (const role of Object.keys(people)) {
    if (phase==='install' && role==='poster') continue;
    const g=gate(phase,role,store);
    for(const action of ['upload','publish']) assert.throws(()=>g.arm(action,{label,mediaId}));
    g.arm('login'); assert(!g.policy(new URL(origin+'/api/v1/statuses'),'POST','XHR',true,JSON.stringify(wire)));
    assert(g.policy(new URL(origin+'/auth/sign_in'),'POST','Document',true)); g.requireSent();
    assert(!g.policy(new URL(origin+'/auth/sign_in'),'POST','Document',true));
    assert(!g.policy(new URL('https://other.p0.home.arpa/home'),'GET','Document',true));
  }
});
test('original native record detects different post, owner, visibility, mention and media',()=>{
  const r=statusRecord(s,label);
  for (const mutate of [o=>{o.id='457';o.url=origin+'/@labowner/457';},o=>o.account.id='33',o=>o.visibility='private',
      o=>o.account.bot=true,o=>o.mentions.push({id:'33',acct:people.outsider}),o=>o.mentions[0].id='44',o=>o.media_attachments[0].id='999',
      o=>o.media_attachments[0].url='https://other.p0.home.arpa/file']) {
    const next=structuredClone(s); mutate(next); assert.throws(()=>sameRecord(r,statusRecord(next,label)));
  }
});
// Synthetic page/document/response objects only. In particular these controls
// cannot tell us whether v4.7.4 really emits the assumed selectors and reads.
test('recipient needs the delivered conversation AND original detail; outsider needs a matching signed-in refusal without the attachment',async()=>{
  const orig={...statusRecord(s,label),outsiderId:'33',mediaSha256:'9'.repeat(64)};
  function page(role,options={}) {
    const visited=[]; let listener,url;
    const docState={meta:{me:options.anonymous?null:orig[role+'Id']},accounts:{[orig[role+'Id']]:{id:orig[role+'Id'],acct:people[role],bot:false}}};
    const visible={waitFor:async()=>{}};
    const content={...visible,innerText:async()=>message(label),locator:()=>visible};
    const detail={count:async()=>role==='outsider'?0:1,locator:sel=>sel.startsWith('.status__content')?content:
      {first:()=>({...visible,evaluate:async()=>true})}};
    return {visited,url:()=>url,on:(_,fn)=>{listener=fn;},removeListener:()=>{listener=null;},
      waitForResponse:async pred=>{const r={url:()=>origin+'/api/v1/conversations?limit=20',request:()=>({method:()=>'GET'}),
        status:()=>200,json:async()=>[{last_status:options.otherMessage?{...s,id:'457'}:s}]};assert(pred(r));return r;},getByText:re=>{assert(re.test('Not found'));return visible;},
      goto:async target=>{url=options.redirect?origin+'/auth/sign_in':target;visited.push(target);
        if(listener && !options.noRead) listener({request:()=>({method:()=>'GET'}),url:()=>origin+'/api/v1/statuses/'+statusId,
          status:()=>options.code??(role==='outsider'?404:200),json:async()=>s}); return {url:()=>url,status:()=>200};},
      locator:sel=>{if(sel==='script#initial-state') return {...visible,evaluate:fn=>fn({textContent:JSON.stringify(docState)})};
        if(sel==='.conversation:visible') return {filter:o=>{assert.equal(o.hasText,label);return {waitFor:async()=>assert(!options.noConversation)};}};
        if(sel==='.detailed-status')return detail;if(sel==='body')return {innerText:async()=>options.leakText?label:'Not found'};
        if(sel==='img,source,a[href]')return {evaluateAll:(fn,urls)=>fn(options.leakImage?[{src:orig.previewURL}]:[],urls)};
        assert.fail('unexpected locator');},evaluate:async(_,u)=>{assert.equal(u,orig.mediaURL);return orig.mediaSha256;}};
  }
  const recipient=page('recipient'); const read=await readView(recipient,'recipient','22',orig);
  assert.deepEqual(read,{viewerId:'22',statusId,visibility:'direct',mediaId,mediaSha256:orig.mediaSha256});
  assert.deepEqual(recipient.visited,[origin+'/conversations',s.url]);
  await assert.rejects(readView(page('recipient',{noConversation:true}),'recipient','22',orig));
  await assert.rejects(readView(page('recipient',{otherMessage:true}),'recipient','22',orig));
  assert.deepEqual(await readView(page('outsider'),'outsider','33',orig),{viewerId:'33',statusId,denied:404});
  for (const invalid of [{anonymous:true},{redirect:true},{noRead:true},{code:200},{code:500},{leakText:true},{leakImage:true}])
    await assert.rejects(readView(page('outsider',invalid),'outsider','33',orig));
});
test('recovery cannot replace an oracle or accept reissued credentials before browser entry',async t=>{
  const {root,store}=fixture(t); const pin=store.commit({...statusRecord(s,label),outsiderId:'33',slotPins:{poster:'b'.repeat(64)}});
  assert.throws(()=>store.commit({}),{code:'EEXIST'}); assert.throws(()=>store.original('0'.repeat(64)));
  for (const phase of ['reboot','restore']) await assert.rejects(mastodonPhase({browser:null,phase,root,originalPin:pin,password:()=> 'd'.repeat(64)}), /contract refused/);
  assert.deepEqual(fs.readdirSync(root),['mastodon-original.json']);
});
