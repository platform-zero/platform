'use strict';
// node --test ... : no Playwright, realm, product, site or v2 receipt.
const test=require('node:test'), assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const crypto=require('node:crypto');
const {wire}=require('./guest_firefly_wire.cjs');
const F=require('./guest_firefly_phase.cjs'), L=require('./guest_firefly_login.cjs');
const uuid=n=>'00000000-0000-4000-a000-'+String(n).padStart(12,'0'), nonce='8'.repeat(24);
const bytes=Buffer.from('P0-COMMISSION-FINANCE-V1\nowner-login=steward\nowner-email=steward@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nfinance-holder=alice\nfinance-outsider=bruce\nNotice only\n');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const ack={issuer:L.issuer,generation:'q-123456789abc',ownerSub:uuid(1),ownerId:1,ownerGroupId:1,ownerRole:'owner',financePeople:{
    holder:{subject:uuid(2),user:4,administration:7},outsider:{subject:uuid(3),user:5,administration:9}}};
const realm=['steward','alice','bruce'].map((username,i)=>({id:uuid(i+1),username,email:username+'@p0.home.arpa',
    groups:i?['/finance-web']:['/operators'],emailVerified:false,requiredActions:['UPDATE_PASSWORD','CONFIGURE_TOTP']}));
const p=F.projectRoster(uuid(0),bytes,sha(bytes),realm,ack), labels=F.names(nonce);
const wallets={holder:{id:10,...ack.financePeople.holder},outsider:{id:21,...ack.financePeople.outsider}};
const oracle={binding:F.actorBinding(p),nonce,wallets,withdrawal:37};
test('explicit original roster + actual one-shot numeric bindings; reject privilege or identity substitution',()=>{
    for(const change of [r=>r[2].groups.push('/users'),r=>r[1].emailVerified=true,r=>r[2].requiredActions=[],r=>r[2].id=r[1].id]) {
        const r=structuredClone(realm);change(r);assert.throws(()=>F.projectRoster(uuid(0),bytes,sha(bytes),r,ack));
    }
    for(const q of [Buffer.from(bytes.toString().replace('FINANCE-V1','V1')),Buffer.from(bytes.toString().replace('alice','another'))])
        assert.throws(()=>F.projectRoster(uuid(0),q,sha(q),realm,ack));
    for(const change of [a=>a.financePeople.holder.subject=a.ownerSub,a=>a.financePeople.outsider.user=a.financePeople.holder.user,
        a=>a.financePeople.holder.administration=a.financePeople.outsider.administration]) {
        const a=structuredClone(ack);change(a);assert.throws(()=>F.projectRoster(uuid(0),bytes,sha(bytes),realm,a));
    }
});
test('bind fresh proxy session sub, email and group rather than trusting role labels',()=>{
    const a=p.people.holder, info={user:a.subject,email:'alice@p0.home.arpa',groups:['finance-web']};
    L.proxyPerson(info,a);
    for(const x of [{user:a.login},{user:p.people.outsider.subject},{groups:['admins']},{email:'bruce@p0.home.arpa'}])
        assert.throws(()=>L.proxyPerson({...info,...x},a));
});
test('per-hop recovery boundary: same-state finance callback, original HTML details only; no replay or importer',()=>{
    const gate=wire('restore',['/accounts/show/10','/transactions/show/37']);
    const allow=(url,method='GET',type='Document')=>gate.policy(new URL(url),method,type,true);
    const start=new URL(L.issuer+'/protocol/openid-connect/auth');
    start.search=new URLSearchParams({client_id:'firefly-sso',redirect_uri:L.CORE+'/oauth2/callback',response_type:'code',
        scope:'openid profile email groups',state:'opaque',code_challenge_method:'S256',code_challenge:'a'.repeat(43)});
    assert.ok(!allow(L.CORE+'/accounts/show/10')); assert.ok(allow(start));
    const post=L.issuer+'/login-actions/authenticate?client_id=firefly-sso';
    assert.ok(!allow(post,'POST'));gate.armForm(post);assert.ok(allow(post,'POST'));assert.ok(!allow(post,'POST'));
    assert.throws(()=>gate.armForm(L.issuer+'/login-actions/required-action?client_id=firefly-sso&execution=UPDATE_PASSWORD'));
    assert.ok(!allow(L.CORE+'/oauth2/callback?state=foreign&code=example'));
    const cb=L.CORE+'/oauth2/callback?state=opaque&code=example';assert.ok(allow(cb));assert.ok(!allow(cb));
    assert.ok(allow(L.CORE+'/accounts/show/10'));assert.ok(allow(L.CORE+'/transactions/show/37'));
    for(const path of ['/accounts/show/11','/login','/new-user','/api/v1/accounts/10','/oauth/token','/oauth/authorize'])
        assert.ok(!allow(L.CORE+path));
    assert.ok(!allow(L.CORE+'/transactions/show/37','POST'));assert.ok(!allow('https://firefly-importer.p0.home.arpa/'));gate.done();
});
test('stock wallet POST is single-use, exact form only; native chooser and JSON submit stay closed',()=>{
    const intent={label:labels.holder,currencyId:'1',opening:'100.00'};
    const fields={bank_name:intent.label,bank_balance:'100.00',amount_currency_id_bank_balance:'1',savings_balance:'0',language:'en_US',submit:'Submit',_token:'x'.repeat(40)};
    for(const bad of [null,{savings_balance:'10'},{bank_balance:'200'},{bank_name:labels.outsider},{unexpected:'1'}]){
        const gate=wire('install',[]),allow=(s,m='GET',t='Document',body)=>gate.policy(new URL(s),m,t,true,body);
        const start=new URL(L.issuer+'/protocol/openid-connect/auth'); start.search=new URLSearchParams({client_id:'firefly-sso',redirect_uri:L.CORE+'/oauth2/callback',response_type:'code',scope:'openid profile email groups',state:'opaque',code_challenge_method:'S256',code_challenge:'a'.repeat(43)});
        assert.ok(allow(start));assert.ok(allow(L.CORE+'/oauth2/callback?state=opaque&code=one'));
        gate.armWallet(intent);const post=L.CORE+'/new-user/submit';const body=new URLSearchParams({...fields,...bad}).toString();
        assert.equal(allow(post,'POST','Document',body),bad===null);assert.ok(!allow(post,'POST','Document',body));assert.throws(()=>gate.armWallet(intent));
        assert.ok(!allow(L.CORE+'/api/v1/autocomplete/accounts?query=test','GET','XHR'));assert.ok(!allow(L.CORE+'/api/v1/transactions','POST','XHR','{}'));gate.done();
    }
});
test('original pin cannot be replaced at recovery; even a correctly hashed oracle cannot swap wallet owners',()=>{
    F.validateOriginal(p,oracle,F.pin(oracle));
    const changed={...oracle,withdrawal:53};assert.throws(()=>F.validateOriginal(p,changed,F.pin(oracle)));
    const swapped={...oracle,wallets:{holder:wallets.outsider,outsider:wallets.holder}};
    assert.throws(()=>F.validateOriginal(p,swapped,F.pin(swapped)));
    assert.throws(()=>F.validateOriginal({...p,site:uuid(99)},oracle,F.pin(oracle)));
});
test('one-use durable intents survive an uncertain click, no journal reopen or outsider debit',()=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'firefly-offline-'));
    try {
        const j=F.installIntents(dir,oracle.binding,nonce);
        try {
            j.spend('holder','wallet'); assert.throws(()=>j.spend('holder','wallet'));
            assert.throws(()=>j.spend('outsider','withdrawal'));
            assert.equal(fs.statSync(path.join(dir,'firefly-holder-wallet.intent')).mode&0o777,0o600);
        } finally {j.close();}
        assert.throws(()=>F.installIntents(dir,oracle.binding,nonce));
    } finally {fs.rmSync(dir,{recursive:true});}
});
const hUrl=F.detail('accounts',10), oUrl=F.detail('accounts',21), tx=F.detail('transactions',37);
function reader(role,mutate=()=>{}) {
    let url,view;const pages=[],owned=role==='holder';
    const page={url:()=>url,async goto(to){
        pages.push(to);url=to;view={status:200,body:'Firefly III',nav:true,text:[],mime:'text/html'};
        if(owned && url===hUrl)view.text=[labels.holder,'€87.66',labels.expense];
        else if(!owned && url===oUrl)view.text=[labels.outsider,'€50.00'];
        else if(owned && url===tx)view.text=[labels.expense,labels.holder,labels.merchant,'-€12.34'];
        else if([hUrl,oUrl,tx].includes(url)){view.status=404;view.text=['Firefly III - 404 Page not found','Firefly III cannot find this page.'];}
        else assert.fail('not an original detail URL');
        mutate(view,to);url=view.final??url;
        return {status:()=>view.status,url:()=>url,request:()=>({redirectedFrom:()=>null}),headerValue:async()=>view.mime};
    },getByText(s,{exact}) {assert.equal(exact,true);return {first:()=>({waitFor:async()=>assert.ok(view.text.includes(s))})};},
    locator(sel) {if(sel==='body')return {innerText:async()=>view.body};
        assert.ok(sel.includes('accounts/asset'));return {first:()=>({waitFor:async()=>assert.ok(view.nav)})};}};
    return {page,pages};
}
test('recovery reads original owner detail and outsider own account bracketing direct refusal; no API or writes',async()=>{
    const h=reader('holder'),o=reader('outsider');await F.readOriginal(h.page,o.page,p,oracle,F.pin(oracle));
    assert.deepEqual(o.pages,[oUrl,hUrl,tx,oUrl]);assert.deepEqual(h.pages,[tx,hUrl,oUrl,hUrl]);
});
test('reject wrong visible balance, hidden expense, merchant mismatch, login redirect, generic failure or partial disclosure',async()=>{
    for(const wrong of [v=>v.text=['€0.00'],v=>v.mime='application/json',v=>v.text=v.text.filter(t=>t!==labels.merchant)]) {
        await assert.rejects(F.readOriginal(reader('holder',wrong).page,reader('outsider').page,p,oracle,F.pin(oracle)));
    }
    for(const wrong of [v=>v.status=200,v=>v.status=401,v=>v.status=503,v=>v.text=['Forbidden'],v=>v.text=['Firefly III'],
        v=>v.body+=' €87.66',v=>v.final=L.CORE+'/login']) {
        const o=reader('outsider',(v,u)=>{if(u===tx)wrong(v);});
        await assert.rejects(F.readOriginal(reader('holder').page,o.page,p,oracle,F.pin(oracle)));
    }
});
test('INSTALL blocks before any identity effect on the incompatible selected route; recovery cannot open an install writer',async()=>{
    const args={projection:p,custody:{},browser:{newContext(){assert.fail('unexpected page');}}};
    await assert.rejects(F.financePhase({...args,phase:'install'}),/selected-r5-refuses/);
    for(const phase of ['reboot','restore']) await assert.rejects(F.financePhase({...args,phase,root:'/not-used',original:oracle,sourcePin:F.pin(oracle)}),/contract refused/);
});
// Exercise the actual form routines with an action-only test double; no mock server or receipt.
test('first-use and expense stage exact settled form values, durable intent then gate before single click',async()=>{
    let url=L.CORE+'/new-user',stage,role='holder',events=[],fields={};
    const submit=target=>({click:async()=>{assert.deepEqual(events.slice(-2),['intent','arm']);events.push('click');url=target;}});
    const page={url:()=>url,async goto(to){url=to===L.CORE+'/'?L.CORE+'/new-user':to;return {status:()=>200,url:()=>url,request:()=>({redirectedFrom:()=>null}),headerValue:async()=>'text/html'};},
        async waitForURL(pattern){typeof pattern==='string'?assert.equal(pattern,url):assert.match(url,pattern);},
        getByText(s){assert.ok([labels.holder,labels.outsider,'€50.00','€100.00'].includes(s));return {first:()=>({waitFor:async()=>{}})};},
        getByRole(type,{name}){if(type==='link'){assert.equal(name,labels[role]);return {count:async()=>1,getAttribute:async()=>role==='holder'?hUrl:oUrl,click:async()=>{url=role==='holder'?hUrl:oUrl;}};}
            assert.equal(name,'Submit');return submit(tx+'?transaction_group_id=37&message=created');},
        locator(key){if(key.startsWith('input[type=submit]'))return submit(L.CORE+'/');
            if(key==='form#store[method=post]')return {getAttribute:async()=>'/new-user/submit',locator:k=>page.locator(k)};
            if(key==='#currency_dropdown_bank_balance')return {click:async()=>{}};
            if(key.startsWith('a.currency-option'))return {count:async()=>1,getAttribute:async()=>'1',click:async()=>{fields['input[type=hidden][name=amount_currency_id_bank_balance]']='1';}};
            if(key==='#ac-menu-7')return {getByText(s){assert.equal(s,labels.holder);return {click:async()=>{}};}};
            return {fill:async v=>fields[key]=v,pressSequentially:async v=>fields[key]=v,inputValue:async()=>fields[key],
                selectOption:async v=>fields[key]=v,uncheck:async()=>{},getAttribute:async()=>'ac-menu-7',
                locator:()=>({filter:()=>({count:async()=>1,getAttribute:async()=>'1'})})};}};
    const spend=(r,a,data)=>{assert.equal(r,role);assert.equal(a,stage);
        if(a==='wallet'){assert.equal(data.subject,p.people[r].subject);assert.equal(data.label,labels[r]);}
        else {assert.deepEqual(data.wallet,wallets.holder);assert.equal(data.amount,'12.34');} events.push('intent');};
    const arm=async()=>{assert.equal(events.at(-1),'intent');events.push('arm');};
    stage='wallet';for(role of ['holder','outsider']) assert.deepEqual(await F.firstWallet(page,role,p.people[role],labels[role],spend,arm,(kind,value)=>assert.equal(F.detail(kind,value),role==='holder'?hUrl:oUrl)),wallets[role]);
    stage='withdrawal';role='holder';assert.equal(await F.expense(page,wallets.holder,labels,spend,arm),37);
    assert.deepEqual(events,Array(3).fill(['intent','arm','click']).flat());
    events=[];await assert.rejects(F.expense(page,wallets.holder,labels,spend,async()=>{throw Error('unreviewed wire');}));assert.deepEqual(events,['intent']);
});
