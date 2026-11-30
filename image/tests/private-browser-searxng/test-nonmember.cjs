'use strict';
// Test request admission and observation predicates, not an issuer or session.
const assert=require('node:assert/strict'), test=require('node:test');
const {guard,claims,observedDenial,packet}=require('../../../qualification/runners/guest_searxng_nonmember.cjs');
const {gate}=require('../../../qualification/runners/guest_searxng.cjs');
const edge='https://keycloak-auth.p0.home.arpa', resource='https://websearch.p0.home.arpa/search?q=otter';
const realm='https://auth.p0.home.arpa/realms/p0v3', session=edge+'/oauth2/auth', callback=edge+'/oauth2/callback';
const start=edge+'/oauth2/start?rd='+encodeURIComponent(session);
const authorize=realm+'/protocol/openid-connect/auth?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:callback,
    response_type:'code',state:'fixture-state',code_challenge_method:'S256',code_challenge:'z'.repeat(43),scope:'groups email openid profile'});
const back=callback+'?state=fixture-state&code=fixture-code';
const active=realm+'/login-actions/authenticate?client_id=p0v3-edge&execution=fixture&tab_id=t&session_code=f';
const action=step=>realm+'/login-actions/required-action?client_id=p0v3-edge&execution='+step+'&tab_id=t&session_code=f';
const link=realm+'/login-actions/action-token?client_id=p0v3-edge&key=a.b.c';
const p={phase:'install',pin:'0'.repeat(64),login:'searchvisitor',email:'searchvisitor@p0.home.arpa',
    owner:'11111111-1111-4111-8111-111111111111',subject:'22222222-2222-4222-8222-222222222222'};
const h={user:[p.subject],'preferred-username':[p.login],email:[p.email],groups:[]};
function journey(first) {
    const g=guard(first), admit=(url,method='GET')=>g.policy(new URL(url),method,'Document',true);
    for (const url of [resource, session, back]) assert.equal(admit(url),false);
    for (const url of [start,authorize]) assert.ok(admit(url));
    g.arm('password',active); assert.ok(admit(active,'POST'));
    if (first) {
        assert.equal(admit(back),false);
        for (const step of ['UPDATE_PASSWORD','CONFIGURE_TOTP']) {
            assert.ok(admit(action(step))); g.arm(step,action(step)); assert.ok(admit(action(step),'POST'));
            assert.throws(()=>g.arm(step,action(step))); // no replay on uncertain acknowledgement
        }
        assert.ok(admit(action('VERIFY_EMAIL'))); assert.equal(admit(action('VERIFY_EMAIL')),false);
        g.redeem(link); assert.ok(admit(link)); assert.equal(admit(link),false);
    } else {
        assert.equal(admit(action('UPDATE_PASSWORD')),false); assert.throws(()=>g.redeem(link));
        assert.throws(()=>g.arm('otp',active+'&tab_id=other'));
        g.arm('otp',active); assert.ok(admit(active,'POST'));
    }
    assert.equal(admit(back.replace('fixture-state','other')),false); assert.equal(admit(resource),false);
    assert.ok(admit(back)); assert.equal(admit(resource),false); assert.ok(admit(session));
    assert.equal(admit(resource),false); assert.throws(()=>g.done());
    return {g,admit};
}
for (const phase of ['install','reboot','restore']) test(phase+': bound gateway before exactly one search read',()=>{
    const {g,admit}=journey(phase==='install'); g.checked({...p,phase},202,h);
    assert.equal(admit(resource+'&format=csv'),false); assert.ok(admit(resource)); assert.equal(admit(resource),false); g.done();
});
test('wrong actor, owner substitute, duplicate or entitled claims do not authorize a denial read',()=>{
    assert.throws(()=>packet({...p,subject:p.owner})); assert.throws(()=>packet({...p,login:'wikivisitor'}));
    for (const wrong of [{email:[]},{email:[p.email,p.email]},{user:[p.owner]},{'preferred-username':['labowner']},
        {groups:['operators']},{groups:['users']},{groups:['','']},{groups:['files-web']}]) {
        const {g,admit}=journey(false); assert.throws(()=>g.checked(p,202,{...h,...wrong})); assert.equal(admit(resource),false);
    }
    for (const status of [200,302,401,403]) assert.throws(()=>claims(p,status,h));
    claims(p,202,{...h,groups:['']});
});
test('anonymous gate permits initial search + issuer login, no callback or form POST',()=>{
    const g=gate(resource,'anonymous'), allow=(u,m)=>g.policy(new URL(u),m,'Document',true);
    assert.ok(allow(resource,'GET')); assert.ok(allow(authorize,'GET'));
    assert.equal(allow(active,'POST'),false); assert.equal(allow(back,'GET'),false); assert.equal(allow(resource,'GET'),false);
});
async function denial(o={}) {
    const frame={}, page={url:()=>o.pageURL??resource,mainFrame:()=>frame,locator:()=>({count:async()=>o.rows??0}),
        getByText:()=>({count:async()=>o.visible??0})};
    const req={frame:()=>frame,method:()=>'GET',isNavigationRequest:()=>true,redirectedFrom:()=>o.from??null,
        sizes:async()=>({responseBodySize:o.size??0})};
    return observedDenial({url:()=>o.url??resource,fromServiceWorker:()=>false,status:()=>o.status??403,
        request:()=>req,allHeaders:async()=>o.headers??{},finished:async()=>null,body:async()=>{
            assert.ok(!o.noRead,'unexpected body read');return Buffer.from(o.body??'');
        }},page);
}
test('only empty same-resource 403 counts; status alone, redirect, recipient data or download never do',async()=>{
    await denial({headers:{'content-length':'0'}});
    for (const wrong of [{status:200},{status:404},{url:back},{pageURL:realm},{from:{}},{rows:1},{visible:1},{body:'Otter habitat'},
        {headers:{'content-length':'123'},noRead:true},{size:40,noRead:true},{headers:{'content-disposition':'attachment'},noRead:true}])
        await assert.rejects(denial(wrong),{message:'browser contract refused'});
});
