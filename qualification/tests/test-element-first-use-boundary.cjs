'use strict';
// Offline browser doubles: exercise the shared enrollment sequence, original
// journal, and separate success predicates. No account or app request is made.
const test=require('node:test'), assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const multi=require('../runners/guest_multi_origin.cjs'), peer=require('../runners/guest_mas_account.cjs');
const auth='https://auth.p0.home.arpa', mas='https://matrix-auth.p0.home.arpa';
const realm=auth+'/realms/p0v3';
const authorize=realm+'/protocol/openid-connect/auth';
const act=(name,execution)=>realm+'/login-actions/'+name+'?client_id=matrix-mas'+(execution?'&execution='+execution:'');
const authn=act('authenticate'), update=act('required-action','UPDATE_PASSWORD'), otp=act('required-action','CONFIGURE_TOTP');
const verify=act('required-action','VERIFY_EMAIL'), link=act('action-token')+'&key=one.synthetic.token';
const names={'member-a':'chalkcreator','member-b':'chalkmember',nonmember:'chalkvisitor'};
const roster=Object.fromEntries(Object.entries(names).map(([role,login])=>[role,{login,email:login+'@p0.home.arpa'}]));

function moduleFor(t, nativeSubmit, observeReturn) {
    t.mock.method(multi,'nativeSubmit',nativeSubmit);
    t.mock.method(peer,'observeReturn',observeReturn);
    const entry=require.resolve('../runners/guest_mas_enrollment.cjs');
    delete require.cache[entry]; t.after(()=>{delete require.cache[entry];});
    return require(entry);
}

test('the Element visitor must reach its own MAS account, never the MAS registration-denial path',async t=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'element-enroll-model-'));
    t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
    const frame={}, reads=[], armed=[], mailed=[]; let current=mas, route;
    t.mock.method(peer,'upstreamState',raw=>{assert.equal(raw,authorize);return 'bound-state';});
    t.mock.method(peer,'denialPage',()=>assert.fail('registration refusal cannot stand for Element enrollment'));
    const page={
        url:()=>current, mainFrame:()=>frame, context:()=>({cookies:async()=>[]}),
        waitForRequest:async predicate=>{
            const req={url:()=>authorize,isNavigationRequest:()=>true,method:()=> 'GET',frame:()=>frame};
            assert.equal(predicate(req),true); return req;
        },
        goto:async dest=>{current=dest===link?mas+'/account/':dest;},
        getByRole:(role, {name})=>({click:async()=>{assert.equal(role,'link');assert.equal(name,'Private Keycloak');current=authorize;},waitFor:async()=>{assert.equal(name,'Email verification');}}),
        getByText:text=>({waitFor:async()=>reads.push(text)}),
        route:async (_,fn)=>{route=fn;}, unroute:async()=>{},
        waitForURL:async predicate=>assert.equal(predicate(new URL(current)),true),
        locator:selector=>({
            waitFor:async()=>{},filter:({hasText})=>({waitFor:async()=>assert.ok(hasText.endsWith(roster.nonmember.email))}),
            getAttribute:async name=>name==='id'?(current===update?'kc-passwd-update-form':'kc-totp-settings-form'):otp+'&mode=manual',
            click:async()=>{assert.equal(selector,'a#mode-manual');current=otp+'&mode=manual';},
            innerText:async()=> 'A'.repeat(16),
        }),
    };
    const e=moduleFor(t,async(p,sel,doc,allowed,values,arm)=>{
        assert.equal(p,page);assert.equal(doc,current);
        const target=sel==='#kc-form-login'?authn:sel==='#kc-passwd-update-form'?update:otp;
        assert.equal(allowed(target),true);arm(target);
        let forwarded=false;
        await route({request:()=>({method:()=> 'POST',url:()=>target,isNavigationRequest:()=>true,frame:()=>frame}),
                    fallback:async()=>{forwarded=true;},abort:async()=>assert.fail('matched modeled action refused')});
        assert.ok(forwarded);current=target===authn?update:target===update?otp:verify;
    },async (p,state,finish,expected)=>{
        assert.equal(p,page);assert.equal(state,'bound-state');assert.equal(expected,link);await finish();
    });
    const custody={initial:async()=> 'a'.repeat(64),replacement:async()=> 'b'.repeat(64),
        enrollSha256:async()=> '123456',originalVerificationLink:async()=>link};
    const gate={state:()=> 'bound-state',arm:(target,values,document)=>armed.push([target,document]),mail:url=>mailed.push(url)};
    await e.elementFirstUse(page,'nonmember',roster,custody,dir,'d'.repeat(64),gate);
    assert.deepEqual(armed,[[authn,authorize],[update,update],[otp,otp+'&mode=manual']]);
    assert.deepEqual(mailed,[link]);assert.deepEqual(reads,['@chalkvisitor:matrix.p0.home.arpa']);
    assert.deepEqual(fs.readdirSync(dir).sort(),['mas-nonmember-configure-totp.intent','mas-nonmember-redeem-mail.intent',
        'mas-nonmember-update-password.intent','mas-nonmember.intent']);
    await assert.rejects(e.elementFirstUse(page,'nonmember',roster,custody,dir,'d'.repeat(64),gate),/no replay/);
});

test('foreign roster and missing gate are refused before the modeled browser or custody',async()=>{
    const {elementFirstUse}=require('../runners/guest_mas_enrollment.cjs');
    const noInput=new Proxy({}, {get(){assert.fail('must not read browser or custody');}});
    const gate={state(){},arm(){},mail(){}};
    await assert.rejects(elementFirstUse(noInput,'nonmember',roster,noInput,'unused','d'.repeat(64),null),/no replay/);
    await assert.rejects(elementFirstUse(noInput,'nonmember',{...roster,nonmember:{login:'chatoutside',email:'chatoutside@p0.home.arpa'}},
        noInput,'unused','d'.repeat(64),gate),/no replay/);
});
