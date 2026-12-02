'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const {correlate} = require('./element-http-provenance-model.cjs');
const {mailNavigation,sameDocumentLocation} = require('./element-mail-navigation-model.cjs');
const {registration} = require('../runners/guest_element_contract.cjs');
// Reserved private authority names and invented values; no browser or network.
const {issuer,masIssuer,providerId} = registration;
const frame='fixture-frame', loader='fixture-loader', issuerState='fixture-state';
const verify=issuer+'/login-actions/required-action?client_id=matrix-mas&execution=VERIFY_EMAIL&tab_id=fixture-tab';
const link=issuer+'/login-actions/action-token?client_id=matrix-mas&tab_id=fixture-tab&key=fake.fixture.sig';
const callback=masIssuer+'upstream/callback/'+providerId+'?state='+issuerState+'&code=fixture-code&iss='+encodeURIComponent(issuer);
const input={phase:'install',role:'nonmember',login:'chalkvisitor',issuerState,frame,committedURL:verify,
    committedLoader:loader,originalLink:link};

function observations(redirectStatus=302) {
    const committed={url:verify,loader};
    const chain=[link,callback];
    const pauses=chain.map((url,i)=>({prior:committed,e:{frameId:frame,resourceType:'Document',requestId:'fetch-'+i,
        networkId:'fixture-network',request:{url,method:'GET'},...(i?{redirectedRequestId:'fetch-0'}:{})}}));
    const network=chain.map((url,i)=>({frameId:frame,type:'Document',loaderId:'candidate-loader',requestId:'fixture-network',
        request:{url,method:'GET'},...(i?{redirectResponse:{url:link,status:redirectStatus,headers:{Location:callback}}}:{})}));
    return correlate({frame,committed,pauses,network}).map((p,i)=>({...p,frame,method:pauses[i].e.request.method,
        type:pauses[i].e.resourceType,locationURL:verify+'#verification'}));
}

test('the composed model accepts one direct original mail link and its bound callback, then closes',()=>{
    for(const status of [302,303]) {
        const gate=mailNavigation(input), [first,second]=observations(status);
        assert.equal(gate.observe(first),true);
        assert.equal(gate.observe(second),true);
        assert.equal(gate.observe(second),false);
        assert.equal(gate.observe(first),false);
    }
});

test('the initial request cannot substitute a different location, document, frame, link, or chain',()=>{
    const [first,second]=observations();
    for(const change of [
        {locationURL:verify.replace('fixture-tab','other-tab')+'#verification'},
        {locationURL:callback}, {committedURL:link}, {committedLoader:'different-loader'},
        {frame:'different-frame'}, {type:'XHR'}, {method:'POST'}, {redirectFrom:verify},
        {redirectStatus:302}, {destination:link+'2'}, {destination:callback}, {locationURL:undefined},
    ]) {
        const gate=mailNavigation(input);
        assert.equal(gate.observe({...first,...change}),false);
        assert.equal(gate.observe(first),false);
        assert.equal(gate.observe(second),false);
    }
});

test('a callback needs the exact preceding link, native redirect shape and issuer state',()=>{
    const [first,second]=observations();
    for(const change of [
        {redirectFrom:null}, {redirectFrom:verify}, {redirectStatus:307}, {redirectStatus:undefined},
        {destination:callback.replace(issuerState,'another-issuer-state')},
        {destination:callback+'&state='+issuerState}, {destination:callback+'&code=duplicate'},
        {destination:callback+'&error=denied'}, {destination:callback.replace(providerId,providerId+'0')},
        {locationURL:callback}, {committedLoader:'candidate-loader'},
    ]) {
        const gate=mailNavigation(input);
        assert.equal(gate.observe(first),true);
        assert.equal(gate.observe({...second,...change}),false);
        assert.equal(gate.observe(second),false);
    }
});

test('only a first-use input for an exact actor can arm the model',()=>{
    for(const change of [
        {phase:'reboot'}, {phase:'restore'}, {login:'chalkcreator'}, {role:'toString'},
        {issuerState:null}, {committedURL:verify.replace('VERIFY_EMAIL','UPDATE_PASSWORD')},
        {originalLink:link.replace('fixture-tab','different-tab')}, {originalLink:link+'&client_id=matrix-mas'},
    ]) assert.throws(()=>mailNavigation({...input,...change}));
    assert.equal(sameDocumentLocation(verify,verify+'#changed'),true);
    assert.equal(sameDocumentLocation(verify,verify+'&a=changed#changed'),false);
});
