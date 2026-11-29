'use strict';
// Only synthetic values. Exercise the independent stock account flow; no browser or network.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { accountSSO } = require('../../../qualification/runners/guest_searxng.cjs');
const issuer = 'https://auth.p0.home.arpa/realms/p0v3';
const oidc = issuer + '/protocol/openid-connect/';
const account = issuer + '/account/';
const verifier = 'v'.repeat(64);
const query = o => new URLSearchParams(o).toString();
const authorization = new URL(oidc + 'auth?' + query({client_id:'account-console', redirect_uri:account,
    response_type:'code', response_mode:'query', state:'account-state', code_challenge_method:'S256',
    code_challenge:createHash('sha256').update(verifier).digest('base64url')}));
const returned = new URL(account + '?' + query({code:'account-code', state:'account-state', iss:issuer}));
const token = new URL(oidc + 'token');
const fields = {grant_type:'authorization_code', client_id:'account-console', redirect_uri:account,
    code:'account-code', code_verifier:verifier};
const gate = accountSSO();
const get = u => gate(new URL(u), 'GET', true);
const post = (data, u=token) => gate(u, 'POST', false, data);
assert.equal(get(returned), false);
assert.equal(post(query(fields)), false);
assert.equal(get(account), true);
assert.equal(get(account), false);
for (const [name, value] of [['redirect_uri',account+'other'], ['response_mode','fragment'], ['client_id','p0v3-edge'], ['code_challenge_method','plain']]) {
    const wrong = new URL(authorization); wrong.searchParams.set(name,value); assert.equal(get(wrong), false);
}
assert.equal(get(authorization), true);
assert.equal(get(authorization), false);
for (const [name,value] of [['iss',issuer+'-other'], ['state','edge-state'], ['code','']]) {
    const wrong = new URL(returned); wrong.searchParams.set(name,value); assert.equal(get(wrong), false);
}
assert.equal(get(returned+'&code=second'), false);
assert.equal(get(returned.href.replace('auth.p0.home.arpa','websearch.p0.home.arpa')), false);
assert.equal(get(returned), true);
assert.equal(get(returned), false);
for (const field of Object.keys(fields)) {
    assert.equal(post(query({...fields,[field]:'different'})), false);
    assert.equal(post(query(fields)+'&'+query({[field]:fields[field]})), false);
}
assert.equal(post(query(fields), new URL(oidc+'userinfo')), false);
assert.equal(post(query(fields)), true);
assert.equal(post(query(fields)), false);
