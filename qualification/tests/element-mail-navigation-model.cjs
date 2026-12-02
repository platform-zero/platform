'use strict';
// Review-only policy for the expected Element issuer mail return. No launch,
// credential IO or forwarding. These facts are outputs of a future trusted
// interceptor; an application-supplied object must never open a live route.
const C = require('../runners/guest_element_contract.cjs');
const {one} = require('../runners/guest_multi_origin.cjs');
const issuer = C.registration.issuer;
const callback = C.registration.masIssuer + 'upstream/callback/' + C.registration.providerId;
const roleNames = Object.freeze({creator:'chalkcreator', member:'chalkmember', nonmember:'chalkvisitor'});
const need = ok => { if (!ok) throw Error('Element mail navigation model refused'); };
const exact = (o,names) => o && Object.keys(o).sort().join('|') === [...names].sort().join('|');
const value = s => typeof s === 'string' && /^[A-Za-z0-9._~%-]{8,1024}$/.test(s);

function url(raw, fragment = false) {
    need(typeof raw === 'string' && raw.length <= 8192);
    const out = new URL(raw);
    need(raw === out.href && out.protocol === 'https:' && !out.username && !out.password && !out.port &&
         (fragment || !out.hash));
    return out;
}

function sameDocumentLocation(committed, location) {
    const base = url(committed), view = url(location, true);
    view.hash = '';
    return view.href === base.href;
}

function exactVerificationDocument(raw) {
    const doc = url(raw), q = doc.searchParams;
    return doc.origin+doc.pathname === issuer+'/login-actions/required-action' &&
        one(q,'client_id','matrix-mas') && one(q,'execution','VERIFY_EMAIL') && value(q.get('tab_id')) &&
        one(q,'tab_id',q.get('tab_id'));
}

function exactMail(raw, doc) {
    const u = url(raw), q = u.searchParams, sourceTab = url(doc).searchParams.get('tab_id');
    return u.origin+u.pathname === issuer+'/login-actions/action-token' && one(q,'client_id','matrix-mas') &&
        (!q.has('tab_id') || one(q,'tab_id',sourceTab)) && q.getAll('key').length === 1 &&
        /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(q.get('key')) &&
        [...q.keys()].every(k=>['key','client_id','tab_id','client_data','execution'].includes(k) && q.getAll(k).length===1);
}

function mailNavigation({phase, role, login, issuerState, frame, committedURL, committedLoader, originalLink}) {
    need(phase==='install' && Object.hasOwn(roleNames,role) && roleNames[role]===login && value(issuerState) &&
        value(frame) && value(committedLoader) && exactVerificationDocument(committedURL) && exactMail(originalLink,committedURL));
    let next='original-link';
    return {
        // A future interceptor must certify all three separately: browser
        // location (possibly a fragment), committed document, and prior redirect.
        // No fallback to location, inferred Origin or a destination-only match.
        observe(facts) {
            try {
                need(exact(facts,['method','type','frame','locationURL','committedURL','committedLoader','redirectFrom','redirectStatus','destination']) &&
                     facts.method==='GET' && facts.type==='Document' && facts.frame===frame &&
                     facts.committedURL===committedURL && facts.committedLoader===committedLoader &&
                     sameDocumentLocation(committedURL,facts.locationURL));
                const dest=url(facts.destination), q=dest.searchParams;
                if(next==='original-link') {
                    need(dest.href===originalLink && facts.redirectFrom===null && facts.redirectStatus===null);
                    next='callback';
                    return true;
                }
                need(next==='callback' && facts.redirectFrom===originalLink && [302,303].includes(facts.redirectStatus) &&
                     dest.origin+dest.pathname===callback && one(q,'state',issuerState) && q.getAll('code').length===1 &&
                     /^[\w.~-]{1,2048}$/.test(q.get('code') ?? '') &&
                     [...q.keys()].every(k=>['state','code','iss','session_state'].includes(k) && q.getAll(k).length===1) &&
                     (!q.has('iss') || one(q,'iss',issuer)) && (!q.has('session_state') || value(q.get('session_state'))));
                next='closed';
                return true;
            } catch {next='closed'; return false;}
        },
    };
}

module.exports = {mailNavigation,sameDocumentLocation};
