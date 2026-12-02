'use strict';
// Offline projection of one bounded, main-frame HTTP redirect chain. This is
// not a live router: callers must not use replayed event arrays to admit traffic.
const same = (a, b) => a?.url === b?.url && a?.loader === b?.loader;
const token = value => typeof value === 'string' && value.length > 0 && value.length <= 128;
const need = condition => { if (!condition) throw Error('HTTP provenance model refused'); };
const url = raw => {
  need(typeof raw === 'string' && raw.length <= 2048);
  const u = new URL(raw);
  need(['http:', 'https:'].includes(u.protocol) && raw === u.href && !u.username && !u.password && !u.hash);
  return u;
};

function pairObservation(frame, paused, observations) {
  need(token(frame) && paused?.frameId === frame && paused.resourceType === 'Document' &&
       token(paused.networkId) && Array.isArray(observations) && observations.length <= 8);
  const destination=url(paused.request.url).href;
  const matches=observations.filter(n=>n?.frameId===frame && n.type==='Document' &&
    n.requestId===paused.networkId && n.request?.url===destination && n.request?.method===paused.request.method);
  need(matches.length<=1);
  return matches[0] ?? null;
}

function correlate({frame, committed, pauses, network, entryMethod = 'GET'}) {
  // All inputs must already come from the one trusted page CDP session. A
  // frame or request ID supplied by application JS is not browser evidence.
  need(['GET','POST'].includes(entryMethod) && token(frame) && token(committed?.loader) && url(committed.url) &&
       Array.isArray(pauses) && Array.isArray(network) && pauses.length === network.length &&
       pauses.length > 0 && pauses.length <= 8);
  const distinct = new Set();
  const root = network[0];
  need(token(root.requestId) && token(root.loaderId) && root.loaderId !== committed.loader);
  return pauses.map(({e, prior}, i) => {
    const n = network[i], last = pauses[i-1]?.e;
    need(same(prior, committed) && e.frameId === frame && n.frameId === frame &&
         e.resourceType === 'Document' && n.type === 'Document' && token(e.requestId) &&
         !distinct.has(e.requestId) && e.networkId === root.requestId && n.requestId === e.networkId &&
         n.loaderId === root.loaderId && e.responseStatusCode === undefined && e.responseErrorReason === undefined);
    distinct.add(e.requestId);
    const target = url(e.request.url);
    const method = i ? 'GET' : entryMethod;
    need(n.request.url === target.href && n.request.method === method && e.request.method === method);
    if (!i) need(e.redirectedRequestId === undefined && n.redirectResponse === undefined);
    else {
      const r = n.redirectResponse;
      need(e.redirectedRequestId === last.requestId && r?.url === last.request.url &&
           (last.request.method === 'POST' ? r.status===303 : [301,302,303,307,308].includes(r?.status)) &&
           !r.fromServiceWorker);
      const location = Object.entries(r.headers ?? {}).filter(([name]) => name.toLowerCase() === 'location');
      need(location.length === 1 && typeof location[0][1] === 'string' && location[0][1].length <= 2048 &&
           !/[\r\n]/.test(location[0][1]) && new URL(location[0][1], r.url).href === target.href);
    }
    return {committedURL: committed.url, committedLoader: committed.loader,
            redirectFrom: last?.request.url ?? null, redirectStatus: n.redirectResponse?.status ?? null,
            destination: target.href};
  });
}

module.exports = {correlate,pairObservation};
