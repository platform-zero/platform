'use strict';
// Host-side private case custody. No status or attachment is ever submitted by this module.
const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');
const {need} = require('./guest_multi_origin.cjs');
const origin = 'https://social.p0.home.arpa';
const people = Object.freeze({poster:'labowner', recipient:'socialrecipient', outsider:'socialoutsider'});
const phaseOK = p => ['install','reboot','restore'].includes(p);
const id = s => typeof s === 'string' && /^[1-9]\d{0,19}$/.test(s);
const hash = data => createHash('sha256').update(data).digest('hex');
const pin = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const marker = s => typeof s === 'string' && /^Harbor tide reading [a-f0-9]{24}$/.test(s);
const message = label => { need(marker(label)); return `@${people.recipient} ${label}`; };
const {O_NOFOLLOW,O_EXCL,O_RDONLY,O_WRONLY,O_CREAT,O_DIRECTORY} = fs.constants;

function custody(root) {
  need(path.isAbsolute(root) && fs.realpathSync(root) === root);
  const dir = fs.openSync(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  const st = fs.fstatSync(dir);
  if (st.uid !== process.getuid() || (st.mode & 0o7777) !== 0o700) { fs.closeSync(dir); throw Error('unsafe case directory'); }
  const file = n => `/proc/self/fd/${dir}/${n}`;
  function create(name, bytes) {
    const fd = fs.openSync(file(name), O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0o600);
    try { fs.writeFileSync(fd, bytes); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.fsyncSync(dir);
  }
  return {
    intent(phase, role, action) {
      need(phaseOK(phase) && Object.hasOwn(people, role) && (action === 'login' ||
        (phase === 'install' && role === 'poster' && ['upload','publish'].includes(action))));
      create(`${phase}-${role}-${action}.intent`, 'mastodon-ui-v1\n');
    },
    commit(original) {
      const bytes = JSON.stringify(original); need(bytes.length < 4096);
      create('mastodon-original.json', bytes); return hash(bytes);
    },
    original(expected) {
      need(pin(expected));
      const fd = fs.openSync(file('mastodon-original.json'), O_RDONLY | O_NOFOLLOW | fs.constants.O_NONBLOCK);
      try {
        const s = fs.fstatSync(fd);
        need(s.isFile() && s.nlink === 1 && s.uid === process.getuid() && (s.mode & 0o7777) === 0o600 && s.size > 0 && s.size < 4096);
        const bytes = fs.readFileSync(fd); need(bytes.length === s.size && hash(bytes) === expected);
        return JSON.parse(bytes);
      } finally { fs.closeSync(fd); }
    },
    close() { fs.closeSync(dir); }
  };
}

// Called from guest_multi_origin.fresh for every Chromium Fetch hop. Credentials
// stay at the sole native origin. A journal arms exactly ONE matching write;
// even an uncertain ACK or client retry cannot consume the permit twice.
function gate(phase, role, journal) {
  need(phaseOK(phase) && Object.hasOwn(people, role));
  let armed = null, data = null, consumed = false;
  const arm = (action, body=null) => {
    need(!armed && (action === 'login' || (phase === 'install' && role === 'poster' && ['upload','publish'].includes(action))));
    if (action === 'publish') need(marker(body.label) && id(body.mediaId));
    journal.intent(phase, role, action); armed = action; data = body; consumed = false;
  };
  const policy = (u, method, type, main, body) => {
    if (!main || u.origin !== origin || u.username || u.password || u.hash || u.port) return false;
    const p = u.pathname;
    if (method === 'GET') {
      if (type === 'Document') return !u.search && (['/', '/auth/sign_in','/home','/publish','/conversations'].includes(p) ||
        /^\/@labowner\/[1-9]\d{0,19}$/.test(p));
      return /^\/(?:api\/v[12]\/|packs\/|assets\/|emoji\/|system\/|sounds\/|avatars\/|headers\/)/.test(p);
    }
    if (method !== 'POST' || u.search || !armed) return false;
    if (armed === 'login' && (type !== 'Document' || p !== '/auth/sign_in')) return false;
    if (armed !== 'login' && (!['XHR','Fetch'].includes(type) || p !== (armed === 'upload' ? '/api/v2/media' : '/api/v1/statuses'))) return false;
    const action = armed; armed = null;
    if (action === 'publish') {
      // Validate what the stock composer is about to send, not just its label.
      const q = JSON.parse(body);
      if (q.status !== message(data.label) || q.visibility !== 'direct' || !Array.isArray(q.media_ids) || q.media_ids.length !== 1 ||
          q.media_ids[0] !== data.mediaId || q.poll || q.scheduled_at || q.in_reply_to_id || q.quote_id ||
          q.spoiler_text || q.sensitive || Object.keys(q).some(k => !['status','visibility','media_ids','poll',
            'scheduled_at','in_reply_to_id','quote_id','spoiler_text','sensitive','language','local_only',
            'allowed_mentions','quoted_status_id','quote_approval_policy'].includes(k)) || q.allowed_mentions || q.quoted_status_id) return false;
    }
    consumed = true; return true;
  };
  return {arm, policy, requireSent() { need(!armed && consumed); }};
}

function mediaURL(raw) {
  const u = new URL(raw);
  need(u.href === raw && u.origin === origin && !u.username && !u.password && !u.hash &&
    /^\/system\/media_attachments\/files\/[A-Za-z0-9_./-]+$/.test(u.pathname) && (!u.search || /^\?\d+$/.test(u.search)));
  return u.href;
}
function statusRecord(s, label) {
  need(marker(label) && id(s.id) && s.url === `${origin}/@${people.poster}/${s.id}` &&
    s.visibility === 'direct' && !s.reblog && !s.in_reply_to_id && typeof s.content === 'string' &&
    s.content.includes(label) && s.account?.acct === people.poster && s.account.bot === false && id(s.account.id) &&
    s.mentions?.length === 1 && s.mentions[0].acct === people.recipient && id(s.mentions[0].id) && s.mentions[0].id !== s.account.id &&
    s.media_attachments?.length === 1);
  const m = s.media_attachments[0]; need(m.type === 'image' && id(m.id));
  return {statusId:s.id, posterId:s.account.id, recipientId:s.mentions[0].id, visibility:s.visibility, label,
    contentSha256:hash(s.content), mediaId:m.id, mediaURL:mediaURL(m.url), previewURL:mediaURL(m.preview_url)};
}
function sameRecord(original, observed) {
  for (const key of Object.keys(observed)) need(Object.hasOwn(original,key) && original[key] === observed[key]);
}
module.exports = {origin, people, custody, gate, id, pin, phaseOK, hash, marker, message, statusRecord, sameRecord};
