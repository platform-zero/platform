'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {need} = require('./guest_multi_origin.cjs');
const {O_DIRECTORY,O_RDONLY,O_WRONLY,O_NOFOLLOW,O_EXCL,O_CREAT} = fs.constants;
const actions = ['create','upload','share'];

// Caller keeps the exclusive phase lease. A partial intent is terminal for
// this site. Journal labels contain no repo ID, address, token or file data.
function installJournal(root, phase) {
  need(phase === 'install' && path.isAbsolute(root) && root === fs.realpathSync(root));
  const dir = fs.openSync(root,O_DIRECTORY|O_RDONLY|O_NOFOLLOW);
  let index = 0;
  try {
    const st = fs.fstatSync(dir);
    need(st.uid === process.getuid() && (st.mode & 0o7777) === 0o700);
    const entry = a => `/proc/self/fd/${dir}/seafile-${a}.intent`;
    for (const a of actions) need(!fs.lstatSync(entry(a),{throwIfNoEntry:false}));
    return {
      spend(a) {
        need(index >= 0 && index < actions.length && a === actions[index]);
        const next = index + 1; index = -1;
        const fd = fs.openSync(entry(a),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0o600);
        try { fs.writeFileSync(fd,'seafile-install-v1\n'+a+'\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        fs.fsyncSync(dir); index = next;
      },
      close() { need(index !== -2); index = -2; fs.closeSync(dir); },
    };
  } catch (e) { fs.closeSync(dir); throw Error('seafile-journal-refused'); }
}
module.exports = {installJournal};
