'use strict';
// Controller-owned directory, never a guest path. In particular there is no
// recovery operation for an intent whose corresponding server response was lost.
const fs = require('node:fs');
const path = require('node:path');
const {O_CREAT, O_EXCL, O_WRONLY, O_RDONLY, O_DIRECTORY, O_NOFOLLOW} = fs.constants;
const actions = new Set(['member-a-first-use','member-b-first-use','nonmember-first-use',
  'member-a-redeem','member-b-redeem','nonmember-redeem','home','publish','improve']);
function installJournal(root, phase) {
  if (phase !== 'install' || path.resolve(root) !== root || fs.realpathSync(root) !== root) throw Error('invalid-journal');
  const st = fs.lstatSync(root);
  if (!st.isDirectory() || st.uid !== process.getuid() || (st.mode & 0o7777) !== 0o700) throw Error('unsafe-journal');
  return action => {
    if (!actions.has(action)) throw Error('invalid-intent');
    const dir = fs.openSync(root, O_DIRECTORY | O_NOFOLLOW | O_RDONLY);
    try {
      const current = fs.fstatSync(dir);
      if (current.dev !== st.dev || current.ino !== st.ino || current.uid !== st.uid || current.mode !== st.mode) throw Error('journal-changed');
      const fd = fs.openSync(`/proc/self/fd/${dir}/${action}.intent`, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600);
      try { fs.writeFileSync(fd, 'wiki-install-v1\n' + action + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      fs.fsyncSync(dir);
    } finally { fs.closeSync(dir); }
  };
}
module.exports = {installJournal};
