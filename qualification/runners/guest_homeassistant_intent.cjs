'use strict';
// Host's exclusive disposable-site lease and protected phase directory required.
// An intent (including a partial one) is not a completion or consent receipt.
const fs=require('node:fs'), path=require('node:path');
const {need}=require('./guest_multi_origin.cjs');
const {O_DIRECTORY,O_NOFOLLOW,O_RDONLY,O_CREAT,O_EXCL,O_WRONLY}=fs.constants;
const human=['owner-creation','core-settings','integration','analytics-choice','regular-account','regular-credential'];
function spend(root,phase,action) {
  need(phase==='install' && [...human,'reading-check'].includes(action) && path.isAbsolute(root) && fs.realpathSync(root)===root);
  const dir=fs.openSync(root,O_DIRECTORY|O_NOFOLLOW|O_RDONLY);
  try {
    const st=fs.fstatSync(dir);need(st.uid===process.getuid() && (st.mode&0o7777)===0o700);
    const fd=fs.openSync(`/proc/self/fd/${dir}/ha-${action}.intent`,O_NOFOLLOW|O_CREAT|O_EXCL|O_WRONLY,0o600);
    try {fs.writeFileSync(fd,'ha-install-v1\n'+action+'\n');fs.fsyncSync(fd);} finally{fs.closeSync(fd);}
    fs.fsyncSync(dir);
  }finally{fs.closeSync(dir);}
}
module.exports={spend};
