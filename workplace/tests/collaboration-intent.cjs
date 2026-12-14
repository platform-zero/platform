'use strict';
const assert=require('node:assert/strict');
const {open}=require('node:fs/promises');
const {constants}=require('node:fs');
const path=require('node:path');

// Existing private controller directory, one per site, separate from user homes.
// Tags are pinned by setup. Never derive a tag from a message, clock or attempt number.
module.exports=async function reserve(directory,workflow,tag){
  assert(['research','review'].includes(workflow));
  assert.match(tag,/^[a-f0-9]{12}$/);
  const parent=await open(directory,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
  try{
    const info=await parent.stat();
    assert(info.uid===process.geteuid()&&!(info.mode&0o077));
    const marker=await open(path.join(`/proc/self/fd/${parent.fd}`,`${workflow}-${tag}.intent`),'wx',0o600);
    try{await marker.sync();}finally{await marker.close();}
    await parent.sync();
  }finally{await parent.close();}
};
