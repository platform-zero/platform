'use strict';
// Host-owned, case-local breadcrumb for timeout diagnostics. Never pass app text here.
const fs=require('node:fs');
const path=require('node:path');
function clientMarker(product){
  if(process.env.PW_FULL_FAILURE_STEP!==product)return ()=>{};
  const file=path.join(process.env.PW_SITE,'client-phase');
  return stage=>{
    if(!/^[a-z][a-z-]{0,39}$/.test(stage))throw Error('invalid client stage');
    const {O_WRONLY,O_CREAT,O_TRUNC,O_NOFOLLOW}=fs.constants;
    const fd=fs.openSync(file,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0o600);
    try{fs.writeFileSync(fd,stage+'\n');}finally{fs.closeSync(fd);}
  };
}
function markClient(product,stage){clientMarker(product)(stage);}
module.exports={markClient,clientMarker};
