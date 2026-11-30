'use strict';
const {launch,fresh,need} = require('./guest_multi_origin.cjs');
const {origin} = require('./guest_mastodon_contract.cjs');
const {mastodonPhase} = require('./guest_mastodon_phase.cjs');
const [modulePath,chromium,mode] = process.argv.slice(2);
async function run() {
  need(mode === 'untrusted' || mode === 'run');
  const browser = await launch(modulePath,chromium,[origin]);
  try {
    if (mode === 'untrusted') {
      const url = origin+'/auth/sign_in';
      await fresh(browser,[origin],origin,(u,m,t,main)=>u.href===url && m==='GET' && t==='Document' && main,async page=>{
        try { await page.goto(url); throw Error('unexpected trust'); }
        catch (e) { need(String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID')); }
      });
      process.stdout.write('{"untrusted":true}\n'); return;
    }
    // Only the sealed single-origin transport supplies this protected pipe.
    let size = 0; const parts = [];
    for await (const part of process.stdin) { size += part.length; need(size <= 4096); parts.push(part); }
    const {phase,root,originalPin,secrets} = JSON.parse(Buffer.concat(parts));
    const result = await mastodonPhase({browser,phase,root,originalPin,password:r=>secrets[r]});
    process.stdout.write(JSON.stringify(result)+'\n');
  } finally { await browser.close(); }
}
run().catch(()=>{ process.exitCode=1; });
