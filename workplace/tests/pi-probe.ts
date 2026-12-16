// Isolated no-model smoke test. Use only with a fresh temporary HOME and no grants.
import type { ExtensionAPI } from '@earendil-works/pi-coding-agent';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
export default function probe(pi: ExtensionAPI) {
  pi.on('session_start',()=>{
    const names=pi.getAllTools().filter(t=>t.sourceInfo.path.endsWith('/workplace.ts')).map(t=>t.name);
    if(names.length!==63 || !names.includes('matrix_reply') || !names.includes('searxng_search') ||
       !names.every(name=>pi.getActiveTools().includes(name))) throw Error('native tools not active');
    writeFileSync(join(process.env.HOME!,'tool-count'),String(names.length),{flag:'wx',mode:0o600});
  });
}
