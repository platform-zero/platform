'use strict';
// Host-only child of the pinned namespace/relay supervisor. Credentials only
// on private stdin in response to a bounded grant request. stdout has labels
// and an oracle commitment in journey mode. Identity mode is a private
// exchange with the admitted host: enrollment seed / bearer never go in logs.
const fs = require('node:fs'), path = require('node:path');
const {fresh, launch, need} = require('./guest_multi_origin.cjs');
const C = require('./guest_seafile_contract.cjs');
const {origins, runSeafile} = require('./guest_seafile_phase.cjs');
const {installJournal} = require('./guest_seafile_journal.cjs');
const {O_RDONLY,O_DIRECTORY,O_NOFOLLOW,O_EXCL,O_CREAT,O_WRONLY} = fs.constants;

function records(root) {
  need(typeof root === 'string' && path.isAbsolute(root) && root === fs.realpathSync(root));
  const dir = fs.openSync(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
  try {
    const d = fs.fstatSync(dir); need(d.uid === process.getuid() && (d.mode & 0o7777) === 0o700);
    const file = `/proc/self/fd/${dir}/seafile-source.json`;
    return {
      absent:()=>need(!fs.lstatSync(file,{throwIfNoEntry:false})),
      entries:()=>fs.readdirSync(`/proc/self/fd/${dir}`).sort(),
      journal() {
        for(const action of ['create','upload','share']) {
          const fd=fs.openSync(`/proc/self/fd/${dir}/seafile-${action}.intent`,O_RDONLY|O_NOFOLLOW|fs.constants.O_NONBLOCK);
          try {
            const s=fs.fstatSync(fd), expected=Buffer.from('seafile-install-v1\n'+action+'\n');
            need(s.isFile() && s.uid===process.getuid() && s.nlink===1 && (s.mode&0o7777)===0o600 && s.size===expected.length);
            need(fs.readFileSync(fd).equals(expected));
          } finally {fs.closeSync(fd);}
        }
      },
      read(pin) {
        need(C.hex(pin)); const fd = fs.openSync(file,O_RDONLY|O_NOFOLLOW|fs.constants.O_NONBLOCK);
        try {
          const s = fs.fstatSync(fd); need(s.isFile() && s.uid === process.getuid() && s.nlink === 1 &&
            (s.mode & 0o7777) === 0o600 && s.size > 0 && s.size < 1024);
          const raw = fs.readFileSync(fd); need(raw.length === s.size && C.digest(raw) === pin); return JSON.parse(raw);
        } finally {fs.closeSync(fd);}
      },
      save(oracle) {
        need(C.keys(oracle,['binding','repo','fileUuid','sha256']) && C.hex(oracle.binding) &&
          C.uuid(oracle.repo) && C.uuid(oracle.fileUuid) && C.hex(oracle.sha256));
        const raw = Buffer.from(JSON.stringify(oracle)+'\n');
        const fd = fs.openSync(file,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0o600);
        try {fs.writeFileSync(fd,raw);fs.fsyncSync(fd);} finally {fs.closeSync(fd);}
        fs.fsyncSync(dir); return C.digest(raw);
      }, close:()=>fs.closeSync(dir),
    };
  } catch (_) {fs.closeSync(dir);throw Error('seafile-records');}
}
// Same read-only gate at the worker boundary (before ANY issuer credential) and
// inside the journey driver. It can check a source, never create a journal or
// report a browser observation. Neither packet contains credentials or terms.
function admitSource(packet,store) {
  need(C.keys(packet,['phase','site','actors','records','sourcePin']));
  const {phase,site,actors,sourcePin}=packet, binding=C.actorPin(site,actors);
  if (phase==='install') {need(sourcePin===null && store.entries().length===0);return null;}
  need(['reboot','restore'].includes(phase) && C.hex(sourcePin) &&
    store.entries().join(',')==='seafile-create.intent,seafile-share.intent,seafile-source.json,seafile-upload.intent');
  store.journal();const original=store.read(sourcePin);
  need(C.input({site,actors,phase,original,journal:null})===binding);
  return original;
}
function sourceOnly() {
  need(process.argv.length===3 && process.getuid()!==0 && [0,1].every(fd=>fs.fstatSync(fd).isFIFO()));
  const buf=Buffer.alloc(4097);let n=0,got;
  while(n<buf.length && (got=fs.readSync(0,buf,n,buf.length-n,null))) n+=got;
  need(n>0 && n<buf.length);const packet=JSON.parse(buf.subarray(0,n)),store=records(packet.records);
  try {admitSource(packet,store);} finally {store.close();}
  process.stdout.write('seafile-source-checked\n');
}
async function main() {
  if(process.argv[2]==='--check-source') {sourceOnly();return;}
  const [modulePath, elf, mode] = process.argv.slice(2);
  need(process.argv.length === 5 && process.getuid() !== 0 && ['journey','untrusted','identity'].includes(mode));
  for (const fd of [0,1]) {const s=fs.fstatSync(fd); need(s.isFIFO() || s.isSocket());}
  need(fs.readdirSync('/sys/class/net').includes('lo') &&
    fs.readFileSync('/proc/net/dev','utf8').trim().split('\n').slice(2).map(line=>line.split(':')[0].trim()).join(',') === 'lo');
  need([modulePath,elf].every(p=>path.isAbsolute(p) && p === fs.realpathSync(p)) && path.basename(modulePath)==='playwright');
  process.umask(0o077);
  const send = packet=>process.stdout.write(JSON.stringify(packet)+'\n');
  const lines = require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
  const recv = async()=>{const s=(await lines.next()).value;need(typeof s === 'string' && s.length <= 12288);return JSON.parse(s);};
  if (mode === 'untrusted') {
    const browser = await launch(modulePath,elf,origins);
    try {
      for (const o of origins) await fresh(browser,[o],o,(u,m)=>u.href===o+'/' && m==='GET',async p=>{
        let denied=false;try {await p.goto(o+'/');} catch(e){denied=String(e.message).includes('net::ERR_CERT_AUTHORITY_INVALID');} need(denied);
      });
    } finally {await browser.close();}
    send({untrusted:'three-private-origins'});return;
  }
  const packet=await recv();
  if (mode === 'identity') {
    const {witness} = require('./guest_seafile_identity.cjs');
    const browser = await launch(modulePath,elf,origins);
    let result;
    try {
      result = await witness(browser,packet,async(grant,detail={})=>{
        send({role:packet.role,grant,...detail});const answer=await recv();need(C.keys(answer,['value']));return answer.value;
      });
    } finally {await browser.close();}
    send(result);return;
  }
  await journey(packet,()=>launch(modulePath,elf,origins),send,recv);
}
async function journey(packet,open,send,recv) {
  need(C.keys(packet,['phase','site','actors','records','sourcePin']));
  const {phase,site,actors,sourcePin} = packet, first=phase==='install';
  need(first ? sourcePin === null : ['reboot','restore'].includes(phase) && C.hex(sourcePin));
  const store = records(packet.records);
  let j, browser;
  try {
    const original=admitSource(packet,store);
    if (first) j=installJournal(packet.records,phase);
    const journal=j?.spend;
    C.input({phase,site,actors,original,journal});
    browser=await open();
    const custody=async(role,grant)=>{
      need(C.roles.includes(role) && ['enrolled-password','original-otp','seafile-password'].includes(grant));
      send({role,grant});const answer=await recv();need(C.keys(answer,['value']));return answer.value;
    };
    const r=await runSeafile({browser,phase,site,actors,original,journal,custody});
    await browser.close();browser=null;
    store.journal();const pin=first?store.save(r.oracle):sourcePin;
    need(JSON.stringify(r.oracle) === JSON.stringify(store.read(pin)));
    send({fileOracleSha256:pin,gateway:r.gateway,reader:r.reader,outsider:r.outsider,anonymous:r.anonymous});
  } finally {try {if (browser) await browser.close();} finally {j?.close();store.close();}}
}
if(require.main===module) main().catch(e=>{
  const label=/^seafile-(?:identity-(?:mail-(?:session-(?:absent|unbound)|link|not-requested|no-response|issuer-response|confirmation-required|continuation|callback|return|chain)|gateway|account)|admission|(?:owner|reader|anonymous|outsider)-(?:session|gateway|profile(?:-body|-binding|-render|-reply|-close)?)|create|upload(?:-ticket-reply|-ticket-binding|-transfer|-ack|-render|-listing)?|sharing(?:-row|-dialog|-tab|-list|-empty|-search|-recipient|-permission|-submit|-acl)?|owner-read|reader-read|outsider-denial)$/.test(e?.message)?e.message:'seafile-driver-refused';
  const out=fs.fstatSync(1); if (out.isFIFO() || out.isSocket()) process.stdout.write(JSON.stringify({failureStage:label})+'\n');
  else process.stderr.write(label+'\n'); process.exitCode=1;
}).finally(()=>process.stdin.destroy());
module.exports={records,journey};
