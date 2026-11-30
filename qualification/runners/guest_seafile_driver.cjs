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
async function main() {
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
  need(C.keys(packet,['phase','site','actors','records','sourcePin']));
  const {phase,site,actors,sourcePin} = packet, first=phase==='install';
  need(first ? sourcePin === null : ['reboot','restore'].includes(phase) && C.hex(sourcePin));
  const store = records(packet.records);
  let j, browser;
  try {
    if (first) {store.absent();j=installJournal(packet.records,phase);}
    const original=first?null:store.read(sourcePin), journal=j?.spend;
    C.input({phase,site,actors,original,journal});
    browser=await launch(modulePath,elf,origins);
    const custody=async(role,grant)=>{
      need(C.roles.includes(role) && ['enrolled-password','original-otp','seafile-password'].includes(grant));
      send({role,grant});const answer=await recv();need(C.keys(answer,['value']));return answer.value;
    };
    const r=await runSeafile({browser,phase,site,actors,original,journal,custody});
    await browser.close();browser=null;
    const pin=first?store.save(r.oracle):sourcePin;
    need(JSON.stringify(r.oracle) === JSON.stringify(store.read(pin)));
    send({fileOracleSha256:pin,gateway:r.gateway,reader:r.reader,outsider:r.outsider,anonymous:r.anonymous});
  } finally {try {if (browser) await browser.close();} finally {j?.close();store.close();}}
}
if(require.main===module) main().catch(e=>{
  const label=/^seafile-(?:admission|(?:owner|reader|anonymous|outsider)-(?:session|gateway|profile(?:-body|-binding|-render|-reply|-close)?)|create|upload|sharing|owner-read|reader-read|outsider-denial)$/.test(e?.message)?e.message:'seafile-driver-refused';
  const out=fs.fstatSync(1); if (out.isFIFO() || out.isSocket()) process.stdout.write(JSON.stringify({failureStage:label})+'\n');
  else process.stderr.write(label+'\n'); process.exitCode=1;
}).finally(()=>process.stdin.destroy());
module.exports={records};
