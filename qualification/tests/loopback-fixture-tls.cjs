'use strict';
// Test-only private scratch TLS materials. Call only in the no-NIC fixture namespace.
const crypto=require('node:crypto'),fs=require('node:fs'),tls=require('node:tls'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const make=(bin,args)=>execFileSync(bin,args,{stdio:'ignore',timeout:8000});

function tlsFixture(name,{trust=true}={}) {
  if(!/^[a-z0-9][a-z0-9.-]*\.(?:test|home\.arpa)$/.test(name) || process.env.HOME!=='/tmp')throw Error('fixture inputs refused');
  const dir=fs.mkdtempSync('/tmp/p0-entry.');
  const file=n=>path.join(dir,n);
  try {
    fs.writeFileSync(file('extensions'),`[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:${name}\n`);
    make('/usr/bin/openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-days','1',
      '-subj','/CN=isolated fixture authority','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign',
      '-keyout',file('ca.key'),'-out',file('ca.pem')]);
    make('/usr/bin/openssl',['req','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-subj','/CN='+name,
      '-keyout',file('leaf.key'),'-out',file('leaf.csr')]);
    make('/usr/bin/openssl',['x509','-req','-in',file('leaf.csr'),'-CA',file('ca.pem'),'-CAkey',file('ca.key'),'-set_serial','2',
      '-days','1','-extfile',file('extensions'),'-extensions','leaf','-out',file('leaf.pem')]);
    if(trust) {
      const db=path.join(process.env.HOME,'.pki','nssdb');
      fs.mkdirSync(db,{mode:0o700,recursive:true});
      make('/usr/bin/certutil',['-N','-d','sql:'+db,'--empty-password']);
      make('/usr/bin/certutil',['-A','-d','sql:'+db,'-n','isolated fixture CA','-t','C,,','-i',file('ca.pem')]);
    }
    return {ca:fs.readFileSync(file('ca.pem')),cert:fs.readFileSync(file('leaf.pem')),key:fs.readFileSync(file('leaf.key'))};
  }finally{fs.rmSync(dir,{recursive:true});}
}

function verifyFixture(name,port,fixture) {
  const pin=new crypto.X509Certificate(fixture.cert).fingerprint256;
  return new Promise((resolve,reject)=>{
    const sock=tls.connect({host:'127.0.0.1',port,servername:name,ca:fixture.ca,rejectUnauthorized:true});
    sock.once('error',reject);
    sock.setTimeout(4000,()=>sock.destroy(Error('TLS check timed out')));
    sock.once('secureConnect',()=>{
      const cert=sock.getPeerX509Certificate();
      if(!sock.authorized || cert?.checkHost(name,{subject:'never'})!==name || cert?.fingerprint256!==pin) {
        sock.destroy(Error('TLS check refused'));return;
      }
      sock.end();resolve();
    });
  });
}

module.exports={tlsFixture,verifyFixture};
