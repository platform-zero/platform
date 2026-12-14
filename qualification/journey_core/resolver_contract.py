"""Isolated DNS/TLS fixture; never install a certificate in the operator's profile."""
import os
from pathlib import Path
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from disposable_vm import install_site_trust
from journey_routes import host


def main():
    work = Path.home().resolve(strict=True)
    if (os.geteuid()==0 or not work.parent.match('/dev/shm/p0-dns-test.????????') or
            work.name!='client' or any(work.iterdir()) or os.environ.get('PW_JOURNEY_SITE')!='isolated-test' or
            {name for _,name in socket.if_nameindex()}!={'private0','lo'}):
        raise RuntimeError('use resolver-contract.sh inside the test namespace')
    for name in ('files','office'):
        if socket.gethostbyname(host(name))!='192.0.2.7':
            raise RuntimeError('alternate resolver not active')
    def openssl(*args):
        subprocess.run(['openssl',*args],cwd=work,timeout=20,check=True,stderr=subprocess.DEVNULL)
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Test only',
            '-addext','basicConstraints=critical,CA:TRUE','-out','test-ca.pem','-keyout','ca.key')
    openssl('req','-newkey','rsa:2048','-nodes','-subj','/CN=files.journey.test',
            '-out','server.csr','-keyout','server.key')
    (work/'extensions').write_text('subjectAltName=DNS:files.journey.test\nextendedKeyUsage=serverAuth\n')
    openssl('x509','-req','-in','server.csr','-CA','test-ca.pem','-CAkey','ca.key','-CAcreateserial',
            '-days','1','-extfile','extensions','-out','server.pem')
    install_site_trust(work,['test'])
    subprocess.run(['node',HERE/'resolver-contract.cjs'],check=True,cwd=work,timeout=45)


if __name__=='__main__':
    main()
