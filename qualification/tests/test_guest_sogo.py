"""Offline synthetic turns and opt-in boundaries. No mode calls a product, site or gate."""
import ast
import copy
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
S = runpy.run_path(str(HERE/'runners/guest_sogo.py'))
SITE, DAY, NONCE = 'a'*64, '20261122', '1234567890abcdef'
PEOPLE = {'owner':'b'*64,'outsider':'c'*64}  # generated format only


def original():
    o = dict(site=SITE,day=DAY,nonce=NONCE,draft='27',part='/SOGo/so/groupwriter/Mail/0/folderDrafts/27/2/worksheet.txt',
             draftText=S['sha'](f'Notes {NONCE}\nInventory notes {NONCE}'.encode()),attachment=S['sha'](f'Private inventory worksheet\n{NONCE}\n'.encode()))
    for k,folder,suffix in (('event','Calendar','ics'),('contact','Contacts','vcf')):
        uid='FF-1-2-3' if k=='event' else 'contact-'+NONCE+'.vcf'
        o[k] = dict(path=f'/SOGo/dav/groupwriter/{folder}/personal/'+uid+('.ics' if k=='event' else ''),uid=uid,etag='"rev"',sha256='d'*64)
    return o


class Pipe:
    def __init__(self,messages):
        self.messages=iter(messages);self.sent=[]
    def receive(self,_): return next(self.messages)
    def send(self,msg): self.sent.append(msg)


def script(phase,o):
    read=[{'actor':'owner'},{'actor':'outsider'},{'observed':o}]
    return ([{'actor':'owner'}]+[{'intent':a} for a in S['ACTIONS']] if phase=='install' else [])+read


class GuestSogo(unittest.TestCase):
    def test_install_journal_and_recovery_no_reissue(self):
        o=original()
        for phase in ('install','reboot','restore'):
            p=Pipe(script(phase,o));log=[]
            def journal(a):
                self.assertEqual([m['armed'] for m in p.sent if 'armed' in m],log)
                log.append(a)
            result=S['turn'](p,phase,SITE,NONCE,DAY,None if phase=='install' else o,PEOPLE,journal)
            self.assertEqual(result,o);self.assertEqual(log,list(S['ACTIONS']) if phase=='install' else [])
        p=Pipe(script('install',o))
        def lost(_):raise FileExistsError('retained intent')
        with self.assertRaises(FileExistsError):S['turn'](p,'install',SITE,NONCE,DAY,None,PEOPLE,lost)
        self.assertFalse(any('armed' in m for m in p.sent))
        p=Pipe([{'intent':'event'}]);
        with self.assertRaises(ValueError):S['turn'](p,'restore',SITE,NONCE,DAY,o,PEOPLE,self.fail)

    def test_refuses_replacement_id_etag_bytes_or_wrong_owner(self):
        o=original()
        for key,value in [('draft','28'),('event.path','/SOGo/dav/groupwriter/Calendar/personal/new.ics'),
            ('contact.etag','"new"'),('part',o['part'].replace('/2/','/3/')),('draftText','e'*64),('contact.sha256','e'*64),('attachment','f'*64),('site','f'*64)]:
            changed=copy.deepcopy(o);parts=key.split('.')
            if len(parts)==2:changed[parts[0]][parts[1]]=value
            else:changed[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                S['turn'](Pipe(script('restore',changed)),'restore',SITE,NONCE,DAY,o,PEOPLE,self.fail)
        with self.assertRaises(ValueError):
            S['turn'](Pipe([{'actor':'outsider'}]),'restore',SITE,NONCE,DAY,o,PEOPLE,self.fail)

    def test_custody_accepts_original_only_and_no_secret_handoff_on_recovery(self):
        frame=b'12345678-1234-4234-a123-123456789abc\n'+b'd'*64+b'\n'+b'e'*64+b'\n-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n'
        slots=b'b'*64+b'\n'+b'c'*64+b'\n';policy='d'*64
        binding,_,people=S['unpack'](frame+slots,'install',policy);self.assertEqual(people,PEOPLE)
        self.assertEqual(S['unpack'](frame,'restore',policy)[0],binding)
        for data,phase,pin in ((frame,'install',policy),(frame+slots,'reboot',policy),(frame,'restore','e'*64),(frame+slots.replace(b'c',b'b'),'install',policy)):
            with self.assertRaises(ValueError):S['unpack'](data,phase,pin)

    def test_proposals_on_isolated_public_sources_no_site(self):
        # Apply only into a scratch copy, never this worktree. No shared renderer, observer or runner is launched.
        proposals=sorted((HERE/'coordination/browser-audit/sogo-proposals').glob('*.patch'))
        self.assertEqual(len(proposals),3)
        with tempfile.TemporaryDirectory() as d:
            tmp=Path(d)
            for patch in proposals:
                for line in patch.read_text().splitlines():
                    if line.startswith('--- a/'):
                        rel=line[6:];dest=tmp/rel;dest.parent.mkdir(parents=True,exist_ok=True)
                        dest.write_bytes((ROOT/rel).read_bytes())
                subprocess.run(['git','apply','--whitespace=error',str(patch)],cwd=tmp,check=True,capture_output=True)
            for file in tmp.rglob('*.sh'):subprocess.run(['bash','-n',str(file)],check=True)
            for file in tmp.rglob('*.py'):ast.parse(file.read_bytes())
            # Exercise the proposed compiler's public record encoder. Keep qBittorrent NOT accepted.
            notice=tmp/'notice';notice.write_text('Offline plain text only.\n')
            def encode(*opts,login='labowner'):
                policy=tmp/'policy';policy.unlink(missing_ok=True)
                rc=subprocess.run([sys.executable,'-IB',str(tmp/'image/commission-policy.py'),'--owner-login',login,
                    '--owner-email',login+'@p0.invalid','--planka-notice',str(notice),*opts,str(policy)],capture_output=True).returncode
                return rc,policy.read_text() if policy.exists() else ''
            rc,off=encode();self.assertEqual(rc,0);self.assertNotIn('private-drafts',off)
            rc,on=encode('--sogo-private-drafts');self.assertEqual(rc,0);self.assertIn('P0-COMMISSION-SOGO1\n',on)
            self.assertIn('qbittorrent=not-accepted\nsogo=private-drafts\n',on)
            for args in [('--sogo-private-drafts','--private-owner-mail'),('--sogo-private-drafts','--seafile-roster','reader','visitor')]:
                self.assertNotEqual(encode(*args)[0],0)
            self.assertNotEqual(encode('--sogo-private-drafts',login='groupwriter')[0],0)
            # Pass no actor, VM, socket or image to the gate. Even an opted-in release still needs coordinator review.
            parsed=ast.parse((tmp/'qualification/runners/appliance_keycloak_case.py').read_text())
            pin=next(n.value for n in parsed.body if isinstance(n,ast.Assign) and getattr(n.targets[0],'id',None)=='SOGO_REVIEWED_IMAGE')
            self.assertIsNone(ast.literal_eval(pin))
