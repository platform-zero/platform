"""Disposable local directory controls ONLY. No bundle, engine, mail, site or browser."""
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import component
import stopped_tree as st
from admission import Refusal
from state import verified_credentials


def local_tool(*args):
    # Even on failure don't dump a path, attribute name/value, or ACL listing.
    status = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=10).returncode
    if status: raise AssertionError('disposable-filesystem-tool-refused')


class Copies(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.src, self.dst = [Path(tmp.name)/n for n in ('src','dst')]
        self.src.mkdir(mode=0o700); self.dst.mkdir(mode=0o700)

    def copy(self):
        pin = st.tree(self.src)
        local_tool('/usr/bin/rsync', '-aHAX', '--numeric-ids', str(self.src)+'/', str(self.dst)+'/')
        st.verify_copy(self.src, self.dst, pin, pin)
        return pin

    def test_visible_xattrs_on_root_and_file_and_unchanged_source(self):
        f = self.src/'f'; f.write_bytes(b'fixture'); (self.src/'link').symlink_to('f')
        attr = 'user.copy-control'
        for p in (self.src, f): os.setxattr(p, attr, b'\x00\xff')
        pin = self.copy()
        for p in (self.dst, self.dst/'f'):
            os.setxattr(p, attr, b'\xff\x00')
            with self.assertRaisesRegex(Refusal, '^copy-integrity$'):
                st.verify_copy(self.src, self.dst, pin, pin)
            self.assertTrue(st.tree(self.src)==pin)
            os.setxattr(p, attr, b'\x00\xff')
        st.verify_copy(self.src, self.dst, pin, pin)

    def test_access_and_default_acls_not_just_mode(self):
        f = self.src/'f'; f.touch(mode=0o600)
        def acl(p, spec): local_tool('/usr/bin/setfacl', '-m', spec, p)
        acl(f, 'u:12345:r--,m::r--'); acl(self.src, 'd:u:12345:r-x,d:m::r-x')
        pin = self.copy(); t = self.dst/'f'; mode = t.stat().st_mode
        acl(t, 'u:12345:---,m::r--'); self.assertEqual(t.stat().st_mode,mode)
        with self.assertRaisesRegex(Refusal, '^copy-integrity$'): st.verify_copy(self.src,self.dst,pin,pin)
        acl(t, 'u:12345:r--,m::r--'); st.verify_copy(self.src,self.dst,pin,pin)
        acl(self.dst, 'd:u:12345:r--,d:m::r-x')
        with self.assertRaisesRegex(Refusal, '^copy-integrity$'): st.verify_copy(self.src,self.dst,pin,pin)

    def test_equal_bytes_and_nlinks_but_different_hardlink_groups(self):
        for a,b in (('a','b'),('c','d')):
            (self.src/a).write_bytes(b'identical'); os.link(self.src/a,self.src/b)
        pin = self.copy()
        # {a,b},{c,d} -> {a,d},{c,b}; even the per-path link counts still match.
        for a,b in (('b','tmp'),('d','b'),('tmp','d')): (self.dst/a).rename(self.dst/b)
        with self.assertRaisesRegex(Refusal, '^copy-integrity$'): st.verify_copy(self.src,self.dst,pin,pin)

    def test_same_root_and_cross_path_and_external_aliases(self):
        f = self.src/'f'; f.write_bytes(b'fixture'); pin = self.copy()
        with self.assertRaisesRegex(Refusal, '^copy-inode-alias$'): st.verify_copy(self.src,self.src,pin,pin)
        alias = self.dst.parent/'alias'; alias.symlink_to(self.src, target_is_directory=True)
        with self.assertRaisesRegex(Refusal, '^tree-root$'): st.verify_copy(self.src,alias,pin,pin)
        os.link(f,self.dst/'other')
        with self.assertRaisesRegex(Refusal, '^tree-external-hardlink$'): st.verify_copy(self.src,self.dst,pin,pin)
        (self.dst/'other').unlink(); (self.dst/'other').symlink_to('../src/f')
        with self.assertRaisesRegex(Refusal, '^tree-link-scope$'): st.tree(self.dst)

    def test_copy_equality_does_not_substitute_for_sealed_source(self):
        (self.src/'f').touch(); pin = self.copy()
        for parent in (self.src,self.dst): os.setxattr(parent, 'user.fixture', b'changed')
        self.assertTrue(st.tree(self.src)==st.tree(self.dst))
        with self.assertRaisesRegex(Refusal, '^stopped-source-changed$'): st.verify_copy(self.src,self.dst,pin,pin)
        # The later stopped restart source may legitimately differ from the INSTALL copy.
        os.removexattr(self.dst,'user.fixture'); frozen = st.tree(self.src)
        st.verify_copy(self.src,self.dst,frozen,pin); (self.dst/'f').write_bytes(b'copy activity')
        st.verify_unchanged(self.src,frozen)
        os.removexattr(self.src,'user.fixture')
        with self.assertRaisesRegex(Refusal, '^stopped-source-changed$'): st.verify_unchanged(self.src,frozen)

    def test_unsupported_or_denied_metadata_and_budget_fail_closed(self):
        for name,err in (('listxattr',errno.EOPNOTSUPP),('getxattr',errno.EACCES)):
            with patch.object(os,name,side_effect=OSError(err,'not for diagnostics')):
                with self.assertRaisesRegex(Refusal,'^tree-attrs-unverifiable$'): st.tree(self.src)
        with patch.object(st,'MAX_SECONDS',0), self.assertRaisesRegex(Refusal,'^tree-time-budget$'): st.tree(self.src)
        (self.src/'f').write_bytes(b'abc')
        for key,label in (('MAX_FILE','tree-byte-budget'),('MAX_ENTRIES','tree-directory-budget'),('MAX_METADATA','tree-metadata-budget')):
            with patch.object(st,key,1), self.assertRaisesRegex(Refusal,'^'+label+'$'): st.tree(self.src)


class Boundaries(unittest.TestCase):
    def test_both_recovery_checks_precede_any_browser_handoff(self):
        rows=[[str(i),'login'+str(i),'fixture'+str(i),True,True,0,[['otp','1'*64],['password','2'*64]]] for i in range(3)]
        p={'actors':{r:{'subject':s,'login':u,'email':e} for r,(s,u,e,*_) in zip(('owner','reader','outsider'),rows)}}
        def raw(): return '\n'.join(json.dumps(r) for r in rows).encode()
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);work=Path(tmp.name)
        for name in ('sf-records','sf-files'):(work/name).mkdir()
        custody=component.browser_custody(work);native={r:str(i)*64 for i,r in enumerate(p['actors'])}
        p.update(nativeCredentialSha256={r:component.sha(v.encode()) for r,v in native.items()},policySha256='a'*64)
        for r,l,row in zip(p['actors'],component.LOGINS,rows):row[1]=p['actors'][r]['login']=l
        pin=verified_credentials(raw(),p)
        class AtHandoff(Exception): pass
        for phase in ('reboot','restore'):
            for stop in ('mail','subject','credential','none'):
                events=[]
                class ReadOnly:
                    def no_mail(self):
                        events.append('mail')
                        if stop=='mail': raise Refusal('new-mail-attempt')
                    def pod(self,*_,**kw):
                        events.append('issuer'); self_sql=kw['input']
                        if not self_sql.startswith(b'BEGIN TRANSACTION READ ONLY;'): raise AssertionError('not-read-only')
                        return raw()
                def boundary(_,first):
                    self.assertFalse(first); events.append('handoff'); raise AtHandoff()
                rows[1][0]='wrong' if stop=='subject' else '1'
                rows[1][-1][0][1]=('3' if stop=='credential' else '1')*64
                with patch.object(component,'listeners',boundary), patch.object(component,'run',side_effect=AssertionError('unexpected-process')):
                    with self.assertRaises(AtHandoff if stop=='none' else Refusal):
                        component.browser(ReadOnly(),phase,p,None,native, {}, {},original_issuer=pin,work=work,custody_pin=custody,approved='a'*64)
                expected=['mail'] if stop=='mail' else ['mail','issuer']
                self.assertEqual(events,expected+(['handoff'] if stop=='none' else []))

    def test_witness_writer_cannot_emit_an_appliance_phase_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); pin='0'*64
            def publish(label):
                fields={'file':pin,'identity':pin,**({'settledMail':pin} if label=='install' else {})}
                component.publish_component(root,label,None,'1'*40,{},pin,pin,pin,None,fields,pin)
            for label in ('install','restart','stopped-copy'):
                publish(label); data=json.loads((root/(label+'.component-witness')).read_bytes())
                self.assertTrue(component.component_header(label).items() <= data.items())
                self.assertIs(data['componentOnly'],True);self.assertEqual(data['schema'],'seafile-component-only-v3')
                self.assertEqual(data['treeFormat'],st.FORMAT)
                self.assertTrue({'case','phase','invocationId','phaseIntentSha256','assertions'}.isdisjoint(data))
            for invalid in ('reboot','restore','install-result.json','restore-result.json'):
                with self.assertRaisesRegex(Refusal,'^component-stage$'): publish(invalid)
            self.assertEqual({p.name for p in root.iterdir()},{s+'.component-witness' for s in ('install','restart','stopped-copy')})


if __name__=='__main__': unittest.main()
