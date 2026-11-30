"""Private disposable byte fixtures only: never enroll, encode a real notice or start a service."""
from contextlib import ExitStack
import builtins
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import operator_policy as op
import stopped_tree as st
import state
import component

REV='1'*40
FIX=b'P0-COMMISSION-V4\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nseafile-reader=filesreader\nseafile-outsider=filesoutsider\ncontrol only\n'


class Controls(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.d=Path(tmp.name)
        self.work=self.d/'seafile-component-unit';self.adm=self.d/(self.work.name+'.admission');self.offer=self.d/(self.work.name+'.install-policy')

    def put(self,p,raw):
        with os.fdopen(os.open(p,os.O_EXCL|os.O_CREAT|os.O_WRONLY,0o600),'wb') as f:f.write(raw)

    def take(self,required=False,approved=FIX):
        pin=op.sha(op.receipt(self.work,REV,op.sha(approved)))
        with op.slot_custody(self.work) as fd:return op.install_input(fd,self.work,REV,pin,qbt_required=required)

    def test_cli_separates_public_admission_from_slot_and_private_input(self):
        base=['component.py','admit',REV,str(self.d),str(self.d),str(self.work)];pin=op.sha(FIX)
        buf=io.TextIOWrapper(io.BytesIO())
        with patch.object(component,'admit') as public,patch.object(component,'scope',side_effect=AssertionError('unexpected scope')),patch.object(sys,'stdout',buf),patch('resource.setrlimit'):
            with patch.object(sys,'argv',base+['--approved-policy-sha256',pin]):component.main()
            self.assertTrue(buf.buffer.getvalue()==op.receipt(self.work,REV,pin));self.assertEqual(public.call_count,1)
            for tail in ([],['--fresh-slot-approved'],['--admission-sha256',pin],['--slot-and-notice-approved'],['--fresh-slot-approved','--approved-policy-sha256',pin]):
                with patch.object(sys,'argv',[base[0],'fresh',*base[2:],*tail]),self.assertRaisesRegex(op.Refusal,'^operation$'):component.main()
            self.assertEqual(public.call_count,1);self.assertFalse(list(self.d.iterdir()))

    def test_separate_prior_binding_no_missing_or_changed_input(self):
        with self.assertRaisesRegex(op.Refusal,'^custody-file-unavailable$'):self.take()
        self.put(self.adm,op.receipt(self.work,REV,op.sha(FIX)))
        with self.assertRaisesRegex(op.Refusal,'^custody-file-unavailable$'):self.take()
        self.put(self.offer,FIX+b'changed')
        with self.assertRaisesRegex(op.Refusal,'^changed-install-policy$'):self.take()
        # Even replacement of BOTH local input files cannot change the prior admission.
        self.adm.unlink();self.put(self.adm,op.receipt(self.work,REV,op.sha(FIX+b'changed')))
        with self.assertRaisesRegex(op.Refusal,'^prior-policy-admission$'):self.take()
        self.assertFalse(self.work.exists());self.assertFalse(list(self.d.glob('*.spent')))

    def test_canonical_bytes_both_decisions_pass_through_no_default(self):
        for data in (FIX,FIX.replace(b'not-accepted',b'accept-notice')):
            self.work=self.d/('seafile-component-'+op.sha(data)[:8]);pin=op.sha(data)
            self.put(self.d/(self.work.name+'.admission'),op.receipt(self.work,REV,pin));self.put(self.d/(self.work.name+'.install-policy'),data)
            if data==FIX:
                with self.assertRaisesRegex(op.Refusal,'^selected-release-requires-operator-acceptance$'):self.take(True)
            got=self.take(data!=FIX,approved=data); self.assertTrue(got==(pin,data))
            with self.assertRaisesRegex(op.Refusal,'^used-attempt$'):self.take()
            self.assertFalse(any(self.work.iterdir()))

    def test_only_unchanged_private_bytes_cross_enroll_stdin_once(self):
        pin=op.sha(FIX);self.put(self.adm,op.receipt(self.work,REV,pin));self.put(self.offer,FIX)
        approved,data=self.take();b=self.d/'release';(self.work/'inputs').mkdir()
        def external(*args,input):
            self.assertEqual(args,(state.TOOLS/'site-commission','enroll',self.work,b/'site-policy.list'))
            self.assertTrue(input is data and input==FIX);self.put(self.work/'commission.policy',input)
        with patch.object(state,'SITE',self.work),patch.object(state,'run',side_effect=external) as shell:
            with self.assertRaisesRegex(op.Refusal,'^changed-install-policy$'):state.enroll_install(b,data+b'!',approved)
            state.enroll_install(b,data,approved)
            with self.assertRaisesRegex(op.Refusal,'^existing-commission$'):state.enroll_install(b,data,approved)
            self.assertEqual(shell.call_count,1)

    def test_reused_bytes_other_attempt_or_substituted_admission(self):
        pin=op.sha(FIX);self.put(self.offer,FIX);self.put(self.adm,op.receipt(self.work,REV,pin));self.take()
        prev=self.work;self.work=self.d/'seafile-component-second';self.put(self.d/(self.work.name+'.install-policy'),FIX)
        adm=self.d/(self.work.name+'.admission')
        for wrong in (op.receipt(prev,REV,pin),op.receipt(self.work,'2'*40,pin)):
            self.put(adm,wrong)
            with self.assertRaisesRegex(op.Refusal,'^prior-policy-admission$'):self.take()
            adm.unlink()
        self.put(adm,op.receipt(self.work,REV,pin))
        with self.assertRaisesRegex(op.Refusal,'^policy-already-spent$'):self.take()

    def test_exact_owner_email_and_ordered_roles_and_text(self):
        for a,b in ((b'labowner',b'other'),(b'.invalid',b'.home.arpa'),(b'filesreader',b'filesoutsider'),(b'filesoutsider',b'filesreader'),
                    (b'V4',b'V3'),(b'private-delivery',b'off'),(b'not-accepted',b'true'),(b'control only',b''),(b'control only',b'<>'),(b'control only',b'\xff')):
            data=FIX.replace(a,b)
            with self.assertRaises(op.Refusal):op.checked(data,op.sha(data),qbt_required=False)

    def test_unsafe_policy_fd_types_alias_modes_sizes_fail_closed(self):
        self.put(self.adm,op.receipt(self.work,REV,op.sha(FIX)));other=self.d/'other';self.put(other,FIX)
        for create in (lambda:self.offer.symlink_to(other),lambda:os.link(other,self.offer),lambda:os.mkfifo(self.offer),
                       lambda:self.put(self.offer,b'0'*(op.MAX_POLICY+1)),lambda:(self.put(self.offer,FIX),self.offer.chmod(0o644))):
            create()
            with self.assertRaises(op.Refusal):self.take()
            self.offer.unlink();self.assertFalse(self.work.exists())

    def test_leased_recovery_never_reads_policy_and_checks_original_source(self):
        src,dst=[self.d/s for s in ('src','dst')]
        for d in (src,dst):
            d.mkdir();(d/'inputs').mkdir()
            for name,data in (('commission.policy',FIX),('inputs/fixture-terms.md',FIX.split(b'\n',7)[-1])):
                p=d/name;self.put(p,data);p.chmod(0o400)
        install=st.tree(src);pin=op.sha(FIX)
        with ExitStack() as stack:
            a,b=[stack.enter_context(st.policy_seals(p,pin)) for p in (src,dst)]
            original=builtins.open
            def read(path,*args,**kwargs):
                if str(path).startswith('/proc/self/fd/') and len(str(path).split('/'))==5:raise AssertionError('content-open-in-recovery')
                return original(path,*args,**kwargs)
            with patch('builtins.open',read),patch.object(os,'pread',side_effect=AssertionError('policy-read')):
                st.verify_unchanged(src,install,a);st.verify_copy(src,dst,install,install,a,b);st.verify_unchanged(src,install,a)
                (src/'commission.policy').rename(src/'old');self.put(src/'commission.policy',FIX)
                with self.assertRaisesRegex(st.Refusal,'^original-policy-lease$'):st.verify_unchanged(src,install,a)

if __name__=='__main__':unittest.main()
