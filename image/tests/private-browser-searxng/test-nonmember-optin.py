"""Run only via check-nonmember-proposals.sh, on patched temporary public sources."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'image'))
transport=runpy.run_path(str(ROOT/'image/test-private-browser-transport.py'))
guest=runpy.run_path(str(ROOT/'qualification/runners/appliance_keycloak_case.py'))
actor=transport['search_actor_helper']()


class OptIn(unittest.TestCase):
    def test_opt_in_not_a_notice_default_or_other_roster(self):
        sh=(ROOT/'image/guest/site-commission.sh').read_text()
        parser='set -eu; export LC_ALL=C; fail() { exit 1; }; declare -A people; '+sh.split('declare -A people\n',1)[1].split('has_site_history()',1)[0]
        parser+='\nvalidate "$1"; printf "%s %s %s" "$search_roster" "$wiki_roster" "$seafile_roster"'
        with tempfile.TemporaryDirectory() as d:
            note=Path(d)/'notice'; note.write_text('searxng-nonmember=searchvisitor\n') # never a selector
            out=Path(d)/'new.policy'
            gen=[sys.executable,'-IB',ROOT/'image/commission-policy.py','--owner-login','labowner','--owner-email',
                 'labowner@p0.invalid','--planka-notice',note]
            for opts,result in [([],b'off off off'),(['--private-owner-mail'],b'off off off'),
                    (['--private-owner-mail','--wiki-roster','wikieditora','wikieditorb','wikivisitor'],b'off enrolled off'),
                    (['--private-owner-mail','--seafile-roster','filereader','filevisitor'],b'off off enrolled'),
                    (['--private-owner-mail','--searxng-nonmember'],b'enrolled off off')]:
                subprocess.run([*gen,*opts,out],check=True); self.assertIn(b'qbittorrent=not-accepted\n',out.read_bytes())
                self.assertEqual(subprocess.check_output(['bash','-c',parser,'--',out]),result)
                if opts[-1:]==['--searxng-nonmember']:
                    original=out.read_bytes(); actor['opted_in'](original,actor['sha'](original))
                    self.assertNotEqual(subprocess.run([*gen,'--private-owner-mail',out],capture_output=True).returncode,0)
                    self.assertEqual(original,out.read_bytes())
                    for bad in (original.replace(b'searchvisitor',b'labowner'),
                                original.replace(b'SEARXNG-V1',b'V5'), original.replace(b'SEARXNG-V1',b'SEARXNG-V2'),
                                original.replace(b'searxng-nonmember=',b'wiki-nonmember=')):
                        out.write_bytes(bad)
                        self.assertNotEqual(subprocess.run(['bash','-c',parser,'--',out]).returncode,0)
                out.unlink()
            for extra in [[],['--private-owner-mail','--seafile-roster','reada','deniedb']]:
                self.assertNotEqual(subprocess.run([*gen,'--searxng-nonmember',*extra,out],capture_output=True).returncode,0)
                self.assertFalse(out.exists())

    def test_perl_prelude_accepts_only_fixed_actor_frame(self):
        wire=(ROOT/'image/tests/private-browser-transport.sh').read_text()
        code=wire[wire.index('my $search_actor ='):wire.index('my $mail_opened =')]
        setup="use strict; use warnings; my ($handoff,$kind)=@ARGV;my $public_pins=1;my $mail_handoff=$kind eq 'I' ? 1 : undef; sub emit { print $_[0],$_[1],length($_[2]); }\n"
        sub=b'11111111-1111-4111-8111-111111111111\n'; first=sub+(b'0'*64+b'\n')*2
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'handoff'; inp=path.with_suffix('.nonmember')
            for k,payload,expected in [('I',first,b'N0167'),('V',sub,b'N037'),('V',first,None),('I',sub,None),('I',first+b'x',None)]:
                inp.write_bytes(payload)
                done=subprocess.run(['perl','-e',setup+code,path,k],capture_output=True,env={'P0_SEARCH_ACTOR':'yes'})
                self.assertEqual(done.returncode==0,expected is not None); self.assertEqual(done.stdout,expected or b'')

    def test_combined_helper_pins_and_release_fence(self):
        for name,pin in guest['HOST_CODE'].items(): self.assertEqual(guest['file_sha'](ROOT/'image'/name),pin)
        key=guest['SEARXNG']; row=next(x for x in json.loads((ROOT/'qualification/cases/manifest.json').read_text())['cases']
                                       if x['serviceId']=='searxng' and x['variant']=='BROWSER')
        for n in ['guest_searxng_nonmember.cjs','guest_searxng_nonmember.py']:
            self.assertIn('runners/'+n,row['runnerFiles']);self.assertIn(n,transport['SEARCH_CODE'])
        # No positive appliance binding on mocked observations. Only test the
        # receipt refusal, with no publisher and no paths/files to claim.
        c=object.__new__(guest['Case']); c.binding={'case':key,'privateOwnerDelivery':True,'searchActorMode':'searxng-nonmember-v1'}
        c.unchanged=lambda:None; c.index=0; c.pending=True; c.witnesses=set(); c.nonmember_projection=None
        for n in [None,('2'*64,'4'*64)]:
            with self.assertRaises(ValueError): c.completed('first-use','0'*64,'1'*64,None,search=('4'*64,'5'*64),delivery='6'*64,nonmember=n)
        self.assertIsNone(guest['SEARCH_ROSTER_IMAGE']) # no reviewed image/build in this source-only wave

if __name__=='__main__': unittest.main()
