"""Source controls only. No relay/browser, original handoff or appliance state."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

import guest_forgejo_worker as w


class ForgejoCustody(unittest.TestCase):
    def test_initial_only_distinct_and_bound_to_names(self):
        frames = {r: f'login={u}\ninitial-password={c*64}\n'.encode() for (r,u),c in zip(w.NAMES.items(), 'abc')}
        self.assertEqual(set(w.initial_passwords(frames)), set(w.NAMES))
        for bad in [dict(frames, owner=frames['nonmember']), dict(frames, owner=frames['owner'].replace(b'fjowner', b'p0v3-bootstrap')),
                    dict(frames, collaborator=frames['collaborator'].replace(b'b'*64, b'a'*64))]:
            with self.assertRaises(ValueError): w.initial_passwords(bad)

    def test_same_structured_evidence_in_both_languages(self):
        # Invoke only the pure record codec. No site/generation files.
        script = "const c=require('./guest_forgejo_contract.cjs'); const r={...c.record('a'.repeat(32)),access:'read',issue:'3',issueId:'42',commentId:'81'};console.log(JSON.stringify([r,c.digest(r)]))"
        r,pin = json.loads(subprocess.check_output(['node','-e',script],cwd=Path(__file__).parent))
        self.assertEqual(w.check_record(r),pin)
        self.assertNotEqual(w.check_record(dict(r,commentId='82')),pin)
        with self.assertRaises(ValueError): w.check_record(dict(r,collaborator='fjvisitor'))

    def test_recovery_has_no_issuance_or_mutable_source_fallback(self):
        with tempfile.TemporaryDirectory() as tmp, w.guest.fixture(Path(tmp)) as fd:
            w.save(fd, 'install.original', b'not the retained record')
            with self.assertRaises(FileExistsError): w.save(fd, 'install.original', b'replacement')
            pipe = Mock()
            for phase in ('reboot','restore'):
                for pin,initial in [('a'*64,None), ('a'*64,{}), (None,{})]:
                    with self.assertRaises(ValueError): w.exchange(pipe,phase,Path(tmp),fd,{},pin,initial)
            self.assertFalse(pipe.mock_calls)


if __name__ == '__main__': unittest.main()
