"""Offline owner-pin and native readback regression; never starts a real engine."""
import importlib.util
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest


RUNNERS = Path(__file__).resolve().parents[1] / 'runners'

def load(name):
    spec = importlib.util.spec_from_file_location(name, RUNNERS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = load('worklane-native')
sha = 'a' * 64
source = 'q-' + 'b' * 12
target = 'q-' + 'c' * 12


def saved_json(path, body):
    raw = json.dumps(body).encode()
    path.write_bytes(raw)
    path.chmod(0o600)
    return hashlib.sha256(raw).hexdigest()


class NativeReadback:
    def __init__(self, pane):
        self.pane = dict(pane)
        self.c = {'worklaneSha256': sha}
        self.calls = []

    def wl(self, *args):
        self.calls.append(args)
        assert args == ('tuios-inspect-saved', 'target-lane')
        return SimpleNamespace(stdout=json.dumps(self.pane))

    def tuios(self, lane, *args):
        self.calls.append(args)
        assert args == ('list-agents', '-s', 'target-session', '--all', '--json')
        return SimpleNamespace(stdout=json.dumps({'success': True, 'session': 'target-session', 'agents': [
            {'session': 'target-session', 'window_id': 'pane'}, {'session': 'target-session', 'window_id': 'shell'}]}))


class SavedRestoreReaderTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.proofs = self.root / 'owner-proofs'
        self.proofs.mkdir(mode=0o700)
        original = self.root / 'original'
        original.mkdir()
        src_home, dst_home = self.root / 'source-home', self.root / 'target-home'
        src_home.mkdir(); (dst_home / '.worklane').mkdir(parents=True)
        manifest = dst_home / '.worklane/lane.toml'
        manifest.write_bytes(b'exact fixture manifest')
        self.intent = dict(source={'id': source, 'bundleSha256': sha}, target={'id': target, 'bundleSha256': sha},
                           captureId='capture-fixture', quiescenceSha256=sha, sourceStoppedProofSha256=sha,
                           sourceOwnerRecordSha256=sha,
                           readinessSha256=sha, importResultSha256=sha, originalOracleSha256=sha,
                           sourceContainerId='b'*64, sourceLaneId='source-lane', targetLaneId='target-lane',
                           sourceSession='source-session', targetSession='target-session',
                           sourceManagedHome=str(src_home), targetManagedHome=str(dst_home),
                           targetManifestSha256=hashlib.sha256(manifest.read_bytes()).hexdigest(), worklaneSha256=sha,
                           sourceStateSha256=sha, targetStateSha256=sha, protocol='managed-saved-restore-v1',
                           windowIds=['pane', 'shell'], windowId='pane', savedAgentSessionId='historical')
        self.worklane_oracle = dict(laneId='source-lane', session='source-session', containerId='b'*64,
                                    windowIds=['pane', 'shell'])
        self.tuios_oracle = dict(laneId='source-lane', session='source-session', containerId='b'*64, windowId='pane',
                                 savedAgentSessionId='historical', managedName='worklane-pi')
        self.request = dict(artifactDirectory=str(self.root), sourceOracle=None,
                            invocation={'binding': {'phase': 'RESTORE', 'generationId': target}},
                            context={'sourceInvocation': str(original / 'invocation.json')})
        self.oracle_path = original / 'oracle.json'
        self.pane = dict(lane_id='target-lane', session='target-session', window_id='pane', agent_session_id='historical',
                         observation_only=True, process_state='saved-shell-not-live-agent')
        self.container = dict(Id='d'*64, State={'Running': True}, HostConfig={'NetworkMode': 'none'},
                              Config={'Labels': {'io.worklane.saved-restore': '1', 'io.worklane.config-sha256': sha}}, Mounts=[
                                  {'Source': str(dst_home), 'Destination': '/home/dev'},
                                  {'Source': str(dst_home / '.tmp'), 'Destination': '/tmp'}])
        self.lane = dict(id='target-lane', session_name='target-session', project_path=str(dst_home))
        self.request['context']['targetIsolationProofSha256'] = saved_json(self.proofs / 'target-isolation.json', {
            'sourceGeneration': source, 'targetGeneration': target, 'sourceStoppedProofSha256': sha,
            'targetIngressAbsent': True})
        self.native = NativeReadback(self.pane)
        self.select('worklane')

    def select(self, service):
        self.request['invocation']['serviceId'] = service
        oracle = self.worklane_oracle if service == 'worklane' else self.tuios_oracle
        self.request['sourceOracle'] = dict(oracle)
        self.intent[service + 'InstallOracleSha256'] = saved_json(self.oracle_path, oracle)
        self.repin()

    def repin(self):
        intent_sha = saved_json(self.proofs / 'managed-saved-restore.intent.json', self.intent)
        cold_sha = saved_json(self.proofs / 'managed-saved-restore.cold.result.json',
                              {'intentSha256': intent_sha, 'targetContainerId': self.container['Id'],
                               'targetConfigSha256': sha})
        result_sha = saved_json(self.proofs / 'managed-saved-restore.result.json', {'intentSha256': intent_sha,
            'coldResultSha256': cold_sha, 'targetContainerId': self.container['Id'], 'pane': self.pane})
        self.request['context'].update(managedSavedRestoreIntentSha256=intent_sha,
                                       managedSavedRestoreColdSha256=cold_sha, managedSavedRestoreResultSha256=result_sha)

    def read(self):
        return base.saved_restore_readback(self.native, self.request, self.lane, self.container)

    def test_each_real_reader_uses_saved_inspection_only(self):
        for service in ('worklane', 'tuios'):
            self.select(service)
            self.native.calls.clear()
            self.assertEqual(self.read(), self.intent)
            self.assertEqual(self.native.calls, [('tuios-inspect-saved', 'target-lane'),
                                                  ('list-agents', '-s', 'target-session', '--all', '--json')])

    def test_missing_or_altered_owner_receipt_does_not_inspect(self):
        path = self.proofs / 'managed-saved-restore.cold.result.json'
        saved_json(path, {})
        with self.assertRaises(ValueError): self.read()
        path.unlink()
        with self.assertRaises(ValueError): self.read()
        self.assertEqual(self.native.calls, [])

    def test_reused_cid_foreign_mount_and_original_identity_refused(self):
        cid = self.container['Id']
        self.container['Id'] = self.intent['sourceContainerId']
        self.repin()
        with self.assertRaisesRegex(ValueError, 'separate running container'): self.read()
        self.container['Id'] = cid
        self.repin()
        self.container['Mounts'].append({'Source': self.intent['sourceManagedHome'], 'Destination': '/foreign'})
        with self.assertRaises(ValueError): self.read()
        self.container['Mounts'].pop()
        self.select('tuios')
        self.request['sourceOracle']['savedAgentSessionId'] = 'different'
        with self.assertRaisesRegex(ValueError, 'original INSTALL oracle'): self.read()
        self.assertEqual(self.native.calls, [])

    def test_live_pane_is_not_saved_proof(self):
        self.native.pane['process_state'] = 'live-agent'
        with self.assertRaisesRegex(ValueError, 'inert pane'): self.read()
        self.assertEqual(self.native.calls, [('tuios-inspect-saved', 'target-lane')])

    def test_auxiliary_physical_alias_cannot_be_selected_for_retirement_or_live_pi(self):
        other = dict(self.lane, id='other', session_name='other-session')
        home = self.root / 'aux-home'; home.mkdir()
        other['project_path'] = str(home)
        container = dict(self.container, Id='e'*64, Mounts=[{'Source': str(home), 'Destination': '/home/dev'}])
        base.require_saved_auxiliary(other, container, self.intent, self.container)
        for old in (self.container['Id'], self.intent['sourceContainerId']):
            with self.assertRaises(ValueError): base.require_saved_auxiliary(other, dict(container, Id=old), self.intent, self.container)
        other.update(project_path=self.intent['sourceManagedHome'])
        container['Mounts'][0]['Source'] = other['project_path']
        with self.assertRaises(ValueError): base.require_saved_auxiliary(other, container, self.intent, self.container)


if __name__ == '__main__':
    unittest.main()
