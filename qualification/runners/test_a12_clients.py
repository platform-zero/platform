"""Source-only A12 transport/original state regressions; never executed in this run."""
if not __debug__: raise SystemExit('Optimized Python refused before imports or effects')
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

class PrivateA12ContractTest(unittest.TestCase):
    def save(self, root, name, value):
        file = root / name
        file.write_bytes(json.dumps(value, separators=(',', ':'), sort_keys=True).encode())
        file.chmod(0o600)
        return str(file), hashlib.sha256(file.read_bytes()).hexdigest()

    def restore(self, root):
        oracle = {'originalDocument': {'privateText': 'secret'}, 'documentId': 'original-private-event'}
        oracle_file, oracle_sha = self.save(root, 'source-oracle.json', oracle)
        digest = 'a'*64
        receipt = {'schemaVersion': 1, 'serviceId':'opensearch', 'variant':'NATIVE',
            'sourceGeneration':'source-v1','targetGeneration':'target-v2','snapshotId':'snapshot-v1',
            'sourceHeldProofSha256':digest, 'importProofSha256':digest,
            'isolationProofSha256':digest, 'privateRunningProofSha256':digest,
            'readinessProofSha256':digest, 'effectiveCredentialRevisionHeadSha256':digest,
            'sourceOracleSha256':oracle_sha, 'nativeInitializerResults':{
                'opensearch-config-init':'absent-from-restored-process-graph',
                'opensearch-security-init':'absent-from-restored-process-graph'}}
        receipt_file, receipt_sha = self.save(root, 'pre-run.json', receipt)
        request = {'invocation':{'serviceId':'opensearch','variant':'NATIVE',
            'binding':{'phase':'RESTORE', 'generationId':'target-v2'}}, 'sourceOracle':oracle,
            'context':{'sourceOracleFile':oracle_file,'sourceOracleFileSha256':oracle_sha,
                'restoreStartupReceiptFile':receipt_file,'restoreStartupReceiptSha256':receipt_sha,
                'effectiveCredentialRevisionHeadSha256':digest, 'targetIsolationProofSha256':digest}}
        return request, receipt

    def test_exact_oracle_bytes_typed_receipt_and_initializer_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request, receipt = self.restore(root)
            self.assertEqual(a.startup(request, ['opensearch-config-init','opensearch-security-init']),receipt)
            request['context']['targetIsolationProofSha256'] = 'b'*64
            with self.assertRaises(a.Refused): a.startup(request, ['opensearch-config-init','opensearch-security-init'])
            request['context']['targetIsolationProofSha256'] = 'a'*64
            request['sourceOracle']['originalDocument']['privateText'] = 'recreated'
            with self.assertRaises(a.Refused): a.startup(request, ['opensearch-config-init','opensearch-security-init'])

    def test_legacy_json_duplicate_private_input_and_optimized_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / 'input.json'
            file.write_text('{"x":1,"x":2}'); file.chmod(0o600)
            with self.assertRaises(a.Refused): a.decoded(file)
            file.chmod(0o644)
            with self.assertRaises(a.Refused): a.protected(file)
            file.chmod(0o600)
            other = root / 'link'
            other.symlink_to(file)
            with self.assertRaises(OSError): a.protected(other)

    def test_original_host_restored_bridge_requires_private_isolated_address(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ca = root / 'ca.pem'; ca.write_text('NOT A CA'); ca.chmod(0o600)
            # TLS must reject before any socket; no mocked certificate grants admission.
            with self.assertRaises(Exception): a.Https('homeassistant', {'caFile':str(ca)}, 'INSTALL')
            with self.assertRaises(a.Refused): a.Https('unrelated', {'caFile':str(ca)}, 'INSTALL')

    def test_private_opensearch_runner_refuses_non_native_case_before_admin_cert_or_network(self):
        spec = importlib.util.spec_from_file_location('opensearch_native',
            Path(__file__).with_name('opensearch-native.py'))
        os_native = importlib.util.module_from_spec(spec); spec.loader.exec_module(os_native)
        request = {'invocation':{'serviceId':'opensearch','variant':'NATIVE','surface':'WEB',
            'binding':{'phase':'RESTORE','generationId':'q-111111111111'}},
            'context':{},'artifactDirectory':'/case'}
        with self.assertRaises(os_native.a.Refused): os_native.execute(request)
        self.assertNotIn('NativeMtls', Path(__file__).with_name('opensearch-native.py').read_text())
        self.assertNotIn("admin.request('POST'", Path(__file__).with_name('opensearch-native.py').read_text())

    def test_host_native_requires_real_case_intent_and_protected_post_intent_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            request = {'artifactDirectory':str(root),'invocation':{
                'invocationId':'a12-1','serviceId':'crowdsec','variant':'NATIVE',
                'surface':'HEADLESS','binding':{'phase':'INSTALL','generationId':'q-111111111111'}},
                'context':{'generationRoot':str(root/'q-111111111111')}}
            with patch.dict(os.environ, {'P0V3_CASE_ARTIFACT_DIR':str(root),
                    'P0V3_NATIVE_CASE_CLAIM_SHA256':'a'*64}):
                with self.assertRaises(FileNotFoundError): a.host_native_gate(request,'crowdsec')
                with self.assertRaises(FileNotFoundError): a.host_native_request(request,'cnq-'+'b'*12,{})
            self.assertEqual(list(root.iterdir()), [])
            with patch.dict(os.environ, {'P0V3_CASE_ARTIFACT_DIR':str(root)}, clear=True):
                with self.assertRaises(a.Refused): a.host_native_gate(request,'crowdsec')
            request['artifactDirectory']='/case'
            with patch.dict(os.environ, {'P0V3_CASE_ARTIFACT_DIR':'/case',
                    'P0V3_NATIVE_CASE_CLAIM_SHA256':'a'*64}):
                with self.assertRaises(a.Refused): a.host_native_gate(request,'crowdsec')

    def test_trackerless_single_private_piece_denies_public_or_injected_tracker(self):
        spec = importlib.util.spec_from_file_location('qbittorrent_native', Path(__file__).with_name('qbittorrent-native.py'))
        qb = importlib.util.module_from_spec(spec); spec.loader.exec_module(qb)
        payload_sha1 = bytes.fromhex('a'*40)
        info = (b'd6:lengthi131072e4:name25:p0v3-original-private.bin12:piece lengthi262144e'
            b'6:pieces20:' + payload_sha1 + b'7:privatei1ee')
        original = b'd4:info' + info + b'e'
        info_hash, size = qb.parse_torrent(original)
        self.assertEqual((info_hash,size),(hashlib.sha1(info).hexdigest(),131072))
        with self.assertRaises(qb.a.Refused): qb.parse_torrent(original.replace(b'4:info',b'8:announce31:http://public.example/announce4:info'))
        with self.assertRaises(qb.a.Refused): qb.parse_torrent(original.replace(b'7:privatei1e',b'7:privatei0e'))

    def test_fabricated_qclient_and_android_guest_gate_refuse_before_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            request = {'artifactDirectory':'/case','invocation':{'invocationId':'case-1',
                'binding':{'generationId':'q-111111111111'},'surface':'ANDROID'},
                'context':{'caFile':str(root / 'ca.pem')}}
            with patch.dict(os.environ, {'P0V3_QCLIENT_INVOCATION_ID':'case-1',
                'P0V3_QCLIENT_GATE_SHA256':'a'*64,'P0V3_QCLIENT_CONTAINER_ID':'b'*64,
                'P0V3_QGUEST_GATE_SHA256':'c'*64}):
                with self.assertRaises((a.Refused, FileNotFoundError)):
                    a.android_gate(request,'home.datamancy.net')
            self.assertEqual(list(root.iterdir()), [])

    def test_native_admission_refuses_generic_health_claim_and_unapproved_assertions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); root.chmod(0o700)
            request = {'artifactDirectory':str(root), 'invocation':{'invocationId':'a12-1',
                'binding':{'phase':'INSTALL'},'requiredAssertions':['authorization-denial','native-workflow']}}
            with self.assertRaises(a.Refused): a.complete(request, {'health':'ok'}, {'health':True}, 'searxng-native')
            self.assertEqual(list(root.iterdir()), [])

if __name__ == '__main__': unittest.main()
