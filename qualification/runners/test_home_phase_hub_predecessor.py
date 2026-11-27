#!/usr/bin/python3
"""Pure Hub original-source faults; core alone runs tests and native effects."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).parent
spec = importlib.util.spec_from_file_location('home_hub_browser', ROOT / 'jupyterhub-browser.py')
hub = importlib.util.module_from_spec(spec); spec.loader.exec_module(hub)

class HubPredecessorFaults(unittest.TestCase):
    def test_custody_bytes_and_selected_home_binding(self):
        generation='q-012345abcdef'
        files={}
        context={'aliceHomeReadOnlyPath':'/case/owner-proofs/alice-home',
            'bobHomeReadOnlyPath':'/case/owner-proofs/bob-home'}
        for stem in ('hubAccount','hubOwnerVolumeCustody','hubAliceEpisode','hubBobEpisode',
                     'hubDatabaseReadOnly'):
            filename={'hubAccount':'accounts.json','hubOwnerVolumeCustody':'volume.json',
                'hubAliceEpisode':'alice-episode.json','hubBobEpisode':'bob-episode.json',
                'hubDatabaseReadOnly':'hub.sqlite'}[stem]
            context[stem+'File']='/case/owner-proofs/'+filename
            files[context[stem+'File']]=b'proof'
            context[stem+'Sha256']=hub._a08.sha(b'proof')
        context['hubDatabaseSha256']=context.pop('hubDatabaseReadOnlySha256')
        accounts={'alice':'a'*64,'bob':'b'*64,'outsider':'c'*64}
        files[context['hubAccountFile']]=json.dumps(accounts).encode()
        context['hubAccountSha256']=hub._a08.sha(files[context['hubAccountFile']])
        custody={'schemaVersion':1,'generation':generation,'member':generation+'-v2',
            'runtimeFingerprint':'f'*64,'volumes':['hub','alice','bob'],
            'aliceHome':context['aliceHomeReadOnlyPath'],'bobHome':context['bobHomeReadOnlyPath'],
            'hubDatabaseSha256':context['hubDatabaseSha256'],
            'aliceEpisodeSha256':context['hubAliceEpisodeSha256'],
            'bobEpisodeSha256':context['hubBobEpisodeSha256']}
        files[context['hubOwnerVolumeCustodyFile']]=json.dumps(custody).encode()
        context['hubOwnerVolumeCustodySha256']=hub._a08.sha(files[context['hubOwnerVolumeCustodyFile']])
        request={'context':context,'invocation':{'binding':{'generationId':generation}}}
        def source(path,maximum=1048576): return files[str(path)]
        with patch.object(hub._a08,'private',side_effect=source),\
             patch.object(hub._a08,'read_json',side_effect=lambda path,maximum=1048576:
                json.loads(source(path))):
            self.assertEqual(hub.hub_inputs(request),accounts)
            context['hubDatabaseSha256']='0'*64
            with self.assertRaises(ValueError): hub.hub_inputs(request)
            context['hubDatabaseSha256']=hub._a08.sha(files[context['hubDatabaseReadOnlyFile']])
            context['bobHomeReadOnlyPath']=context['aliceHomeReadOnlyPath']
            with self.assertRaises(ValueError): hub.hub_inputs(request)
    def test_same_original_browser_only(self):
        oracle = {'notebookName':'p0v3-'+'a'*24+'.ipynb', 'rawSha256':'b'*64,
            'cellId':'cell12345678','sourceCode':'print(sum(range(11)))',
            'output':'55','executionCount':1,'owner':'alice','otherUser':'bob',
            'deniedUser':'outsider'}
        path = '/protected/hub/oracle.json'; observation = '/protected/hub/native-result.json'
        raw = json.dumps(oracle).encode()
        result = {'schemaVersion':2,'serviceId':'jupyterhub','surface':'WEB',
            'variant':'BROWSER','phase':'INSTALL','generationId':'source-generation',
            'artifacts':{'oracle.json':hub._a08.sha(raw)},
            'assertions':{'browser-workflow':True,'browser-authorization-denial':True}}
        seen = json.dumps(result).encode()
        context = {'hubBrowserSourceOracleFile':path,
            'hubBrowserSourceOracleSha256':hub._a08.sha(raw),
            'hubBrowserSourceObservationFile':observation,
            'hubBrowserSourceObservationSha256':hub._a08.sha(seen)}
        request = {'context':context,'invocation':{'binding':{'generationId':'source-generation'}}}
        receipt = {'sourceGeneration':'source-generation','targetGeneration':'target-generation'}
        files = {path:raw, observation:seen}
        with patch.object(hub._a08,'private',side_effect=lambda name,*args:files[str(name)]):
            self.assertEqual(hub.original_browser_source(request,'INSTALL'),oracle)
            request['invocation']['binding']['generationId']='target-generation'
            self.assertEqual(hub.original_browser_source(request,'RESTORE',receipt),oracle)
            files[path] = raw.replace(b'cell12345678',b'cell87654321')
            with self.assertRaises(ValueError): hub.original_browser_source(request,'RESTORE',receipt)
            files[path] = raw
            files[observation] = json.dumps(dict(result,assertions={'browser-workflow':False,
                'browser-authorization-denial':True})).encode()
            with self.assertRaises(ValueError): hub.original_browser_source(request,'RESTORE',receipt)
            files[observation] = seen
            with self.assertRaises(ValueError): hub.original_browser_source(request,'RESTORE',dict(receipt,
                sourceGeneration='foreign'))
            context['hubBrowserSourceOracleFile'] = '/protected/other/oracle.json'
            with self.assertRaises(ValueError): hub.original_browser_source(request,'RESTORE',receipt)

    @staticmethod
    def saved_notebook(home):
        work = home / 'work'
        work.mkdir(mode=0o700)
        name = 'p0v3-' + 'a' * 24 + '.ipynb'
        content = {'nbformat': 4, 'cells': [{
            'cell_type': 'code', 'id': 'cell12345678', 'execution_count': 1,
            'source': ['print(sum(range(11)))'],
            'outputs': [{'output_type': 'stream', 'text': ['55\n']}]}]}
        raw = json.dumps(content).encode()
        path = work / name
        path.write_bytes(raw)
        oracle = {'notebookName': name, 'rawSha256': hub._a08.sha(raw),
            'cellId': 'cell12345678', 'sourceCode': 'print(sum(range(11)))',
            'output': '55', 'executionCount': 1, 'owner': 'alice',
            'otherUser': 'bob', 'deniedUser': 'outsider'}
        return work, path, raw, oracle

    def test_native_file_reads_actual_protected_work_child(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / 'alice'
            home.mkdir(mode=0o700)
            _, _, raw, oracle = self.saved_notebook(home)
            hub.validate(oracle)
            self.assertEqual(hub.native_file({'aliceHomeReadOnlyPath': str(home)}, oracle), raw)

    def test_native_file_rejects_symlinks_foreign_parent_and_changed_cell_or_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / 'alice'
            home.mkdir(mode=0o700)
            work, path, raw, oracle = self.saved_notebook(home)
            context = {'aliceHomeReadOnlyPath': str(home)}
            foreign = home / 'foreign.ipynb'
            foreign.write_bytes(raw)
            with self.assertRaises(ValueError):
                hub.native_file(context, dict(oracle, notebookName='../foreign.ipynb'))
            path.unlink()
            path.symlink_to(foreign)
            with self.assertRaises(ValueError):
                hub.native_file(context, oracle)
            path.unlink()
            outside = Path(directory) / 'foreign-work'
            work.rename(outside)
            work.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                hub.native_file(context, oracle)
            work.unlink()
            outside.rename(work)
            path = work / oracle['notebookName']
            changed = json.loads(raw)
            changed['cells'][0]['id'] = 'othercell1234'
            path.write_bytes(json.dumps(changed).encode())
            with self.assertRaises(ValueError):
                hub.native_file(context, oracle)
            changed['cells'][0]['id'] = oracle['cellId']
            changed['metadata'] = {'different': True}
            path.write_bytes(json.dumps(changed).encode())
            self.assertNotEqual(hub._a08.sha(hub.native_file(context, oracle)), oracle['rawSha256'])

if __name__ == '__main__': unittest.main()
