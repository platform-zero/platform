#!/usr/bin/python3
"""Source-only negative tests. Core executes; these tests do not touch a native target."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('home_phase_source',Path(__file__).with_name('home_phase_source.py'))
source = importlib.util.module_from_spec(spec); spec.loader.exec_module(source)

class OriginalPredecessorFaults(unittest.TestCase):
    def setUp(self):
        self.oracle = {'ownerId':'owner-id','outsiderId':'outsider-id','itemId':'item-id',
            'audioSha256':'a'*64,'itemName':'Platform Zero private tone','favorite':True}
        self.raw = json.dumps(self.oracle).encode()
        self.result = {'schemaVersion':2,'serviceId':'jellyfin','surface':'HEADLESS',
            'variant':'NATIVE','phase':'INSTALL','generationId':'source-generation',
            'assertions':{'synthetic-stream':True,'media-authorization':True,
                'authorization-denial':True},'artifacts':{'oracle.json':source.a.sha(self.raw)}}
        self.observation = json.dumps(self.result).encode()
        self.ctx = {'sourceNativeOracleFile':'/protected/native/oracle.json',
            'sourceNativeObservationFile':'/protected/native/native-result.json',
            'sourceNativeOracleSha256':source.a.sha(self.raw),
            'sourceNativeObservationSha256':source.a.sha(self.observation)}
        self.request = {'context':self.ctx,'invocation':{'binding':{'generationId':'source-generation'}}}
        self.receipt = {'sourceGeneration':'source-generation','targetGeneration':'restored-generation'}
    def read(self,path,maximum=1048576):
        return {self.ctx['sourceNativeOracleFile']:self.raw,
            self.ctx['sourceNativeObservationFile']:self.observation}[str(path)]
    def original(self,phase='INSTALL'):
        return source.original(self.request,'jellyfin',phase,self.receipt if phase == 'RESTORE' else None)
    def test_original_and_imported_target(self):
        with patch.object(source.a,'protected',side_effect=self.read):
            self.assertEqual(self.original(),self.oracle)
            self.request['invocation']['binding']['generationId']='restored-generation'
            self.assertEqual(self.original('RESTORE'),self.oracle)
    def test_changed_bytes_refused(self):
        self.raw = self.raw.replace(b'item-id',b'fake-id')
        with patch.object(source.a,'protected',side_effect=self.read):
            with self.assertRaises(source.a.Refused): self.original()
    def test_false_native_ack_refused(self):
        self.result['assertions']['synthetic-stream']=False
        self.observation=json.dumps(self.result).encode()
        self.ctx['sourceNativeObservationSha256']=source.a.sha(self.observation)
        with patch.object(source.a,'protected',side_effect=self.read):
            with self.assertRaises(source.a.Refused): self.original()
    def test_source_target_swap_refused(self):
        self.request['invocation']['binding']['generationId']='restored-generation'
        self.receipt['sourceGeneration']='restored-generation'
        with patch.object(source.a,'protected',side_effect=self.read):
            with self.assertRaises(source.a.Refused): self.original('RESTORE')
    def test_changed_home_recorder_event_refused(self):
        self.oracle = {'states':[{'entityId':name,'state':'on'} for name in
            ('input_boolean.private_probe','input_boolean.private_result')],
            'ownerUsername':'owner','ownerId':'owner-id','outsiderId':'outsider-id',
            'originalRecorderEvent':'2026-11-17T00:00:00+00:00',
            'originalNotificationId':'a12_case_source',
            'originalNotificationMessage':
                'Original recorder event 2026-11-17T00:00:00+00:00 notification a12_case_source'}
        self.raw=json.dumps(self.oracle).encode()
        self.result.update({'serviceId':'homeassistant', 'assertions':{
            'virtual-automation':True,'notification-delivery':True,'authorization-denial':True},
            'artifacts':{'oracle.json':source.a.sha(self.raw)}})
        self.observation=json.dumps(self.result).encode()
        self.ctx['sourceNativeOracleSha256']=source.a.sha(self.raw)
        self.ctx['sourceNativeObservationSha256']=source.a.sha(self.observation)
        with patch.object(source.a,'protected',side_effect=self.read):
            self.assertEqual(source.original(self.request,'homeassistant','INSTALL'),self.oracle)
            self.oracle['originalRecorderEvent']=''
            self.raw=json.dumps(self.oracle).encode()
            self.ctx['sourceNativeOracleSha256']=source.a.sha(self.raw)
            self.result['artifacts']['oracle.json']=source.a.sha(self.raw)
            self.observation=json.dumps(self.result).encode()
            self.ctx['sourceNativeObservationSha256']=source.a.sha(self.observation)
            with self.assertRaises(source.a.Refused):
                source.original(self.request,'homeassistant','INSTALL')
    def test_unbound_media_bytes_refused(self):
        self.oracle.pop('audioSha256')
        self.raw=json.dumps(self.oracle).encode()
        self.ctx['sourceNativeOracleSha256']=source.a.sha(self.raw)
        self.result['artifacts']['oracle.json']=source.a.sha(self.raw)
        self.observation=json.dumps(self.result).encode()
        self.ctx['sourceNativeObservationSha256']=source.a.sha(self.observation)
        with patch.object(source.a,'protected',side_effect=self.read):
            with self.assertRaises(source.a.Refused): self.original()

if __name__ == '__main__': unittest.main()
