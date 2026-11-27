#!/usr/bin/python3
"""Pure source faults; core alone runs tests/Chromium/native effects."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT=Path(__file__).parent
def module(name):
    spec=importlib.util.spec_from_file_location('home_test_'+name,ROOT/(name+'-browser.py'))
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result)
    return result
p=module('prometheus'); alert=module('alertmanager'); torrent=module('qbittorrent')

class OriginalBrowserFaults(unittest.TestCase):
    def test_prometheus_exact_historical_timestamp(self):
        native={'evaluationTime':1770000000.0,'scrapeTime':'1769999999.2','value':'42'}
        def vector(value):
            return {'status':'success','data':{'resultType':'vector','result':[
                {'metric':{'fixture':'node-exporter'},'value':[1770000000.0,value]}]}}
        self.assertEqual(p.historical_sample(native,vector('1769999999.2'),vector('42')),
            native['scrapeTime'])
        for timestamp, current in [('1770000000','42'),('1769999999.1','42'),
                                   ('1769999999.2','41')]:
            with self.subTest(timestamp=timestamp,current=current),self.assertRaises(ValueError):
                p.historical_sample(native,vector(timestamp),vector(current))
    def test_alert_original_persisted_silence_and_config_not_expired_alert(self):
        labels={'alertname':'P0SyntheticAcceptance','case':'a'*16,'scope':'synthetic-only'}
        matchers=[{'name':'case','value':labels['case'],'isRegex':False,'isEqual':True}]
        config='route:\n  receiver: private-inert\n'
        native={'labels':labels,'fingerprint':'b'*16,'resolvedAt':'2026-11-17T01:00:00Z',
            'silenceId':'12345678-1234-1234-1234-123456789abc',
            'silenceMatchers':matchers,'silenceStartedAt':'2026-11-17T01:00:00Z',
            'silenceEndsAt':'2026-11-18T01:00:00Z','silenceCreatedBy':'p0v3-qualification',
            'silenceComment':'Original private synthetic-only qualification '+'a'*16,
            'configSha256':p.digest(config.encode()),'receiver':'private-inert'}
        row={'id':native['silenceId'],'matchers':matchers,'status':{'state':'active'},
            'startsAt':native['silenceStartedAt'],'endsAt':native['silenceEndsAt'],
            'createdBy':native['silenceCreatedBy'],'comment':native['silenceComment']}
        status={'config':{'original':config}}
        self.assertEqual(alert.original_durable_silence(native,row,status),native['silenceId'])
        normalized=dict(row,startsAt='2026-11-17T01:00:00+00:00',
            endsAt='2026-11-18T02:00:00+01:00')
        self.assertEqual(alert.original_durable_silence(native,normalized,status),native['silenceId'])
        for changed in ({**row,'id':'deadbeef-1234-1234-1234-123456789abc'},
                        {**row,'status':{'state':'expired'}},
                        {**row,'endsAt':'2026-11-19T01:00:00Z'},
                        {**row,'startsAt':'not-a-date'},
                        {**row,'startsAt':'2026-11-17T01:00:00'},
                        {**row,'matchers':[dict(matchers[0],value='foreign')]},
                        {**row,'matchers':[dict(matchers[0],isRegex=True)]},
                        {**row,'comment':'foreign'}, {**row,'createdBy':'foreign'}):
            with self.subTest(changed=changed),self.assertRaises(ValueError):
                alert.original_durable_silence(native,changed,status)
        with self.assertRaises(ValueError):
            alert.original_durable_silence(native,row,{'config':{'original':config+'changed'}})
        # Original resolved fingerprint is INSTALL proof only, not a fabricated
        # cold-RESTORE read from Alertmanager's nonpersistent alert map.
    def test_alert_native_predecessor_requires_durable_source_identity(self):
        labels={'alertname':'P0SyntheticAcceptance','scope':'synthetic-only','case':'a'*16}
        oracle={'kind':'alertmanager-original-durable-silence','sourceGenerationId':'source-generation',
            'labels':labels,'fingerprint':'b'*16,'configSha256':'c'*64,
            'startedAt':'2026-11-17T00:55:00Z','resolvedAt':'2026-11-17T01:00:00Z',
            'receiver':'private-inert','silenceId':'12345678-1234-1234-1234-123456789abc',
            'silenceMatchers':[{'name':'case','value':labels['case'],'isRegex':False,'isEqual':True}],
            'silenceStartedAt':'2026-11-17T00:55:00Z',
            'silenceEndsAt':'2026-11-18T00:55:00Z',
            'silenceCreatedBy':'p0v3-qualification',
            'silenceComment':'Original private synthetic-only qualification '+'a'*16}
        def load(source):
            raw=json.dumps(source).encode(); path='/protected/native/oracle.json'
            observation={'schemaVersion':2,'serviceId':'alertmanager','surface':'HEADLESS',
                'variant':'NATIVE','phase':'INSTALL','generationId':'source-generation',
                'artifacts':{'oracle.json':p.digest(raw)},
                'assertions':{'alert-delivery':True,'alert-resolution':True,
                    'durable-silence-readback':True,'authorization-denial':True}}
            obs=json.dumps(observation).encode(); result='/protected/native/native-result.json'
            request={'context':{'sourceNativeOracleFile':path,'sourceNativeOracleSha256':p.digest(raw),
                'sourceNativeObservationFile':result,'sourceNativeObservationSha256':p.digest(obs)},
                'invocation':{'binding':{'generationId':'source-generation'}}}
            with patch.object(p.a,'protected',side_effect=lambda name,maximum=1048576:
                    {path:raw,result:obs}[str(name)]):
                return p.native_source(request,'alertmanager','INSTALL')
        self.assertEqual(load(oracle),oracle)
        for altered in (dict(oracle,kind='alertmanager-original-synthetic'),
                        dict(oracle,silenceId='foreign'),
                        dict(oracle,silenceId='a'*36),
                        dict(oracle,silenceComment='foreign'),
                        dict(oracle,silenceMatchers=[dict(oracle['silenceMatchers'][0],isEqual=False)])):
            with self.subTest(altered=altered),self.assertRaises(ValueError): load(altered)
    def test_alert_original_silence_denied_to_isolated_browser_subjects(self):
        silence_id='12345678-1234-1234-1234-123456789abc'
        case='a'*16
        comment='Original private synthetic-only qualification '+case
        target='https://alerts.datamancy.net/#/silences/'+silence_id
        class Page:
            def __init__(self, code, body):
                self.code=code; self.body=body; self.url=target
            def route(self, *_): pass
            def goto(self, url, **_):
                assert url == target
                return type('Response',(),{'status':self.code})()
            def locator(self, selector):
                assert selector == 'body'
                return self
            def inner_text(self): return self.body
        class Context:
            def __init__(self, code, body): self.page=Page(code,body); self.closed=False
            def new_page(self): return self.page
            def close(self): self.closed=True
        class Browser:
            def __init__(self, code, body): self.code=code; self.body=body; self.contexts=[]
            def new_context(self, **kwargs):
                self.contexts.append((Context(self.code,self.body),kwargs))
                return self.contexts[-1][0]
        for token in ('other-owner-token',None):
            browser=Browser(403,'Forbidden')
            p.denied_browser(browser,target,token,'alerts.datamancy.net',(case,silence_id,comment))
            self.assertTrue(browser.contexts[0][0].closed)
            self.assertEqual(browser.contexts[0][1].get('extra_http_headers'),
                {'Authorization':'Bearer '+token} if token else {})
        for code, body in ((200,'Forbidden'),(403,'Original '+silence_id),
                           (403,'Original '+case),(403,comment)):
            with self.subTest(code=code,body=body),self.assertRaises(ValueError):
                p.denied_browser(Browser(code,body),target,None,'alerts.datamancy.net',
                    (case,silence_id,comment))
    def test_private_webui_same_hash_history_and_no_public_swarm(self):
        original={'infoHash':'a'*40,'originalTorrentName':'p0v3-original-private.bin',
            'length':131072,'addedOn':1770000000}
        item={'hash':original['infoHash'],'name':original['originalTorrentName'],'size':131072,
            'progress':1,'downloaded':131072,'added_on':1770000000}
        private={'dht':False,'pex':False,'lsd':False,'upnp':False}
        self.assertEqual(torrent.original_webui_torrent(original,200,[item],private),original['infoHash'])
        for altered in (dict(item,hash='b'*40),dict(item,downloaded=0),
                        dict(item,added_on=1770000001),dict(item,progress=0.9)):
            with self.subTest(altered=altered),self.assertRaises(torrent.a.Refused):
                torrent.original_webui_torrent(original,200,[altered],private)
        with self.assertRaises(torrent.a.Refused):
            torrent.original_webui_torrent(original,200,[item],dict(private,dht=True))
    def test_protected_native_predecessor_rejects_changed_bytes_and_generation(self):
        oracle={'kind':'prometheus-original-sample','sourceGenerationId':'source-generation',
            'metric':p.QUERY,'value':'42','evaluationTime':1770000000.0,
            'scrapeTime':'1769999999.2','ruleName':p.RULE}
        raw=json.dumps(oracle).encode()
        observation={'schemaVersion':2,'serviceId':'prometheus','surface':'HEADLESS',
            'variant':'NATIVE','phase':'INSTALL','generationId':'source-generation',
            'artifacts':{'oracle.json':p.digest(raw)},
            'assertions':{'authorization-denial':True,'historical-samples':True,'rule-evaluation':True}}
        obs=json.dumps(observation).encode()
        source='/protected/native/oracle.json'; result='/protected/native/native-result.json'
        ctx={'sourceNativeOracleFile':source,'sourceNativeOracleSha256':p.digest(raw),
            'sourceNativeObservationFile':result,'sourceNativeObservationSha256':p.digest(obs)}
        request={'context':ctx,'invocation':{'binding':{'generationId':'source-generation'}}}
        files={source:raw,result:obs}
        with patch.object(p.a,'protected',side_effect=lambda path,maximum=1048576:files[str(path)]):
            self.assertEqual(p.native_source(request,'prometheus','INSTALL'),oracle)
            files[source]=raw.replace(b'source-generation',b'other-generation')
            with self.assertRaises(ValueError): p.native_source(request,'prometheus','INSTALL')
            files[source]=raw
            request['invocation']['binding']['generationId']='target-generation'
            with self.assertRaises(ValueError):
                p.native_source(request,'prometheus','RESTORE',{'sourceGeneration':'wrong-source',
                    'targetGeneration':'target-generation'})

if __name__=='__main__':unittest.main()
