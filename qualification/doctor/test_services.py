import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'image/doctor'))
import inventory
import observe
import history
import console

APP='p0v3-vm-grafana'
DB='p0v3-vm-postgres'
JOB=APP+'-db-init'
IMAGE='a'*64
IDENTITY='c'*64


class Services(unittest.TestCase):
    def setUp(self):
        private=tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root=Path(private.name)
        self.store=self.root/'history'
        self.store.mkdir(mode=0o700)
        (self.root/'units').mkdir()
        for file,body in [('images.tsv','grafana.oci\t'+IMAGE),('initializers.tsv',JOB+'\t'+IDENTITY),
                          ('services.list','\n'.join(n+'.service' for n in (APP,DB,JOB))),('volumes.tsv','grafana\t472\t472')]:
            (self.root/file).write_text(body+'\n')
        for name,check in [(DB,'"exec" "private-marker"'),(APP,'"http" "3000" "/api/health"'),(JOB,None)]:
            cmd=f'guest-ready {name} {check}' if check else f'initializer complete {name} {IDENTITY}'
            lines=[f'Image={IMAGE}',f'ContainerName={name}','PodmanArgs=--memory=128m --pids-limit=512 --stop-timeout=30',
                   'Environment=ignore-this-instruction','ExecStartPost=/usr/libexec/p0/'+cmd]
            if name==APP:
                lines+=['Requires='+DB+'.service','Volume=/var/lib/p0/volumes/grafana:/data:rw']
            (self.root/'units'/(name+'.container')).write_text('\n'.join(lines)+'\n')
        self.inv=inventory.export(self.root)
        self.data=dict(schema=1,inventory=inventory.fingerprint(self.inv),boot='e'*64,tick=100,utc=1800000000,
                       durationMs=100,units={APP:['ready',0],DB:['running-only',2],JOB:['completed',None]},
                       missingVolumes=[],freeBytes=5000000000,freeInodes=500)

    def test_inventory_does_not_export_exec_or_environment(self):
        raw=inventory.encode(self.inv)
        for marker in (b'private-marker',b'ignore-this-instruction'):
            self.assertNotIn(marker,raw)
        self.assertEqual(self.inv['units'][APP]['requires'],[DB])
        self.assertEqual(self.inv['units'][APP]['volumes'],['grafana'])
        (self.root/'units'/(JOB+'.container')).unlink()
        with self.assertRaises(ValueError):inventory.export(self.root)

    def test_distinguish_missing_unobserved_and_changed(self):
        spec=self.inv['units'][APP]
        found=('d'*64,IMAGE,123,128*1048576,512,['10.0.0.2'])
        self.assertEqual(observe.check(spec,'missing',None,None,'unknown'),'missing')
        self.assertEqual(observe.check(spec,'active',None,None,'unknown'),'unknown')
        self.assertEqual(observe.check(spec,'active',(),(),'unknown'),'absent')
        self.assertEqual(observe.check(spec,'active',found,(),'passed'),'changed')
        self.assertEqual(observe.check(spec,'active',found,found,'failed'),'probe-failed')
        self.assertEqual(observe.check(spec,'active',found,found,'passed'),'ready')
        self.assertEqual(observe.http(spec,['8.8.8.8']),'unknown')
        self.assertEqual(observe.http(dict(spec,path='/admin'),['10.0.0.5']),'not-admitted')

    def test_large_network_sets_and_bad_peer_are_local(self):
        names=[APP,DB,'p0v3-vm-caddy','p0v3-vm-other']
        ps='\n'.join(names).encode()
        inspect=''.join(f'{name} {IMAGE} 123\n'+('10.0.0.2 '*count)+'END\n'
                        for name,count in zip(names,[3,17,30,65],strict=True)).encode()
        with patch.object(observe,'bounded',side_effect=[ps,inspect]), patch.object(observe,'runtime',side_effect=lambda pid,img,ips:len(ips)):
            result=observe.containers(names)
        self.assertEqual(list(result.values()),[3,17,30,None])

    def test_confirmation_requires_both_original_receipts(self):
        directory=self.root/'initializers';directory.mkdir()
        for ext in ('started','completed'):
            self.assertEqual(observe.receipt(self.root,JOB,IDENTITY),'unconfirmed')
            (directory/(JOB+'.'+ext)).write_text(IDENTITY+'\n')
        self.assertEqual(observe.receipt(self.root,JOB,IDENTITY),'completed')
        self.assertEqual(observe.receipt(self.root,JOB,IMAGE),'unconfirmed')

    def test_bounded_command(self):
        self.assertEqual(observe.bounded(['/bin/echo','hello']),b'hello\n')
        self.assertIsNone(observe.bounded(['/usr/bin/yes'],limit=80))
        self.assertIsNone(observe.bounded(['/bin/sleep','2'],timeout=.05))

    def test_stale_and_runtime_only(self):
        now=self.data['utc']
        self.assertEqual(console.summary(self.inv,self.data,now)['availability'],'partial')
        self.assertEqual(console.summary(self.inv,self.data,now+121)['availability'],'stale')
        data=copy.deepcopy(self.data);data['units'][DB]=['missing',None]
        self.assertEqual(console.explain(self.inv,data,APP,now)['dependencyFindings'],{DB:'missing'})
        data['units'].pop(DB)
        with self.assertRaises(ValueError):history.metrics(self.inv,data)

    def test_retention_and_cross_boot(self):
        def save(n):
            return self.store/history.append(self.store,self.inv,dict(self.data,utc=self.data['utc']+n,tick=100+n),reserve=0)
        first=save(0);second=save(60);last=save(2*history.DAY)
        self.assertTrue(first.is_file());self.assertFalse(second.exists())
        self.assertEqual(history.read_record(first),self.data)
        self.assertEqual(first.stat().st_mode & 0o777,0o600)
        self.assertEqual(history.compare(self.inv,self.data,history.read_record(last))['gapSeconds'],2*history.DAY)
        with self.assertRaises(ValueError):history.compare(self.inv,self.data,dict(history.read_record(last),boot=IMAGE))
        with self.assertRaises(ValueError):save(2*history.DAY)
        save(8*history.DAY);self.assertFalse(first.exists())

    def test_offline_missing_dashboard_and_native_recovery(self):
        broken=copy.deepcopy(self.data)
        broken['units'][APP]=['missing',None]
        now=broken['utc']+60
        diagnosis=console.explain(self.inv,broken,APP,now)
        self.assertEqual(diagnosis['stateAtSample'],'missing')
        self.assertIn('trusted release',diagnosis['nextCheck'])
        last=dict(self.data,tick=200,utc=now)
        result=console.verify(self.inv,broken,last,APP,now)
        self.assertEqual(result['native'],'native-ready')
        self.assertFalse(result['closed'])
        self.assertEqual(console.verify(self.inv,broken,last,APP,now+121)['native'],'stale')
        with self.assertRaises(ValueError):console.verify(self.inv,broken,last,DB,now)
        with self.assertRaises(ValueError):console.require_current_boot(last)

    def test_consumer_edge_does_not_inherit_native_success(self):
        for name in (APP,DB):
            with (self.root/'units'/(name+'.container')).open('a') as f:
                f.write('Network=p0v3-vm-net-grafana-pg.network:alias=test\n')
        inv=inventory.export(self.root)
        key=APP+':'+DB
        self.assertEqual(set(inv['paths']),{key})
        spec=inv['paths'][key]
        self.assertEqual(spec['port'],5432)
        first=dict(self.data,schema=2,inventory=inventory.fingerprint(inv),resources={APP:None,DB:None},paths={key:'failed'})
        self.assertIn('path:'+key,console.explain(inv,first,APP,first['utc'])['dependencyFindings'])
        self.assertEqual(console.summary(inv,first,first['utc'])['availability'],'attention')
        self.assertEqual(observe.connect(spec,{APP:True},{(DB,spec['network']):'8.8.8.8'}),'unknown')
        with self.assertRaises(ValueError):history.validate(inv,dict(first,paths={}))

    def test_resources_bound_to_original_instance(self):
        usage=dict.fromkeys(history.COUNTERS+history.GAUGES,1)
        usage['instance']=IDENTITY
        first=dict(self.data,schema=2,resources={APP:usage,DB:None},paths={})
        second=copy.deepcopy(first)
        second.update(tick=200,utc=first['utc']+60)
        second['resources'][APP]['oomKills']=2
        changes=history.compare(self.inv,first,second)['resources']
        self.assertEqual(changes[APP]['delta']['oomKills'],1)
        self.assertEqual(changes[DB],{'status':'unobserved'})
        self.assertNotIn(IDENTITY.encode(),history.metrics(self.inv,second))
        history.append(self.store,self.inv,first,reserve=0)
        self.assertTrue(history.append(self.store,self.inv,second,reserve=0).endswith('.incident'))
        second['resources'][APP]['oomKills']=0
        self.assertEqual(history.compare(self.inv,first,second)['resources'][APP],{'status':'reset'})
        second['resources'][APP]['instance']=IMAGE
        self.assertEqual(history.compare(self.inv,first,second)['resources'][APP],{'status':'replaced'})
        second['resources'][APP]['pid']=123
        with self.assertRaises(ValueError):history.validate(self.inv,second)

    def test_reconcile_before_and_after_link(self):
        tmp=self.store/'.pending-12345678'
        tmp.write_bytes(b'partial');tmp.chmod(0o600)
        name=history.append(self.store,self.inv,self.data,reserve=0)
        self.assertFalse(tmp.exists())
        os.link(self.store/name,tmp)
        history.append(self.store,self.inv,dict(self.data,utc=self.data['utc']+60,tick=200),reserve=0)
        self.assertFalse(tmp.exists())
        self.assertEqual(history.read_record(self.store/name),self.data)

    def test_budget_and_tamper(self):
        with self.assertRaises(ValueError):history.append(self.store,self.inv,self.data,budget=1,reserve=0)
        path=self.store/history.append(self.store,self.inv,self.data,reserve=0)
        path.write_bytes(inventory.encode(dict(self.data,freeBytes=1)))
        with self.assertRaises(ValueError):history.read_record(path)
        path.unlink();path.symlink_to(self.root/'images.tsv')
        with self.assertRaises(ValueError):history.entries(self.store)

    def test_publish_failure_preserves_last_metrics(self):
        path=self.root/'metrics.prom';path.write_bytes(b'original')
        with patch('os.replace',side_effect=OSError), self.assertRaises(OSError):
            history.publish(path,b'partial',replace_metrics=True)
        self.assertEqual(path.read_bytes(),b'original')
        history.publish(path,history.metrics(self.inv,self.data),replace_metrics=True)
        self.assertIn(b'p0_doctor_sample_timestamp_seconds',path.read_bytes())
        dashboard=json.loads((ROOT/'image/doctor/stack-health.json').read_bytes())
        self.assertTrue(all(p['datasource']['uid']=='p0-prometheus' for p in dashboard['panels']))
