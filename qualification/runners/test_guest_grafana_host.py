#!/usr/bin/python3
"""No sockets, browser, deployment, credential files or phase results. Synthetic grant controls."""
from contextlib import nullcontext
from copy import deepcopy
import json
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest

spec = importlib.util.spec_from_file_location('grafana_custody',Path(__file__).with_name('guest_grafana_host.py'))
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)


class HostCustody(unittest.TestCase):
    def setUp(self):
        self.site = 'ab763793-6428-4db3-bf6f-cdf918e17ec9'
        self.native = {r:str(i)*64 for i,r in enumerate(g.ROLES)}
        self.actors = {r:{'login':'metric'+r,'email':'metric'+r+'@p0.home.arpa','nativeId':i+2,'orgId':1,
                          'subject':'12345678-abcd-4567-b890-12345678900'+str(i),'nativePasswordSha256':g.sha(self.native[r].encode())}
                       for i,r in enumerate(g.ROLES)}
        self.data = {r:{'password':c*64,'seed':c.upper()*32} for r,c in zip(g.ROLES,['a','b'])}
        binding = g.actor_binding(self.site,self.actors); self.projection_pin = 'c'*64
        self.source = {'binding':binding,'projectionSha256':self.projection_pin,'credentialPins':{r:g.pin(d) for r,d in self.data.items()},
                       'oracle':{'binding':binding,'dashboardOrigin':'editor-api','uid':'local-'+binding[:16],'id':9,'datasourceId':5,'dashboardSha256':'d'*64,
                                 'history':{'at':1735732800,'value':'1735731000.12','scrape':'1735732793.234'},'issuerPins':{r:g.sha(d['password'].encode()) for r,d in self.data.items()}}}
        self.db = {'grafana-source.private':json.dumps(self.source).encode()}
        self.held = g.sha(self.db['grafana-source.private'])
        self.db.update({f'grafana-{r}-{k}.private':json.dumps(v).encode() for r,d in self.data.items() for k,v in d.items()})
        self.sent = []; self.writes = []
        self.identity = SimpleNamespace(fixture=lambda root:nullcontext(0),browser_helper=lambda:None,
                                        private=lambda fd,name:self.db[name],SEED='[A-Z2-7]{16,128}',read_json=json.loads,
                                        save=lambda *args:self.writes.append(args[3]))

    def stop(self, grants, **overrides):
        messages = iter(grants)
        pipe = SimpleNamespace(send=self.sent.append, receive=lambda timeout:next(messages))
        with self.assertRaisesRegex(ValueError,'no replay'):
            g.exchange(**({'identity':self.identity,'mail':None,'pipe':pipe,'phase':'restore','root':Path('/never-opened'),
                         'site':self.site,'native':self.native,'predecessor':self.source['oracle']['history'],'actors':self.actors,'source_pin':self.held,'projection_pin':self.projection_pin}|overrides))

    def test_changed_native_subject_or_endpoint_projection_stops_before_grant(self):
        foreign = deepcopy(self.actors); foreign['maintainer']['subject'] = '11111111-4321-4321-baaa-111111111111'
        for changed in [{'source_pin':'e'*64},{'actors':foreign},{'projection_pin':'d'*64},{'initial':{}},
                        {'native':self.native|{'viewer':'9'*64}}]:
            self.stop([],**changed);self.assertEqual([],self.sent);self.assertEqual([],self.writes)

    def test_changed_original_seed_stops_before_grant(self):
        self.db['grafana-maintainer-seed.private'] = json.dumps('Z'*32).encode()
        self.stop([]);self.assertEqual([],self.sent);self.assertEqual([],self.writes)

    def test_recovery_releases_only_original_artifact_to_expected_role(self):
        self.stop([{'grant':'enrolled-password','role':'maintainer'},{'grant':'change-password','role':'maintainer'}]);
        self.assertEqual(self.sent[1:],[{'value':self.data['maintainer']['password']}]);self.assertEqual(['grafana-restore-host.intent'],self.writes)
        self.sent.clear();self.stop([{'grant':'enrolled-password','role':'viewer'}]);self.assertEqual(len(self.sent),1)

    def test_no_mail_or_enrollment_grants_on_recovery(self):
        for phase in ['reboot','restore']:
            steps = g.sequence(phase)
            self.assertEqual([(r,{op}) for r in g.ROLES for op in g.LOGIN],steps)
            self.assertTrue(set().union(*(ops for _,ops in steps)).isdisjoint(g.ENROLL))


if __name__ == '__main__': unittest.main()
