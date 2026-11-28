"""Detached cross-reader fixtures; no connections, external domains or native tools."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

from portable_site import bound_site, read_site, request_site


class PortableSiteTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix='pa-')
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name).resolve()
        self.runner_spec = importlib.util.spec_from_file_location('qualified_runner',
            Path(__file__).resolve().parent.parent / 'scripts/qualified-runner.py')
        self.runner = importlib.util.module_from_spec(self.runner_spec)
        self.runner_spec.loader.exec_module(self.runner)

    def projection(self, site_id='cedar', generation='q-0123456789ab'):
        domain = site_id + '.example.test'
        root = self.root / (site_id + '-' + generation[-4:]); root.mkdir(mode=0o700)
        run = self.root / ('r-' + site_id + generation[-1]); run.mkdir(mode=0o700)
        evidence = root / 'release'; evidence.mkdir(mode=0o700)
        return root, dict(schemaVersion=1, siteId=site_id, generation=generation, privateDomain=domain,
            candidateSha256='a'*64, suiteSha256='b'*64, controllerSha256='c'*64, sitePolicySha256='d'*64,
            issuer='https://auth.'+domain+'/realms/p0v3',
            hosts={'apex':domain, 'auth':'auth.'+domain, 'bookstack':'bookstack.'+domain},
            controlSocket=str(run / 'owner.sock'), evidenceRoot=str(evidence))

    @staticmethod
    def pin(root, wire, name='portable-site.json'):
        path = root / name
        text = wire if isinstance(wire,str) else json.dumps(wire)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,0o600),'w',encoding='utf-8') as stream:
            stream.write(text)
        return {'path':str(path),'sha256':hashlib.sha256(text.encode()).hexdigest()}

    def invocation(self, root, wire):
        site = {key:wire[key] for key in ('siteId','candidateSha256','suiteSha256','controllerSha256')}
        site['pin'] = self.pin(root, wire)
        return dict(serviceId='bookstack',surface='WEB',binding={'generationId':wire['generation'],
            'candidate':{'sitePolicySha256':wire['sitePolicySha256']}, 'portableSite':site})

    def test_two_sites_owner_route_not_ambient(self):
        for name in ('cedar','birch'):
            root, wire = self.projection(name)
            invocation = self.invocation(root,wire)
            site = bound_site(invocation, str(root))
            self.assertEqual(site.host('apex'), site.domain)
            url = 'https://' + site.host('bookstack') + '/'
            self.assertEqual(site.route(url, 'bookstack').geturl(), url)
            for foreign in ('https://bookstack.datamancy.net/', f'https://arbitrary.{site.domain}/', url+'#'):
                with self.assertRaises(ValueError): site.route(foreign, 'bookstack')
            with self.assertRaises(ValueError): self.runner.selected_case_url(root,invocation,{'portableCaseUrl':url},{})
            invocation.update(serviceId='openbao', surface='HEADLESS')
            self.assertEqual(self.runner.selected_case_url(root,invocation,{'portableCaseUrl':'https://bao:8200'},{}),
                             'https://bao:8200')
            with self.assertRaises(ValueError):
                self.runner.selected_case_url(root,invocation,{'portableCaseUrl':'https://bao:8200'},{'P0V3_CASE_URL':url})
            self.assertIsNone(self.runner.selected_case_url(root,invocation,{},{}))
            invocation['binding']['generationId'] = 'q-abcdef012345'
            with self.assertRaises(ValueError): bound_site(invocation,str(root))

    def test_rejects_alias_duplicate_and_over_budget_socket(self):
        root, wire = self.projection()
        good = self.pin(root,wire)
        for name, source in [('dup',json.dumps(wire)[:-1] + ',"\\u0073iteId":"cedar"}'),
                             ('foreign',dict(wire,issuer='https://auth.foreign.example.test/realms/p0v3')),
                             ('swapped',dict(wire,hosts=wire['hosts'] | {'bookstack':wire['hosts']['auth']})),
                             ('long',dict(wire,controlSocket='/'+'é'*54))]:
            pin = self.pin(root,source,name)
            with self.assertRaises(ValueError): read_site(pin['path'],pin['sha256'])
        alias = root / 'symbolic'; alias.symlink_to(good['path'])
        with self.assertRaises(ValueError): read_site(str(alias),good['sha256'])
        hard = root / 'hard'; os.link(good['path'],hard)
        with self.assertRaises(ValueError): read_site(str(hard),good['sha256'])

    def test_adapter_request_cannot_opt_in_to_stopped_install(self):
        root, wire = self.projection(); inv = self.invocation(root, wire)
        inv['binding']['phase'] = 'INSTALL'
        Path(wire['controlSocket']).parent.rmdir()
        request = {'invocation': inv, 'artifactDirectory': str(root), 'stopped_install': True}
        with self.assertRaises(FileNotFoundError): request_site(request)
        self.assertEqual(bound_site(inv, str(root), stopped_install=True).issuer, wire['issuer'])
        inv['binding']['phase'] = 'RESTORE'
        with self.assertRaises(ValueError): bound_site(inv, str(root), stopped_install=True)
        with self.assertRaises(FileNotFoundError): request_site(request)

    def test_history_cannot_select_a_portable_route(self):
        info = {'binding':{}}
        url = 'https://bookstack.datamancy.net/'
        self.assertEqual(self.runner.selected_case_url(self.root,info,{}, {'P0V3_CASE_URL':url}),url)
        with self.assertRaises(ValueError): self.runner.selected_case_url(self.root,info,{'portableCaseUrl':url},{})


if __name__ == '__main__':
    unittest.main()
