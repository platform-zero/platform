"""Apply the proposal to a disposable source copy. Request controls never open a case or socket."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch, sentinel
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # unchanged transport import dependencies
RELATIVE = Path('qualification/runners/observability_native.py')
PROPOSAL = HERE.parent / 'coordination/browser-audit/proposals/grafana-native-allowlist.patch'


def body_sha(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class GrafanaAllowlist(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        copy = Path(tmp.name) / RELATIVE
        copy.parent.mkdir(parents=True)
        shutil.copyfile(HERE / RELATIVE.name, copy)
        subprocess.run(['git', 'apply', '--whitespace=error', str(PROPOSAL)], cwd=tmp.name, check=True)
        spec = importlib.util.spec_from_file_location('proposed_grafana_transport', copy)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def setUp(self):
        transport = self.module.NativeQualificationTransport
        self.t = transport.__new__(transport)  # no constructor, gate, disk, credentials or product
        self.t.phase = 'INSTALL'
        self.t.service = 'grafana'
        self.t.invocation = {'invocationId': 'offline-control'}
        self.t.context = {'viewerAuthorizationSha256': 'a' * 64,
                          'sourceStoppedProofSha256': 'b' * 64, 'targetIsolationProofSha256': 'c' * 64}
        self.t.case = Path('/never-opened')
        self.t._public = Mock(return_value=sentinel.terminal)
        uid = 'p0-' + hashlib.sha256(b'offline-control').hexdigest()[:12]
        self.by_uid = '/api/dashboards/uid/' + uid
        panel = {'uid': uid, 'title': 'P0 original observability ' + uid}
        self.probe = {'dashboard': panel, 'overwrite': False}
        self.dashboard = {'dashboard': dict(panel, panels=[]), 'overwrite': False}
        self.viewer = dict.fromkeys(('login', 'email', 'name', 'password'), 'offline-only')
        self.seals = {
            self.t.case / 'grafana-dashboard-create.intent.json': {
                'uid': uid, 'bodySha256': body_sha(self.dashboard), 'phase': 'INSTALL'},
            self.t.case / 'grafana-viewer-create.intent.json': {
                'viewer': self.viewer['login'], 'credentialSha256': 'a' * 64,
                'bodySha256': body_sha(self.viewer), 'phase': 'INSTALL'}}
        reader = patch.object(self.module, 'load_json', side_effect=self.seals.__getitem__)
        self.read_seal = reader.start()
        self.addCleanup(reader.stop)
        self.writes = [dict(tag='original-viewer-create', path='/api/admin/users', body=self.viewer),
                       dict(tag='original-dashboard-create', path='/api/dashboards/db', body=self.dashboard),
                       dict(tag='viewer-dashboard-write-denial', path='/api/dashboards/db', body=self.probe,
                            principal='VIEWER', expect_denied=True)]

    def request(self, tag, path, *, method='GET', **kwargs):
        return self.t.request('grafana', tag, method, path, **kwargs)

    def reject(self, **kwargs):
        self.t._public.reset_mock()
        with self.assertRaises(ValueError):
            self.request(**kwargs)
        self.t._public.assert_not_called()

    def test_original_bodyless_reads_in_both_phases(self):
        query = urlencode({'query': 'p0v3_synthetic_probe{fixture="node-exporter"}'})
        reads = [('sealed-datasource-readback', '/api/datasources', {}),
                 ('real-prometheus-proxy', '/api/datasources/proxy/uid/p0-prometheus/api/v1/query?' + query, {}),
                 ('original-users-readback', '/api/org/users', {}), ('admin-stats-read', '/api/admin/stats', {}),
                 ('viewer-admin-denial', '/api/admin/stats', dict(principal='VIEWER', expect_denied=True)),
                 ('original-dashboard-readback', self.by_uid, {}),
                 ('viewer-original-dashboard', self.by_uid, dict(principal='VIEWER')),
                 ('unprivileged-original-denial', self.by_uid, dict(unauthorized=True))]
        for self.t.phase in ('INSTALL', 'RESTORE'):
            for tag, path, options in reads:
                with self.subTest(phase=self.t.phase, tag=tag):
                    self.assertIs(self.request(tag, path, **options), sentinel.terminal)
        self.read_seal.assert_not_called()

    def test_exact_install_posts_only(self):
        for op in self.writes:
            with self.subTest(tag=op['tag']):
                self.assertIs(self.request(method='POST', **op), sentinel.terminal)
                for different in [dict(tag='different-intent'), dict(body=None), dict(unauthorized=True),
                                  dict(principal='VIEWER' if op.get('principal') != 'VIEWER' else 'OWNER'),
                                  dict(expect_denied=not op.get('expect_denied', False)), dict(path=op['path'] + '/')]:
                    self.reject(method='POST', **(op | different))
        for op in self.writes[1:]:
            for changes in [dict(overwrite=True), dict(dashboard={'uid': 'p0-aaaaaaaaaaaa'})]:
                self.reject(method='POST', **(op | dict(body=op['body'] | changes)))
        self.reject(method='POST', **(self.writes[-1] | dict(body=self.dashboard)))

    def test_changed_intents_or_bodies_refused(self):
        for op, field in zip(self.writes, ['name', 'dashboard', 'dashboard']):
            with self.subTest(tag=op['tag']):
                body = op['body'].copy()
                body[field] = (dict(body[field], title='changed') if isinstance(body[field], dict) else 'changed')
                self.reject(method='POST', **(op | dict(body=body)))
        self.t.context['viewerAuthorizationSha256'] = 'd' * 64
        self.reject(method='POST', **self.writes[0])
        self.t.context['viewerAuthorizationSha256'] = 'a' * 64
        for seal in self.seals.values():
            seal['phase'] = 'RESTORE'
        for op in self.writes:
            self.reject(method='POST', **op)

    def test_missing_seal_stops_before_send(self):
        self.read_seal.side_effect = FileNotFoundError('missing control intent')
        for op in self.writes:
            with self.subTest(tag=op['tag']), self.assertRaises(FileNotFoundError):
                self.request(method='POST', **op)
        self.t._public.assert_not_called()

    def test_no_recovery_posts_even_with_matching_intents(self):
        for self.t.phase in ('RESTORE', 'REBOOT'):
            for op in self.writes:
                with self.subTest(phase=self.t.phase, tag=op['tag']):
                    self.reject(method='POST', **op)
        self.read_seal.assert_not_called()

    def test_near_matches_are_not_routes(self):
        for tag, path in [('original-dashboard-readback', self.by_uid), ('admin-stats-read', '/api/admin/stats'),
                          ('sealed-datasource-readback', '/api/datasources'), ('original-users-readback', '/api/org/users')]:
            for other in [path + '/', path + '/child', path + '?x=1', path[:-1], path + '0']:
                with self.subTest(tag=tag, path=other):
                    self.reject(tag=tag, path=other)
            self.reject(tag=tag, path=path, method='POST', body={})
            self.reject(tag=tag, path=path, body={})
        self.reject(tag='viewer-admin-denial', path='/api/admin/stats', principal='VIEWER')
        self.reject(tag='unprivileged-original-denial', path=self.by_uid)
        self.reject(tag='real-prometheus-proxy', path='/api/datasources/proxy/uid/p0-prometheus/api/v1/query?query=up')

    def test_restore_read_still_requires_proof(self):
        self.t.phase = 'RESTORE'
        self.t.context['targetIsolationProofSha256'] = ''
        self.reject(tag='admin-stats-read', path='/api/admin/stats')


if __name__ == '__main__':
    unittest.main()
