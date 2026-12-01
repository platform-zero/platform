#!/usr/bin/env python3
"""Selector/closure and no-effects controls; no image, browser, or site is used."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

Q = Path(__file__).resolve().parents[1]
POLICY = (b'P0-COMMISSION-FORGEJO1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
          b'qbittorrent=not-accepted\nforgejo-roster=owner-collaborator-nonmember\nReview fixture only.\n')


def sha(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipIf(os.getuid() == 0, 'run as the ordinary reviewer')
class Review(unittest.TestCase):
    def test_no_effects_binds_closure_and_preserves_explicit_nonacceptance(self):
        self.review('forgejo', 'Forgejo', POLICY)

    def test_sogo_review_remains_in_its_own_profile(self):
        self.review('sogo', 'SOGo', POLICY.replace(b'FORGEJO1', b'SOGO1').replace(
            b'forgejo-roster=owner-collaborator-nonmember', b'sogo=private-drafts'))

    def test_prometheus_selects_only_the_appliance_row(self):
        self.review('prometheus', 'Prometheus', POLICY.replace(b'FORGEJO1', b'PROMETHEUS-V1').replace(
            b'forgejo-roster=owner-collaborator-nonmember', b'owner-mail=private-delivery'))

    def test_grafana_requires_the_appliance_row_and_two_distinct_roles(self):
        self.review('grafana', 'Grafana', POLICY.replace(b'FORGEJO1', b'GRAFANA1').replace(
            b'forgejo-roster=owner-collaborator-nonmember',
            b'owner-mail=private-delivery\ngrafana-maintainer=grafanaeditor\ngrafana-viewer=grafanareader'))

    def review(self, service, label, original):
        with tempfile.TemporaryDirectory(dir='/var/tmp') as tmp:
            top = Path(tmp); root = top/'new'; image = top/'image'; browser = top/'browser'; policy = top/'policy'
            image.write_bytes(b'fixture'); image.chmod(0o400)
            browser.write_bytes(b'fixture/browser'); browser.chmod(0o500)
            policy.write_bytes(original)
            pw = top/'node_modules/playwright'
            for directory in (pw, pw.with_name('playwright-core')):
                directory.mkdir(parents=True); (directory/'package.json').write_text('{}')
            manifest = (Q/'cases/manifest.json').read_bytes()
            doc = json.loads(manifest)
            if service == 'prometheus':
                row, = (r for r in doc['applianceCases'] if r['adapter'] == 'runners/guest_prometheus_case.py')
                legacy, = (r for r in doc['cases'] if r['adapter'] == 'runners/prometheus-browser.py')
                self.assertEqual(legacy['url'], 'https://metrics.datamancy.net/')
            elif service == 'grafana':
                row, = (r for r in doc['applianceCases'] if r['serviceId'] == 'grafana')
                legacy, = (r for r in doc['cases'] if r['adapter'] == 'runners/grafana-browser.py')
                self.assertEqual(legacy['url'], 'https://grafana.datamancy.net/')
            else:
                row, = (r for r in doc['cases'] if r['adapter'] == f'runners/{service}-browser.py')
            files = sorted({row['runner'], row['adapter'], *row['runnerFiles']})
            pins = sha(''.join(f'{name}\t{sha((Q/name).read_bytes())}\n' for name in files).encode())
            args = [f'{service}--workflow--web--browser', sha(manifest), pins, str(image), sha(image.read_bytes()), str(root), str(browser),
                    sha(browser.read_bytes()), str(pw), str(policy)]
            load = runpy.run_path
            entry = load(str(Q/'scripts/qualified-runner.py'))['appliance_browser']
            reads = []; calls = []

            def source(path, *a, **kw):
                doc = load(path, *a, **kw)
                if Path(path).name == 'appliance_keycloak_case.py':
                    doc['execute'].__globals__['PW_TREE'] = doc['playwright_tree'](pw)
                    if service == 'grafana':
                        doc['execute'].__globals__['GRAFANA_REVIEW_IMAGE'] = sha(b'fixture')
                if Path(path).name == 'test-private-browser-transport.py':
                    def readback(medium, scratch):
                        self.assertEqual((medium, scratch), (image, top))
                        self.assertFalse(root.exists())
                        reads.append(medium)
                    def no_launch(*a, **kw):
                        calls.append('launch')
                        raise AssertionError('no launch in review')
                    doc.update(owner_only_site_policy=readback, launch=no_launch)
                return doc

            with patch.object(runpy, 'run_path', source), patch.object(shutil, 'disk_usage', return_value=SimpleNamespace(free=1<<40)):
                with contextlib.redirect_stdout(io.StringIO()) as result:
                    entry(['--check-appliance-browser', *args, '--no-effects'])
                self.assertIn(f'{label} live admission held', result.getvalue())
                self.assertEqual(policy.read_bytes(), original)
                for mode, flag in (('--execute-appliance-browser', '--no-effects'),
                                   ('--execute-appliance-browser', '--accept-disposable-qbt-notice'),
                                   ('--check-appliance-browser', '--accept-disposable-qbt-notice')):
                    with self.assertRaises(ValueError): entry([mode, *args, flag])
                if service == 'grafana':
                    # An immutable, self-consistently hashed but non-candidate medium is not enough.
                    image.chmod(0o600); image.write_bytes(b'foreign'); image.chmod(0o400)
                    foreign = [*args]; foreign[4] = sha(b'foreign')
                    with contextlib.redirect_stderr(io.StringIO()) as refusal:
                        with self.assertRaises(ValueError):
                            entry(['--check-appliance-browser', *foreign, '--no-effects'])
                    self.assertIn('Grafana roster review image', refusal.getvalue())
                    image.chmod(0o600); image.write_bytes(b'fixture'); image.chmod(0o400)
                bad_pin = [*args]; bad_pin[2] = '0'*64
                with self.assertRaises(ValueError): entry(['--check-appliance-browser', *bad_pin, '--no-effects'])
                bad_policies = [original.replace(b'not-accepted', b'accept-notice'), original+b'owner-mail=private-delivery\n',
                                b'P0-COMMISSION-V1\n'+original.split(b'\n',1)[1]]
                if service == 'grafana':
                    bad_policies += [original.replace(b'grafanareader', bad) for bad in (b'grafanaeditor', b'labowner', b'admin', b'')]
                for changed in bad_policies:
                    policy.write_bytes(changed)
                    with self.assertRaises(ValueError): entry(['--check-appliance-browser', *args, '--no-effects'])
                self.assertEqual(reads, [image]); self.assertFalse(calls); self.assertFalse(root.exists())


if __name__ == '__main__':
    unittest.main()
