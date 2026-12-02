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
import sys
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
        self.review('forgejo', 'Forgejo', POLICY.replace(b'Review fixture only.', b'No product notices selected.'))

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

    def test_element_review_requires_its_own_profile_and_no_effects(self):
        self.review('element', 'Element', POLICY.replace(b'FORGEJO1',b'ELEMENT1').replace(
            b'forgejo-roster=owner-collaborator-nonmember', b'owner-mail=private-delivery\n'
            b'element-member-a=chalkcreator\nelement-member-b=chalkmember\nelement-nonmember=chalkvisitor'))

    def test_mas_review_accepts_only_mas1_and_no_effects(self):
        self.review('matrix-authentication-service', 'MAS', POLICY.replace(b'FORGEJO1', b'MAS1').replace(
            b'forgejo-roster=owner-collaborator-nonmember',
            b'owner-mail=private-delivery\nmas-member-a=chatfirst\nmas-member-b=chatsecond\nmas-nonmember=chatoutside'))

    def test_erpnext_review_requires_a_distinct_erp1_visitor_and_no_effects(self):
        self.review('erpnext', 'ERPNext', POLICY.replace(b'FORGEJO1', b'ERP1').replace(
            b'forgejo-roster=owner-collaborator-nonmember',
            b'owner-mail=private-delivery\nerp-restricted=deskvisitor'))

    def test_qbittorrent_review_requires_explicit_nonacceptance(self):
        self.review('qbittorrent', 'qBittorrent', POLICY.replace(b'FORGEJO1', b'QBITTORRENT1').replace(
            b'forgejo-roster=owner-collaborator-nonmember',
            b'owner-mail=private-delivery\nqbt-fixture=temporary-private-original-v1'))

    def test_qbittorrent_immutable_media_checks_policy_and_config_id(self):
        image_dir = Q.parent/'image'
        with patch.object(sys, 'path', [str(image_dir), *sys.path]):
            tr = runpy.run_path(str(image_dir/'test-private-browser-transport.py'))
        media = tr['qbittorrent_review_site_policy']
        env = media.__globals__
        expected = b'owner-email\nowner-login\nqbt-legal\nqbt-private-peer\n'
        oci = b'qbittorrent.oci\td4f0b8622da58717c2baa61cc05e3d597b72032121a2cba9af29f0e334461346\n'
        table = json.dumps({'partitiontable': {'label':'gpt','sectorsize':512,'partitions':[
            {'start':2048,'type':'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'}]}}).encode()
        with tempfile.TemporaryDirectory(dir='/var/tmp') as tmp:
            base=Path(tmp); image=base/'immutable'; image.write_bytes(b'model'); image.chmod(0o400)
            for fields, pin, valid in ((expected,oci,True), (expected.replace(b'qbt-private-peer\n',b''),oci,False),
                                       (expected,oci+oci,False), (expected,oci.replace(b'd4f0',b'0000'),False)):
                def local(args, *_, **kw):
                    if args[0]=='/usr/sbin/sfdisk':return table
                    if args[0]=='unsquashfs':return fields if args[-1].endswith('site-policy.list') else pin
                    self.assertIn(args[0],('qemu-img','mcopy'))
                with patch.dict(env,standalone_image=lambda _: {'virtual-size':1},quiet=local):
                    if valid:self.assertEqual(media(image,base),sha(expected))
                    else:
                        with self.assertRaises(tr['TransportError']):media(image,base)
                self.assertEqual(list(base.iterdir()),[image])

    def review(self, service, label, original):
        with tempfile.TemporaryDirectory(dir='/var/tmp') as tmp:
            top = Path(tmp); root = top/'new'; image = top/'image'; browser = top/'browser'; policy = top/'policy'
            image.write_bytes(b'fixture'); image.chmod(0o400)
            browser.write_bytes(b'fixture/browser'); browser.chmod(0o500)
            policy.write_bytes(original); policy.chmod(0o600)
            pw = top/'node_modules/playwright'
            for directory in (pw, pw.with_name('playwright-core')):
                directory.mkdir(parents=True); (directory/'package.json').write_text('{}')
            manifest = (Q/'cases/manifest.json').read_bytes()
            doc = json.loads(manifest)
            if service == 'prometheus':
                row, = (r for r in doc['applianceCases'] if r['adapter'] == 'runners/guest_prometheus_case.py')
                legacy, = (r for r in doc['cases'] if r['adapter'] == 'runners/prometheus-browser.py')
                self.assertEqual(legacy['url'], 'https://metrics.datamancy.net/')
            elif service in ('grafana','qbittorrent','erpnext','matrix-authentication-service','element'):
                row, = (r for r in doc['applianceCases'] if r['serviceId'] == service)
                legacy, = (r for r in doc['cases'] if r['adapter'] == f'runners/{service}-browser.py')
                hostname = {'grafana':'grafana','qbittorrent':'torrents','erpnext':'erp',
                            'matrix-authentication-service':'login','element':'chat'}[service]
                self.assertEqual(legacy['url'], f'https://{hostname}.datamancy.net/')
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
                    if service == 'erpnext':
                        doc['execute'].__globals__['ERP_REVIEW_IMAGE'] = sha(b'fixture')
                    if service == 'qbittorrent':
                        doc['execute'].__globals__['QBT_REVIEW_IMAGE'] = sha(b'fixture')
                    if service == 'forgejo':
                        doc['execute'].__globals__['FORGEJO_IMAGE'] = sha(b'fixture')
                    if service == 'sogo':
                        doc['execute'].__globals__['SOGO_REVIEW_IMAGE'] = sha(b'fixture')
                    if service == 'prometheus':
                        doc['execute'].__globals__['PROMETHEUS_REVIEW_IMAGE'] = sha(b'fixture')
                    if service == 'grafana':
                        doc['execute'].__globals__['GRAFANA_REVIEW_IMAGE'] = sha(b'fixture')
                    if service == 'matrix-authentication-service':
                        doc['execute'].__globals__['MAS_REVIEW_IMAGE'] = sha(b'fixture')
                    if service == 'element':
                        doc['execute'].__globals__['ELEMENT_REVIEW_IMAGE'] = sha(b'fixture')
                if Path(path).name == 'test-private-browser-transport.py':
                    def readback(medium, scratch):
                        self.assertEqual((medium, scratch), (image, top))
                        self.assertFalse(root.exists())
                        reads.append(medium)
                    def no_launch(*a, **kw):
                        calls.append('launch')
                        raise AssertionError('no launch in review')
                    def qbt_readback(medium, scratch):
                        self.assertEqual(service, 'qbittorrent')
                        readback(medium, scratch)
                    def erp_readback(medium, scratch):
                        self.assertEqual(service, 'erpnext')
                        readback(medium, scratch)
                    def mas_readback(medium, scratch):
                        self.assertEqual(service, 'matrix-authentication-service')
                        readback(medium, scratch)
                    def element_readback(medium, scratch):
                        self.assertEqual(service, 'element')
                        readback(medium, scratch)
                    if service == 'forgejo':
                        doc.update(scoped_forgejo_site_policy=lambda image, parent: readback(image, parent) or sha(b'owner-email\nowner-login\n'),
                                   standalone_image=lambda im: self.assertEqual(im, image))
                    dedicated = ('forgejo','qbittorrent','erpnext','matrix-authentication-service','element')
                    doc.update(owner_only_site_policy=readback if service not in dedicated else no_launch,
                               qbittorrent_review_site_policy=qbt_readback, erpnext_review_site_policy=erp_readback,
                               mas_review_site_policy=mas_readback, element_review_site_policy=element_readback, launch=no_launch)
                return doc

            with patch.object(runpy, 'run_path', source), patch.object(shutil, 'disk_usage', return_value=SimpleNamespace(free=1<<40)):
                with contextlib.redirect_stdout(io.StringIO()) as result:
                    entry(['--check-appliance-browser', *args, '--no-effects'])
                self.assertIn('ADMITTED: Forgejo' if service == 'forgejo' else f'{label} live admission held', result.getvalue())
                self.assertEqual(policy.read_bytes(), original)
                for mode, flag in (('--execute-appliance-browser', '--no-effects'),
                                   ('--execute-appliance-browser', '--accept-disposable-qbt-notice'),
                                   ('--check-appliance-browser', '--accept-disposable-qbt-notice')):
                    with self.assertRaises(ValueError): entry([mode, *args, flag])
                if service in ('forgejo','erpnext','qbittorrent','sogo','prometheus','grafana','matrix-authentication-service','element'):
                    # An immutable, self-consistently hashed but non-candidate medium is not enough.
                    image.chmod(0o600); image.write_bytes(b'foreign'); image.chmod(0o400)
                    foreign = [*args]; foreign[4] = sha(b'foreign')
                    with contextlib.redirect_stderr(io.StringIO()) as refusal:
                        with self.assertRaises(ValueError):
                            entry(['--check-appliance-browser', *foreign, '--no-effects'])
                    expected = {'forgejo':'exact read-only FORGEJO1 image','erpnext':'ERP1 offline review image',
                                'qbittorrent':'QBITTORRENT1 offline review image',
                                'sogo':'SOGO1 offline review image',
                                'prometheus':'Prometheus history offline review image',
                                'grafana':'Grafana roster review image','matrix-authentication-service':'MAS1 offline review image',
                                'element':'ELEMENT1 offline review image'}[service]
                    self.assertIn(expected, refusal.getvalue())
                    image.chmod(0o600); image.write_bytes(b'fixture'); image.chmod(0o400)
                bad_pin = [*args]; bad_pin[2] = '0'*64
                with self.assertRaises(ValueError): entry(['--check-appliance-browser', *bad_pin, '--no-effects'])
                bad_policies = [original.replace(b'not-accepted', b'accept-notice'), original+b'owner-mail=private-delivery\n',
                                b'P0-COMMISSION-V1\n'+original.split(b'\n',1)[1]]
                if service == 'element':
                    bad_policies += [original.replace(b'ELEMENT1',b'MAS1'), original.replace(b'chalkvisitor',b'chalkmember'),
                                     original.replace(b'element-nonmember=',b'mas-nonmember=')]
                if service == 'matrix-authentication-service':
                    bad_policies += [original.replace(b'MAS1',b'ELEMENT1'), original.replace(b'chatoutside',b'chatfirst'),
                                     original.replace(b'chatoutside',b'foreignactor')]
                if service == 'erpnext':
                    bad_policies += [original.replace(b'deskvisitor',name) for name in (b'labowner',b'administrator',b'')]
                    bad_policies += [original+b'erp-restricted=another\n', original+b'x'*2048]
                if service == 'qbittorrent':
                    bad_policies += [original.replace(b'qbt-fixture=temporary-private-original-v1\n', b''),
                                     original.replace(b'temporary-private-original-v1', b'unknown')]
                if service == 'grafana':
                    bad_policies += [original.replace(b'grafanareader', bad) for bad in (b'grafanaeditor', b'labowner', b'admin', b'')]
                for changed in bad_policies:
                    policy.write_bytes(changed)
                    with self.assertRaises(ValueError): entry(['--check-appliance-browser', *args, '--no-effects'])
                self.assertEqual(reads, [image]); self.assertFalse(calls); self.assertFalse(root.exists())


if __name__ == '__main__':
    unittest.main()
