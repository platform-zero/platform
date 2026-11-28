#!/usr/bin/env python3
"""Synthetic, in-memory OCI fixtures for the optional executable audit."""

from collections import defaultdict
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest


spec = importlib.util.spec_from_file_location('guest_executables', Path(__file__).with_name('check-guest-executables.py'))
audit = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = audit
spec.loader.exec_module(audit)


def put(archive, name, content=b'', *, mode=0o644, kind=tarfile.REGTYPE, link=''):
    m = tarfile.TarInfo(name)
    m.mode, m.type, m.linkname, m.size = mode, kind, link, len(content)
    archive.addfile(m, io.BytesIO(content))


def fixture_archive(path, layers, *, bad_layer_digest=False):
    def encoded(value):
        return json.dumps(value).encode()

    with tarfile.open(path, 'w') as out:
        def blob(data, typ, wrong_digest=False):
            digest = '0' * 64 if wrong_digest else hashlib.sha256(data).hexdigest()
            put(out, 'blobs/sha256/' + digest, data)
            return dict(mediaType=typ, size=len(data), digest='sha256:' + digest)

        config = blob(encoded(dict(config=dict(Entrypoint=['/bin/tini'], Cmd=['--', 'worker'],
                                               Env=['PATH=/opt/work/bin:/bin'], WorkingDir='/opt/work'))),
                      'application/vnd.oci.image.config.v1+json')
        layers = [blob(gzip.compress(layer), 'application/vnd.oci.image.layer.v1.tar+gzip', bad_layer_digest)
                  for layer in layers]
        manifest = blob(encoded(dict(config=config, layers=layers)), 'application/vnd.oci.image.manifest.v1+json')
        put(out, 'index.json', encoded(dict(manifests=[manifest])))
    return config['digest'].split(':')[1]


def tar_bytes(*members):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w') as t:
        for name, kwargs in members:
            put(t, name, **kwargs)
    return stream.getvalue()


class ExecutableAuditTests(unittest.TestCase):
    def test_overlay_permissions_mounts_and_tini(self):
        lower = tar_bytes(
            ('usr/bin/tini', dict(mode=0o755)),
            ('bin', dict(kind=tarfile.SYMTYPE, link='usr/bin')),
            ('opt/work/bin/worker', dict(mode=0o755)),
            ('opt/work/bin/stale', dict(mode=0o755)),
            ('usr/bin/removed', dict(mode=0o755)),
        )
        upper = tar_bytes(
            ('opt/work/bin/worker', dict(mode=0o700)),
            ('opt/work/bin/.wh..wh..opq', {}),  # hides lower files, not this layer's worker
            ('usr/bin/.wh.removed', {}),
            ('usr/bin/probe', dict(kind=tarfile.LNKTYPE, link='usr/bin/tini')),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'fixture.oci'
            config, tree, count = audit.load_image(path, fixture_archive(path, [lower, upper]))
        self.assertEqual(count, 2)
        self.assertNotIn('/opt/work/bin/stale', tree)
        self.assertNotIn('/usr/bin/removed', tree)
        unit = defaultdict(list, User=['1000:1000'], Volume=['/site/runner:/run/secrets/runner:ro'],
                           ExecStartPost=['/usr/libexec/p0/guest-ready fixture "exec" "probe"'])
        result = audit.check_unit('fixture', unit, config, tree)
        self.assertEqual([s for s, _ in result['diagnostics']], ['permission'])
        self.assertIn("tini child 'worker'", result['diagnostics'][0][1])
        self.assertIn(('readiness executable', 'probe', '/usr/bin/probe'), result['resolutions'])
        unit['Entrypoint'] = ['"/run/secrets/runner"']
        result = audit.check_unit('fixture', unit, config, tree)
        self.assertEqual(result['argv'], ['/run/secrets/runner'])
        self.assertEqual([s for s, _ in result['diagnostics']], ['mount'])

    def test_shebang_env_and_guest_path_resolution(self):
        self.assertEqual(audit.interpreter(b'#!/usr/bin/env -S python3 -s\n'), ('/usr/bin/env', 'python3'))
        self.assertEqual(audit.interpreter(b'#!/bin/sh\r\n'), ('/bin/sh\r',))
        tree = {'/': audit.DIRECTORY, '/dir': audit.DIRECTORY, '/dir/sub': audit.DIRECTORY,
                '/dir/exe': audit.Node('file', 0o755, 0, 0),
                '/link': audit.Node('sym', 0, 0, 0, '/dir/sub'),
                '/loop': audit.Node('sym', 0, 0, 0, 'loop'),
                '/outside': audit.Node('sym', 0, 0, 0, '../../../../etc/passwd')}
        view = audit.View(tree, set(), 1000, 1000)
        self.assertEqual(view.resolve('/link/../exe')[0], '/dir/exe')
        with self.assertRaisesRegex(audit.LookupErrorDetail, 'unresolvable symlink'):
            view.resolve('/loop')
        with self.assertRaisesRegex(audit.LookupErrorDetail, '/etc absent from OCI'):
            view.resolve('/outside')

    def test_unsafe_members_and_digest_errors(self):
        layer = tar_bytes(('../escape', {}))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'fixture.oci'
            with self.assertRaisesRegex(ValueError, 'unsafe tar member'):
                audit.load_image(path, fixture_archive(path, [layer]))
            with self.assertRaisesRegex(ValueError, 'layer digest mismatch'):
                audit.load_image(path, fixture_archive(path, [tar_bytes(('bin/test', {}))], bad_layer_digest=True))
            self.assertFalse((path.parent / 'escape').exists())

    def test_busybox_dispatch_requires_applet(self):
        names = b'arch ash awk base64 basename cat chmod cut date dd df grep head ls mkdir pwd sed sleep sort tar'
        applets = audit.busybox_applets(b'\xff\0' + names.replace(b' ', b'\0') + b'\0\xff')
        self.assertIn('grep', applets)
        tree = {'/': audit.DIRECTORY, '/bin': audit.DIRECTORY,
                '/bin/busybox': audit.Node('file', 0o755, 0, 0, applets=applets),
                '/bin/not-an-applet': audit.Node('sym', 0, 0, 0, 'busybox')}
        unit = defaultdict(list, User=['1000:1000'], Entrypoint=['"/bin/not-an-applet"'])
        result = audit.check_unit('fixture', unit, {}, tree)
        self.assertIn("applet 'not-an-applet' absent", result['diagnostics'][0][1])


if __name__ == '__main__':
    unittest.main()
