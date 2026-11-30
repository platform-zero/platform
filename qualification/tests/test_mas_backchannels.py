"""Controls for the MAS-specific compiled-unit audit (synthetic unit text only)."""
import contextlib
import io
from pathlib import Path
import runpy
import tempfile
import unittest

inspect = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/check-mas-backchannels.py'))['inspect']


class DirectEdges(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.units = Path(tmp.name).resolve()
        for net in ('mas-web', 'synapse-web', 'peer'):
            name = 'p0v3-vm-net-' + net
            (self.units / (name + '.network')).write_text(f'[Network]\nNetworkName={name}\nInternal=true\n')
        self.container('caddy', ['mas-web', 'synapse-web'])
        self.container('mas', ['mas-web'])
        self.container('synapse', ['synapse-web'])

    def container(self, peer, nets, *, scoped=False):
        lines = [f'[Container]\nContainerName=p0v3-vm-{peer}']
        for net in nets:
            name, sep, aliases = net.partition(':')
            lines.append(f'Network=p0v3-vm-net-{name}.network{sep}{aliases}')
        if not scoped:
            lines.append(f'NetworkAlias={peer}')
        (self.units / f'p0v3-vm-{peer}.container').write_text('\n'.join(lines) + '\n')

    def result(self):
        with contextlib.redirect_stdout(io.StringIO()) as capture:
            both = inspect(self.units)
        return both, capture.getvalue()

    def test_ingress_edges_do_not_compose(self):
        both, text = self.result()
        self.assertFalse(both)
        self.assertEqual(2, text.count('NO declared named edge'))
        self.assertEqual(2, text.count('(separate ingress edge): True'))

    def test_direct_network_with_scoped_and_global_short_names(self):
        self.container('mas', ['mas-web', 'peer'])
        self.container('synapse', ['synapse-web:alias=front', 'peer:alias=synapse'], scoped=True)
        both, text = self.result()
        self.assertTrue(both)
        self.assertIn('mas -> http://synapse:8008: peer', text)
        self.assertIn('synapse -> http://mas:8080: peer', text)

    def test_short_name_on_wrong_network_is_one_way_only(self):
        self.container('mas', ['mas-web', 'peer'])
        self.container('synapse', ['synapse-web:alias=synapse', 'peer:alias=front'], scoped=True)
        both, text = self.result()
        self.assertFalse(both)
        self.assertIn('mas -> http://synapse:8008: NO declared named edge', text)
        self.assertIn('synapse -> http://mas:8080: peer', text)

    def test_missing_network_definition_is_not_negative_evidence(self):
        (self.units / 'p0v3-vm-net-mas-web.network').unlink()
        with self.assertRaises(FileNotFoundError):
            self.result()


if __name__ == '__main__':
    unittest.main()
