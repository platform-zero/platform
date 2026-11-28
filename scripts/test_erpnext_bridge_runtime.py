"""Frappe and RQ runtime commands stay within the native ERP Valkey ACL."""
import asyncio
import os
import unittest
from unittest.mock import patch

import erpnext_redis_bridge as bridge
from test_erpnext_redis_bridge import FakeWriter


class ErpBridgeRuntimeTest(unittest.TestCase):
    def test_authenticated_native_manifest_commands_share_the_installers_key(self):
        async def exchange():
            client, provider = asyncio.StreamReader(), asyncio.StreamReader()
            upstream, downstream = FakeWriter(), FakeWriter()
            manifest = b'\x80\x04assets_json\x00'
            for command in ((b'AUTH', b'erp-app', b'a' * 64),
                            (b'GET', b'assets_json'), (b'SET', b'assets_json', manifest),
                            (b'DEL', b'assets_json')):
                client.feed_data(bridge.frame(*command))
            client.feed_eof()
            provider.feed_data(b'+OK\r\n')
            with patch.dict(os.environ, {'ERP_CLIENT_PASSWORD': 'a' * 64,
                                         'ERP_PROVIDER_PASSWORD': 'b' * 64}), \
                    patch.object(bridge.asyncio, 'open_connection', return_value=(provider, upstream)):
                await bridge.client_connected(client, downstream)
            key = b'p0_erp|p0v3-bench|assets_json'
            self.assertEqual(bridge.frame(b'AUTH', b'erpnext', b'b' * 64) +
                             bridge.frame(b'GET', key) + bridge.frame(b'SET', key, manifest) +
                             bridge.frame(b'DEL', key), bytes(upstream.sent))
        asyncio.run(exchange())

    def test_only_exact_native_shapes_are_translated(self):
        for command in ([b'GET', b'other_assets_json'], [b'GET', b'p0_erp|assets_json'],
                        [b'SET', b'p0_erp|other', b'assets_json'],
                        [b'DEL', b'assets_json', b'other'], [b'MGET', b'assets_json'],
                        [b'SET', b'assets_json', b'value', b'EX', b'30'], [b'KEYS', b'assets_json']):
            with self.subTest(command=command):
                self.assertEqual(command, bridge.MODULE.scope_native_command(command))
        self.assertFalse(bridge.permitted([b'KEYS', b'assets_json']))

    def test_rq_client_discovery_queries_only_its_own_connection(self):
        scope = bridge.MODULE.scope_native_command
        self.assertEqual([b'CLIENT', b'INFO'], scope([b'client', b'list']))
        for command in ([b'CLIENT', b'LIST', b'TYPE', b'normal'], [b'CLIENT', b'SETNAME', b'worker']):
            self.assertEqual(command, scope(command))


if __name__ == '__main__':
    unittest.main()
