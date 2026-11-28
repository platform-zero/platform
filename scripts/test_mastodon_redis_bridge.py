"""Fixed Mastodon v4.7.4/Sidekiq8.1.6/SUJ8.1.0 broker source regressions."""
if not __debug__:
    raise SystemExit('Optimized test imports forbidden')
import hashlib
import importlib.util
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'runtime/compat/resources/mastodon_redis_bridge.py'
spec = importlib.util.spec_from_file_location('mastodon_native_redis_bridge', SOURCE)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class FixedMastodonNativeRedisProfile(unittest.TestCase):
    generation = 'q-abcdef123456'
    lua = b'return redis.call("HGET", KEYS[1], ARGV[1])'
    sha = hashlib.sha1(lua).hexdigest()

    def profile(self):
        return bridge.Profile(self.generation, {self.sha: hashlib.sha256(self.lua).hexdigest()})

    def test_native_unprefixed_sidekiq_rails_streaming_and_suj_are_admitted(self):
        profile = self.profile()
        for key in (b'feed:home:42', b'cache:accounts/42', b'queue:default', b'queues', b'processes',
                    b'schedule', b'retry', b'dead', b'schedules', b'schedules_changed',
                    b'sidekiq-scheduler:states', b'uniquejobs:a:RUN:LOCKED',
                    b'p0v3-mastodon-q-abcdef123456:123:abcdef123456:work',
                    b'subscribed:timeline:42:notifications'):
            profile.key(key)
        profile.check([b'SCRIPT', b'LOAD', self.lua])
        profile.check([b'EVALSHA', self.sha.encode(), b'1', b'uniquejobs:a:RUN:LOCKED', b'arg'])
        profile.check([b'SSCAN', b'processes', b'0', b'COUNT', b'50'])
        profile.check([b'PUBLISH', b'timeline:direct:42', b'event'])
        profile.check([b'SUBSCRIBE', b'timeline:42:notifications'])
        profile.check([b'PUBLISH', b'uniquejobs:changelog', b'entry'])
        self.assertEqual('INFO', profile.check([b'INFO']))
        self.assertEqual('INFO', profile.check([b'INFO', b'server']))

    def test_unknown_keys_cross_generation_global_metadata_and_script_bypass_fail_closed(self):
        profile = self.profile()
        for operation in ([b'GET', b'app:erp:secret'], [b'SET', b'app:mastodon:fictional', b'x'],
                          [b'GET', b'p0v3-mastodon-q-111111111111:123:abcdef123456:work'],
                          [b'DEL', b'queue:default', b'app:erp:secret'], [b'INFO', b'keyspace'], [b'CONFIG', b'GET', b'*'],
                          [b'PUBSUB', b'CHANNELS'], [b'ACL', b'LIST'], [b'MONITOR'], [b'MIGRATE'],
                          [b'FLUSHALL'], [b'SELECT', b'0'], [b'SCAN', b'0'], [b'KEYS', b'*'],
                          [b'PUBLISH', b'erp:events', b'leak'], [b'SUBSCRIBE', b'erp:events'],
                          [b'SCRIPT', b'FLUSH', self.lua], [b'SCRIPT', b'LOAD', self.lua + b' '],
                          [b'EVAL', self.lua, b'0'], [b'EVALSHA', b'0' * 40, b'0']):
            with self.subTest(operation=operation[0]):
                with self.assertRaises(ValueError): profile.check(operation)

    def test_native_multi_key_script_shape_and_budget_reject_missing_foreign_or_huge(self):
        profile = self.profile()
        for operation in ([b'DEL'], [b'MSET', b'queue:default'],
                          [b'BLPOP', b'queue:default', b'60'],
                          [b'EVALSHA', self.sha.encode(), b'2', b'uniquejobs:a'],
                          [b'EVALSHA', self.sha.encode(), b'2', b'uniquejobs:a', b'erp:private'],
                          [b'SCAN', b'0', b'MATCH', b'*', b'COUNT', b'50'],
                          [b'SCAN', b'0', b'MATCH', b'uniquejobs:*', b'COUNT', b'999999']):
            with self.subTest(operation=operation[0]):
                with self.assertRaises(ValueError): profile.check(operation)

    def test_pinned_native_approval_and_sidekiq_cleanup_keys(self):
        profile = self.profile()
        for operation in ([b'INCRBY', b'activity:accounts:local:1775001600', b'1'],
                          [b'PFADD', b'activity:logins:1775001600', b'12'],
                          [b'PFCOUNT', b'activity:logins:1775001600', b'activity:logins:14'],
                          [b'HGET', b'account:12:regeneration', b'status'],
                          [b'SET', b'process_cleanup', b'1', b'NX', b'EX', b'60']):
            command = profile.check(operation)
            native = profile.backend_args(command, operation)
            prefix = b'p0v3-mastodon-q-abcdef123456:native:'
            self.assertEqual(native[1], prefix + operation[1])
            if command == 'PFCOUNT':
                self.assertEqual(native[2], prefix + operation[2])
            else:
                self.assertEqual(native[2:], operation[2:])
        ordinary = [b'SET', b'cache:x', b'activity:logins:14']
        self.assertEqual(ordinary, profile.backend_args(profile.check(ordinary), ordinary))
        for operation in ([b'GET', b'activity:accounts:remote:3'], [b'PFADD', b'activity:logins:foreign', b'1'],
                          [b'HGET', b'account:42:other', b'status'], [b'HGET', b'account:0:regeneration', b'x'],
                          [b'GET', b'process_cleanup'], [b'SET', b'process_cleanup', b'persistent'],
                          [b'GET', prefix + b'activity:accounts:local:3'],
                          [b'PFCOUNT', b'activity:logins:1775001600', b'app:erp:secret'],
                          [b'EVALSHA', self.sha.encode(), b'1', b'account:42:regeneration']):
            with self.assertRaises(ValueError):
                profile.check(operation)

    def test_release_custody_is_scoped_and_secrets_remain_private(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory, 'mastodon-redis-bridge.json')
            release.write_bytes(b'{}'); release.chmod(0o444)
            # Use the actual descriptor stat, substituting the guest root and runtime UID.
            fstat = os.fstat

            def root_owned(fd):
                observed = list(fstat(fd))
                observed[4:6] = [0, 0]
                return os.stat_result(observed)

            with patch.object(bridge, 'CONFIG', str(release)), patch.object(bridge.os, 'fstat', root_owned), \
                    patch.object(bridge.os, 'getuid', return_value=1000):
                self.assertEqual(b'{}', bridge.release_asset(str(release), 2))
                with self.assertRaises(ValueError):
                    bridge.private(str(release))
                with self.assertRaises(ValueError):
                    bridge.release_asset(str(release), 1)
                hardlink = Path(directory, 'second.json')
                hardlink.hardlink_to(release)
                with self.assertRaises(ValueError):
                    bridge.release_asset(str(release), 2)
                hardlink.unlink(); hardlink.symlink_to(release)
                with self.assertRaises(OSError):
                    bridge.release_asset(str(hardlink), 2)
                release.chmod(0o644)
                with self.assertRaises(ValueError):
                    bridge.release_asset(str(release), 2)
            with self.assertRaises(ValueError):
                bridge.private(str(release))
            release.chmod(0o400)
            self.assertEqual(b'{}', bridge.private(str(release)))

    def test_info_requires_native_and_compat_versions_and_sanitizes(self):
        native = (b'redis_version:7.2.4\r\nvalkey_version:7.2.15\r\nloading:0\r\n'
                  b'role:master\r\n# Keyspace\r\ndb0:keys=42\r\n')

        def observed(info):
            consumer, provider = socket.socketpair()
            with consumer, provider:
                provider.sendall(b'$' + str(len(info)).encode() + b'\r\n' + info + b'\r\n')
                result = bridge.bounded_info(consumer, b'7.2.15')
                self.assertEqual((b'*', [b'INFO']), bridge.read_frame(provider)[:2])
                return result

        safe = observed(native)
        self.assertIn(b'redis_version:7.2.4', safe)
        self.assertNotIn(b'valkey_version', safe)
        self.assertNotIn(b'db0:', safe)
        for changed in (native.replace(b'7.2.15', b'7.2.16'), native.replace(b'7.2.4', b'7.2.15'),
                        native.replace(b'loading:0', b'loading:1'), native.replace(b'role:master', b'role:slave'),
                        native + b'valkey_version:7.2.15\r\n'):
            with self.assertRaises(ValueError):
                observed(changed)

    def test_hello_sanitizes_global_provider_id_and_refuses_modules(self):
        values = [b'server', b'valkey', b'version', b'8.1.1', b'proto', b'3',
                  b'id', b'987654', b'mode', b'standalone', b'role', b'master', b'modules', []]
        sanitized = bridge.public_hello(b'%', values, b'3', b'8.1.1')
        self.assertNotIn(b'987654', sanitized)
        self.assertIn(b':0\r\n', sanitized)
        with self.assertRaises(ValueError):
            bridge.public_hello(b'%', values[:-1] + [[b'private-module']], b'3', b'8.1.1')
        with self.assertRaises(ValueError):
            bridge.public_hello(b'%', values, b'3', b'8.1.2')

    def test_frontend_virtual_db0_only_never_grants_provider_select(self):
        self.assertTrue(bridge.virtual_select([b'SELECT', b'0']))
        self.assertTrue(bridge.virtual_select([b'select', b'0']))
        self.assertFalse(bridge.virtual_select([b'PING']))
        for operation in ([b'SELECT', b'1'], [b'SELECT', b'0', b'1'], [b'SELECT', b'-1']):
            with self.assertRaises(ValueError): bridge.virtual_select(operation)

    def test_script_load_lost_ack_readback_never_resends_global_script(self):
        class Native:
            def __init__(self, response):
                self.replies = bytearray(response); self.sent = []
            def sendall(self, value): self.sent.append(value)
            def recv(self, count):
                result = self.replies[:count]; del self.replies[:count]
                return bytes(result)
        sha = self.sha.encode()
        with tempfile.TemporaryDirectory() as directory:
            broker = bridge.Bridge.__new__(bridge.Bridge)
            broker.profile = self.profile(); broker.journal = directory
            broker.scriptLock = threading.Lock()
            first = Native(b'+' + sha + b'\r\n*1\r\n:1\r\n')
            self.assertEqual(broker.script_load(first, [b'SCRIPT', b'LOAD', self.lua]), b'+' + sha + b'\r\n')
            self.assertEqual(len(first.sent), 2)  # one LOAD, one exact SHA readback
            lost = Native(b'*1\r\n:1\r\n')
            self.assertEqual(broker.script_load(lost, [b'SCRIPT', b'LOAD', self.lua]), b'+' + sha + b'\r\n')
            self.assertEqual(lost.sent, [bridge.frame((b'SCRIPT', b'EXISTS', sha))])
            missing = Native(b'*1\r\n:0\r\n')
            with self.assertRaises(ValueError):
                broker.script_load(missing, [b'SCRIPT', b'LOAD', self.lua])
            self.assertEqual(missing.sent, [bridge.frame((b'SCRIPT', b'EXISTS', sha))])

    def test_resp_wire_is_bounded_and_roundtrips_binary_native_lua(self):
        receiver, sender = socket.socketpair()
        try:
            data = bridge.frame([b'SCRIPT', b'LOAD', self.lua + b'\x00'])
            sender.sendall(data)
            marker, items, raw = bridge.read_frame(receiver)
            self.assertEqual(marker, b'*')
            self.assertEqual(items, [b'SCRIPT', b'LOAD', self.lua + b'\x00'])
            self.assertEqual(raw, data)
            sender.sendall(b'*1\r\n$9999999999\r\n')
            with self.assertRaises(ValueError): bridge.read_frame(receiver)
        finally:
            sender.close(); receiver.close()


if __name__ == '__main__':
    unittest.main()
