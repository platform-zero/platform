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

SOURCE = Path(__file__).resolve().parents[1] / 'compiler/src/main/resources/runtime/mastodon_redis_bridge.py'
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
        reply = b'activity:interactions:1775001600'
        for operation in ([b'INCRBY', reply, b'1'], [b'EXPIRE', reply, b'15778476'],
                          [b'INCRBY', b'activity:accounts:local:1775001600', b'1'],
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
                          [b'GET', reply], [b'DEL', reply], [b'INCRBY', reply, b'2'],
                          [b'EXPIRE', reply, b'1'], [b'EXPIRE', reply, b'15778476', b'NX'],
                          [b'INCRBY', reply[:-1]+b'1', b'1'], [b'INCRBY', prefix+reply, b'1'],
                          [b'EVALSHA', self.sha.encode(), b'1', reply],
                          [b'PFCOUNT', b'activity:logins:1775001600', b'app:erp:secret'],
                          [b'EVALSHA', self.sha.encode(), b'1', b'account:42:regeneration']):
            with self.assertRaises(ValueError):
                profile.check(operation)

    def test_selected_sidekiq_poller_script_is_source_pinned_and_has_exact_keys(self):
        native = (b'local key, now = KEYS[1], ARGV[1]\n'
                  b'local jobs = redis.call("zrange", key, "-inf", now, "byscore", "limit", 0, 1)\n'
                  b'if jobs[1] then\n'
                  b'  redis.call("zrem", key, jobs[1])\n'
                  b'  return jobs[1]\n'
                  b'end\n')
        self.assertEqual(hashlib.sha1(native).hexdigest().encode(), bridge.SIDEKIQ_POP_SHA)
        profile = bridge.Profile(self.generation, {self.sha: hashlib.sha256(self.lua).hexdigest()},
                                 bridge.SIDEKIQ_IMAGE)
        load = [b'SCRIPT', b'LOAD', native]
        pop = [b'EVALSHA', bridge.SIDEKIQ_POP_SHA, b'1', b'schedule', b'1795860123.12345']
        self.assertEqual('SCRIPT', profile.check(load))
        self.assertEqual('EVALSHA', profile.check(pop))
        with self.assertRaises(ValueError):
            self.profile().check(load)
        for argv in ([b'SCRIPT', b'LOAD', native + b' '], pop[:3] + [b'uniquejobs:locks', pop[4]],
                     pop[:4] + [b'+inf'], pop + [b'x'], [pop[0], pop[1], b'0', pop[4]]):
            with self.assertRaises(ValueError):
                profile.check(argv)
        with self.assertRaises(ValueError):
            bridge.Profile(self.generation, {bridge.SIDEKIQ_POP_SHA.decode(): bridge.SIDEKIQ_POP_DIGEST})

    def test_observed_sidekiq_job_and_beat_keys_are_command_scoped_and_mapped(self):
        profile = self.profile()
        histogram = b'h|Scheduler::RepairRemoteCollectionsScheduler-28-21:4'
        stats = b'j|261128|21:04'
        repair = b'remote_collection_repair:last_known_good'
        increment = [b'BITFIELD', histogram, b'OVERFLOW', b'SAT', b'INCRBY', b'u16', b'#0', b'1']
        for argv in ([b'GET', repair], [b'SET', repair, b''], [b'SET', repair, b'123'], increment,
                     [b'HINCRBY', stats, b'Scheduler::RepairRemoteCollectionsScheduler|p', b'1'],
                     [b'EXPIRE', stats, b'259200'], [b'EXPIRE', histogram, b'28800']):
            mapped = profile.backend_args(profile.check(argv), argv)
            self.assertEqual(mapped[1], b'p0v3-mastodon-q-abcdef123456:native:' + argv[1])
            self.assertEqual(mapped[2:], argv[2:])
        for argv in ([b'DEL', repair], [b'SET', repair, b'not-an-id'], [b'GET', histogram],
                     [b'HSET', stats, b'field', b'value'], [b'EXPIRE', histogram, b'259200'],
                     [b'BITFIELD', b'cache:x'] + increment[2:], increment[:6] + [b'#26', b'1'],
                     increment + increment[4:], increment[:4] + [b'GET', b'u16', b'#0', b'0'],
                     [b'EVALSHA', self.sha.encode(), b'1', stats]):
            with self.assertRaises(ValueError):
                profile.check(argv)

    def test_auth_and_antispam_real_scoped_reads_but_no_challenge_override_or_list_writes(self):
        profile = self.profile(); prefix = b'p0v3-mastodon-q-abcdef123456:native:'
        flag = b'user.42.sign_in_token_disabled'; lists = (b'antispam:all_time_spammy_texts', b'antispam:spammy_texts')
        for argv in ([b'EXISTS', flag], *([b'SMEMBERS', k] for k in lists)):
            self.assertEqual([argv[0], prefix + argv[1]], profile.backend_args(profile.check(argv), argv))
        for argv in ([b'SET', flag, b'true', b'EX', b'345600'], [b'DEL', flag], [b'EXISTS', b'cache:ok', flag],
                     [b'EXISTS', prefix + flag], [b'EXISTS', b'user.00.sign_in_token_disabled'],
                     [b'SMEMBERS', b'antispam:other'], [b'SMEMBERS', lists[0], b'extra'],
                     *([b'SADD', k, b'text'] for k in lists), *([b'DEL', k] for k in lists),
                     *([b'EVALSHA', self.sha.encode(), b'1', k] for k in (flag, *lists))):
            with self.subTest(argv=argv), self.assertRaises(ValueError): profile.check(argv)

    def test_context_refresh_only_reads_the_two_pinned_fields(self):
        key = b'context:123456789012345678:refresh'
        scripts = {self.sha: hashlib.sha256(self.lua).hexdigest()}
        fresh = bridge.Profile(self.generation, scripts, bridge.REFRESHED_MANIFEST)
        prefix = b'p0v3-mastodon-q-abcdef123456:native:'
        for field in (b'status', b'result_count'):
            read = [b'HGET', key, field]
            action = fresh.check(read)
            self.assertEqual('CONTEXT_REFRESH_READ', action)
            self.assertEqual([b'HGET', prefix + key, field], fresh.backend_args(action, read))
            for image in (None, bridge.SIDEKIQ_IMAGE, '0' * 64):
                with self.subTest(image=image), self.assertRaises(ValueError):
                    bridge.Profile(self.generation, scripts, image).check(read)
        for argv in ([b'HGET', key, b'other'], read + [b'extra'], [b'HGET', prefix + key, field],
                     [b'HGET', b'context:01:refresh', field], [b'HGET', key + b':extra', field],
                     [b'HGETALL', key], [b'HSET', key, field, b'1'], [b'HINCRBY', key, field, b'1'],
                     [b'EXPIRE', key, b'60'], [b'DEL', key], [b'EVALSHA', self.sha.encode(), b'1', key]):
            with self.subTest(argv=argv), self.assertRaises(ValueError): fresh.check(argv)

    def test_only_exact_refreshed_oauth_controller_lookup_is_admitted(self):
        key = b'track_created_by_application_id:42'
        get = [b'GET', key]
        scripts = {self.sha: hashlib.sha256(self.lua).hexdigest()}
        fresh = bridge.Profile(self.generation, scripts, bridge.REFRESHED_MANIFEST)
        action = fresh.check(get)
        self.assertEqual('OAUTH_CREATION_TRACKING_READ', action)
        prefix = b'p0v3-mastodon-q-abcdef123456:native:'
        self.assertEqual([b'GET', prefix + key], fresh.backend_args(action, get))
        for image in (None, bridge.SIDEKIQ_IMAGE, '0' * 64):
            with self.subTest(image=image), self.assertRaises(ValueError):
                bridge.Profile(self.generation, scripts, image).check(get)
        for argv in (get + [b'extra'], [b'GET', prefix + key], [b'GET', key[:-2] + b'00'],
                     [b'GET', key + b':extra'], [b'MGET', key], [b'SET', key, b'9'],
                     [b'SETEX', key, b'900', b'9'], [b'EXPIRE', key, b'900'], [b'DEL', key],
                     [b'EXISTS', key], [b'EVALSHA', self.sha.encode(), b'1', key]):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                fresh.check(argv)

    def test_2fa_and_status_counters_keep_the_pinned_native_limit_and_retention(self):
        profile = self.profile(); prefix = b'p0v3-mastodon-q-abcdef123456:native:'
        hour = b'2fa_auth_attempts:42:23'; bucket = b'rate_limit:42:statuses:168589'
        for argv in ([b'DEL', hour], [b'INCR', hour], [b'EXPIRE', hour, b'3600'], [b'GET', bucket],
                     [b'SET', bucket, b'0'], [b'INCR', bucket], [b'DECR', bucket],
                     [b'EXPIRE', bucket, b'2'], [b'EXPIRE', bucket, b'10801']):
            self.assertEqual([argv[0], prefix + argv[1], *argv[2:]], profile.backend_args(profile.check(argv), argv))
        for argv in ([b'GET', hour], [b'SET', hour, b'0'], [b'INCR', hour, b'2'], [b'DEL', hour, b'cache:ok'],
                     [b'EXPIRE', hour, b'3601'], [b'DEL', b'2fa_auth_attempts:42:24'],
                     [b'MGET', bucket], [b'SET', bucket, b'1'], [b'EXPIRE', bucket, b'10802'],
                     [b'EXPIRE', bucket, b'1'], [b'DEL', bucket], [b'PERSIST', bucket],
                     [b'GET', b'rate_limit:42:follows:17'], [b'EVALSHA', self.sha.encode(), b'1', bucket]):
            with self.subTest(argv=argv), self.assertRaises(ValueError): profile.check(argv)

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
                  b'role:master\r\nrun_id:' + b'a'*40 + b'\r\n# Keyspace\r\ndb0:keys=42\r\n')

        def observed(protocol, marker, info):
            consumer, provider = socket.socketpair()
            with consumer, provider:
                provider.sendall(marker + str(len(info)).encode() + b'\r\n' + info + b'\r\n')
                result = bridge.bounded_info(consumer, b'7.2.15', protocol)
                self.assertEqual((b'*', [b'INFO']), bridge.read_frame(provider)[:2])
                return result

        for protocol, marker, prefix in ((b'2', b'$', b''), (b'3', b'=', b'txt:')):
            safe = observed(protocol, marker, prefix + native)
            self.assertTrue(safe.startswith(marker))
            self.assertTrue(safe.partition(b'\r\n')[2].startswith(prefix + b'# Server'))
            self.assertIn(b'redis_version:7.2.4', safe)
            self.assertNotIn(b'valkey_version', safe)
            self.assertNotIn(b'db0:', safe)
            self.assertNotIn(b'run_id:', safe)
            for changed in (native.replace(b'7.2.15', b'7.2.16'), native.replace(b'7.2.4', b'7.2.15'),
                            native.replace(b'loading:0', b'loading:1'), native.replace(b'role:master', b'role:slave'),
                            native + b'valkey_version:7.2.15\r\n'):
                with self.assertRaises(ValueError):
                    observed(protocol, marker, prefix + changed)
        for marker, value in ((b'$', native), (b'=', native), (b'=', b'mkd:' + native)):
            with self.assertRaises(ValueError):
                observed(b'3', marker, value)
        with self.assertRaises(ValueError):
            observed(b'2', b'=', b'txt:' + native)

    def test_hello_sanitizes_global_provider_id_and_refuses_modules(self):
        lua = [b'name', b'lua', b'ver', b'1', b'path', b'lua', b'args', []]
        for version, modules in ((bridge.VALKEY_VERSION, []), (bridge.REFRESHED_VALKEY, [lua])):
            for marker, protocol in ((b'*', b'2'), (b'%', b'3')):
                values = [b'server', b'valkey', b'version', version, b'proto', protocol,
                          b'id', b'987654', b'mode', b'standalone', b'role', b'master', b'modules', modules]
                sanitized = bridge.public_hello(marker, values, protocol, version)
                self.assertNotIn(b'987654', sanitized)
                self.assertNotIn(b'lua', sanitized)
                self.assertIn(b':0\r\n', sanitized)
                for foreign in ([[b'private-module']], [lua[:-1] + [[b'argument']]], [lua, lua]):
                    with self.assertRaises(ValueError):
                        bridge.public_hello(marker, values[:-1] + [foreign], protocol, version)
                with self.assertRaises(ValueError):
                    bridge.public_hello(marker, values, protocol, b'9.2.3')

    def test_frontend_virtual_db0_only_never_grants_provider_select(self):
        self.assertTrue(bridge.virtual_select([b'SELECT', b'0']))
        self.assertTrue(bridge.virtual_select([b'select', b'0']))
        self.assertFalse(bridge.virtual_select([b'PING']))
        for operation in ([b'SELECT', b'1'], [b'SELECT', b'0', b'1'], [b'SELECT', b'-1']):
            with self.assertRaises(ValueError): bridge.virtual_select(operation)

    class Native:
        def __init__(self, response, before_send=lambda _: None):
            self.replies = bytearray(response); self.sent = []; self.before_send = before_send
        def sendall(self, value): self.before_send(value); self.sent.append(value)
        def recv(self, count):
            result = self.replies[:count]; del self.replies[:count]
            return bytes(result)
        def close(self): pass

    present = b'*1\r\n:1\r\n'
    absent = b'*1\r\n:0\r\n'
    a, b, c = b'a'*40, b'b'*40, b'c'*40

    def info(self, lifetime, protocol=b'3'):
        payload = (b'redis_version:7.2.4\r\nvalkey_version:7.2.15\r\nloading:0\r\n'
                   b'role:master\r\nrun_id:' + lifetime + b'\r\n')
        marker = b'$'
        if protocol==b'3': marker, payload = b'=', b'txt:'+payload
        return marker + str(len(payload)).encode() + b'\r\n' + payload + b'\r\n'

    def journal_fixture(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        broker = bridge.Bridge.__new__(bridge.Bridge)
        broker.profile = self.profile(); broker.journal = directory.name; broker.version = bridge.VALKEY_VERSION
        stem = Path(broker.journal, self.generation+'-'+self.sha)
        self.intent, self.state = stem.with_suffix('.intent'), stem.with_suffix('.lifetime')
        self.load = [b'SCRIPT', b'LOAD', self.lua]
        self.exists = bridge.frame((b'SCRIPT', b'EXISTS', self.sha.encode()))
        self.load_frame = bridge.frame(self.load)
        self.info_frame = bridge.frame((b'INFO',))
        self.ack = b'$40\r\n' + self.sha.encode() + b'\r\n'
        return broker

    def test_observed_first_load_only_reloads_in_a_distinct_proved_lifetime(self):
        broker = self.journal_fixture()
        def before(value):
            if value == self.load_frame:
                self.assertEqual(self.state.read_bytes(), b'pending ' + self.a + b'\n')
                self.assertEqual(self.intent.read_bytes(), hashlib.sha256(self.lua).hexdigest().encode() + b'\n')
        first = self.Native(self.info(self.a) + self.ack + self.present, before)
        self.assertEqual(self.ack, broker.script_load(first, self.load, b'3'))
        self.assertEqual(self.state.read_bytes(), b'observed ' + self.a + b'\n')
        self.assertEqual(first.sent, [self.info_frame, self.load_frame, self.exists])
        inode = self.intent.stat().st_ino
        hit = self.Native(self.present)
        self.assertEqual(self.ack, broker.script_load(hit, self.load, b'3'))
        self.assertEqual(hit.sent, [self.exists])
        for response in (self.absent + self.info(self.a), self.absent + self.info(b'bad'),
                         self.absent + self.info(self.b+b'\r\nrun_id:'+self.a),
                         self.absent + self.info(self.b).replace(b'7.2.15', b'7.2.16'),
                         b'*1\r\n$1\r\n0\r\n'):
            native = self.Native(response)
            with self.assertRaises(ValueError): broker.script_load(native, self.load, b'3')
            self.assertNotIn(self.load_frame, native.sent)
            self.assertEqual(self.state.read_bytes(), b'observed ' + self.a + b'\n')
        # The same protocol branch is also exercised via genuine RESP3 in the native fixture.
        new = self.Native(self.absent + self.info(self.b, b'2') + self.ack + self.present)
        self.assertEqual(self.ack, broker.script_load(new, self.load, b'2'))
        self.assertEqual(new.sent, [self.exists, self.info_frame, self.load_frame, self.exists])
        self.assertEqual(self.intent.stat().st_ino, inode)
        self.assertEqual(self.state.read_bytes(), b'observed ' + self.b + b'\n')

    def test_lost_ack_or_readback_never_becomes_a_reload_grant(self):
        for observation in ('no-ack', 'no-readback', 'negative-readback'):
            with self.subTest(observation=observation):
                broker = self.journal_fixture()
                suffix = {'no-ack': b'', 'no-readback': self.ack,
                          'negative-readback': self.ack + self.absent}[observation]
                first = self.Native(self.info(self.a) + suffix)
                with self.assertRaises((ValueError, EOFError)): broker.script_load(first, self.load, b'3')
                self.assertIn(self.load_frame, first.sent)
                self.assertEqual(self.state.read_bytes(), b'pending ' + self.a + b'\n')
                hit = self.Native(self.present)
                self.assertEqual(self.ack, broker.script_load(hit, self.load, b'3'))
                missing = self.Native(self.absent + self.info(self.b))
                with self.assertRaises(ValueError): broker.script_load(missing, self.load, b'3')
                self.assertEqual(missing.sent, [self.exists])
                self.assertEqual(self.state.read_bytes(), b'pending ' + self.a + b'\n')

    def test_lost_ack_on_reload_invalidates_the_previous_observation(self):
        broker = self.journal_fixture()
        broker.script_load(self.Native(self.info(self.a) + self.ack + self.present), self.load, b'3')
        lost = self.Native(self.absent + self.info(self.b))
        with self.assertRaises(EOFError): broker.script_load(lost, self.load, b'3')
        self.assertEqual(self.state.read_bytes(), b'pending ' + self.b + b'\n')
        third = self.Native(self.absent + self.info(self.c))
        with self.assertRaises(ValueError): broker.script_load(third, self.load, b'3')
        self.assertEqual(third.sent, [self.exists])

    def test_legacy_intent_present_can_be_read_but_never_authorizes_reload(self):
        broker = self.journal_fixture()
        self.intent.write_bytes(hashlib.sha256(self.lua).hexdigest().encode() + b'\n'); self.intent.chmod(0o600)
        self.assertEqual(self.ack, broker.script_load(self.Native(self.present), self.load, b'3'))
        missing = self.Native(self.absent + self.info(self.b))
        with self.assertRaises(ValueError): broker.script_load(missing, self.load, b'3')
        self.assertEqual(missing.sent, [self.exists]); self.assertFalse(self.state.exists())

    def test_no_load_before_durable_pending_or_if_journal_corrupt(self):
        broker = self.journal_fixture()
        native = self.Native(self.info(self.a) + self.ack + self.present)
        with patch.object(bridge.os, 'fsync', side_effect=(None, None, OSError('directory fsync failed'))):
            with self.assertRaises(OSError): broker.script_load(native, self.load, b'3')
        self.assertEqual(native.sent, [self.info_frame]); self.assertEqual(self.state.read_bytes(), b'pending ' + self.a + b'\n')
        self.state.write_bytes(b'corrupt\n')
        bad = self.Native(self.present)
        with self.assertRaises(ValueError): broker.script_load(bad, self.load, b'3')
        self.assertFalse(bad.sent)

    def test_application_write_eof_and_evalsha_noscript_are_not_replayed(self):
        for argv, upstream_reply in (([b'SET', b'cache:test', b'data'], b''),
                                     ([b'EVALSHA', self.sha.encode(), b'1', b'uniquejobs:a'],
                                      b'-NOSCRIPT fixture cache miss\r\n')):
            with self.subTest(command=argv[0]):
                broker = self.journal_fixture()
                broker.frontendSecret = b'invented'; broker.active = threading.BoundedSemaphore(1)
                broker.active.acquire()
                upstream = self.Native(upstream_reply)
                cli, backend = socket.socketpair()
                cli.settimeout(2)
                with cli, patch.object(broker, 'backend', return_value=upstream) as connect:
                    thread = threading.Thread(target=broker.session, args=(backend,)); thread.start()
                    cli.sendall(bridge.frame((b'AUTH', b'mastodon', b'invented')) + bridge.frame(argv))
                    self.assertEqual((b'+', b'OK'), bridge.read_frame(cli)[:2])
                    _, _, reply = bridge.read_frame(cli)
                    self.assertEqual(upstream_reply or b'-ERR unapproved native Mastodon Redis operation\r\n', reply)
                    cli.shutdown(socket.SHUT_RDWR); thread.join(2)
                    self.assertFalse(thread.is_alive()); connect.assert_called_once_with()
                self.assertEqual(upstream.sent, [bridge.frame(argv)])
                self.assertFalse(self.intent.exists()); self.assertFalse(self.state.exists())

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
