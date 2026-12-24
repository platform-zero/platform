#!/usr/bin/env python3
"""Fixed Mastodon v4.7.4 Redis protocol broker; NOT an arbitrary Redis proxy.

One generation, one provider, one isolated logical DB. The application is connected
ONLY to this bridge network. Provider administration credentials never reach Rails,
Sidekiq or streaming. No original data is imported by this process. An authenticated
native copy/import producer and controller must bind the rendered SUJ 8.1.0 scripts
and complete provider ACL BEFORE starting this bridge. Unexpected commands fail
closed, including metadata, Lua and SELECT. No fallback Redis service is started.
"""
if not __debug__:
    raise SystemExit('Optimized Python forbidden before Mastodon broker imports/effects')
import fcntl
import hashlib
import hmac
import json
import os
import re
import select
import socket
import stat
import sys
import tempfile
import threading

VERSION = ('mastodon-4.7.4', 'sidekiq-8.1.6', 'sidekiq-unique-jobs-8.1.0', 'sidekiq-scheduler-6.0.2')
GENERATION = re.compile(r'q-[a-f0-9]{12}\Z')
SHA1 = re.compile(r'[a-f0-9]{40}\Z')
SHA256 = re.compile(r'[a-f0-9]{64}\Z')
TOKEN = re.compile(r'[a-zA-Z0-9_-]{32,128}\Z')
CHANNEL = re.compile(rb'(?:timeline:[a-z0-9:_-]{1,128}|uniquejobs:[a-zA-Z0-9:_-]{1,128})\Z')
PROCESS = re.compile(rb'p0v3-mastodon-q-[a-f0-9]{12}:[0-9]+:[a-f0-9]{12}(?::work|-signals)?\Z')
KEY = re.compile(rb'(?:feed:[a-zA-Z0-9:_-]{1,180}|cache:[^\r\n\x00]{1,180}|queue:[a-zA-Z0-9_-]{1,90}|'
                 rb'uniquejobs:[a-zA-Z0-9:_-]{1,180}|subscribed:timeline:[a-z0-9:_-]{1,128}|'
                 rb'stat:[a-z0-9:_-]{1,90}|sidekiq-scheduler:[a-z0-9:_-]{1,90})\Z')
LITERAL_KEYS = {b'queues', b'schedule', b'retry', b'dead', b'processes', b'schedules',
                b'schedules_changed', b'sidekiq-scheduler:states'}
SINGLE = frozenset('GET SET SETEX PSETEX GETDEL GETSET GETEX SETNX INCR INCRBY INCRBYFLOAT DECR '
                   'DECRBY EXPIRE EXPIREAT PEXPIRE PEXPIREAT TTL PTTL PERSIST TYPE '
                   'HGET HSET HSETNX HGETALL HMGET HMSET HDEL HLEN HEXISTS HINCRBY HSCAN '
                   'SADD SREM SCARD SMEMBERS SISMEMBER SSCAN SPOP SRANDMEMBER '
                   'ZADD ZREM ZCARD ZSCORE ZRANGE ZREVRANGE ZRANGEBYSCORE ZREVRANGEBYSCORE '
                   'ZREMRANGEBYSCORE ZREMRANGEBYRANK ZCOUNT ZSCAN ZINCRBY '
                   'LPUSH RPUSH LPOP RPOP LLEN LREM LRANGE LTRIM LINDEX LSET'.split())
MULTIKEY = frozenset('DEL EXISTS MGET UNLINK WATCH RPOPLPUSH BRPOPLPUSH'.split())
BLOCKING = frozenset('BLPOP BRPOP BLMOVE'.split())
NO_KEYS = frozenset('PING ECHO QUIT MULTI EXEC DISCARD UNWATCH'.split())
MAX_FRAME = 2 * 1024 * 1024
MAX_BULK = 1024 * 1024
MAX_ARGS = 1024
MAX_CLIENTS = 24
CONFIG = '/run/secrets/mastodon-redis-bridge.json'
SCRIPTS = '/run/secrets/mastodon-bridge-scripts.json'
JOURNAL = '/var/lib/mastodon-redis-bridge'
PORT = 6379
VALKEY_VERSION = b'7.2.15'
REFRESHED_MANIFEST = '645998ff36f073dae35ac876816897bb3e0c2b4af5341a0e94a91a67be31dae0'
REFRESHED_VERSION = ('mastodon-5.0.1', 'sidekiq-8.1.8', *VERSION[2:])
REFRESHED_VALKEY = b'9.2.2'
REDIS_COMPAT_VERSION = b'7.2.4'
LOGIN_ACTIVITY = re.compile(rb'activity:logins:[0-9]{1,12}\Z')
ACCOUNT_ACTIVITY = re.compile(rb'activity:accounts:local:[0-9]{1,12}\Z')
# PostStatusService counts replies to another account by UTC day.
REPLY_ACTIVITY = re.compile(rb'activity:interactions:([1-9][0-9]{9})\Z')
CONTEXT_REFRESH = re.compile(rb'context:[1-9][0-9]{0,18}:refresh\Z')
HOME_REFRESH = re.compile(rb'account:[1-9][0-9]{0,18}:regeneration\Z')
REMOTE_REPAIR = b'remote_collection_repair:last_known_good'
SIGN_IN_OVERRIDE = re.compile(rb'user\.[1-9][0-9]{0,18}\.sign_in_token_disabled\Z')
OAUTH_CREATION_TRACKING = re.compile(rb'track_created_by_application_id:[1-9][0-9]{0,18}\Z')
ANTISPAM_TEXTS = frozenset((b'antispam:all_time_spammy_texts', b'antispam:spammy_texts'))
SECOND_FACTOR_ATTEMPTS = re.compile(rb'2fa_auth_attempts:[1-9][0-9]{0,18}:(?:[0-9]|1[0-9]|2[0-3])\Z')
STATUS_RATE_LIMIT = re.compile(rb'rate_limit:[1-9][0-9]{0,18}:statuses:(?:0|[1-9][0-9]{0,14})\Z')
# Native web composer UUIDs. Only these generation-namespaced keys are used by
# PostStatusService; a lock token is a separate UUID from the idempotency key.
UUID4 = rb'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
POST_KEY_SUFFIX = rb'[1-9][0-9]{0,18}:' + UUID4
# DistributionWorker takes the same owned, expiring lease, but binds it to the
# persisted numeric status ID instead of the web composer's idempotency UUID.
POST_LOCK = re.compile(rb'lock:(?:idempotency:lock:status:' + POST_KEY_SUFFIX + rb'|distribute:[1-9][0-9]{0,18})')
POST_RESULT = re.compile(rb'idempotency:status:' + POST_KEY_SUFFIX)
# AcceptNotificationRequestService, UnfilterNotificationsWorker and the native
# merged? readback use a per-recipient progress counter, not a permission key.
UNFILTER_COUNT = re.compile(rb'notification_unfilter_jobs:[1-9][0-9]{0,18}')
# Wire spelling from the selected image's mario-redis-lock 1.2.1. Recognize
# this one operation, never pass EVAL or the client-supplied body to Valkey.
POST_RELEASE = b'if redis.call("get",KEYS[1]) == ARGV[1] then return redis.call("del",KEYS[1]) else return nil end'
JOB_CLASS = rb'[A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)*'
JOB_STATS = re.compile(rb'j\|[0-9]{6}\|(?:[0-9]|1[0-9]|2[0-3]):[0-5][0-9]?\Z')
JOB_HISTOGRAM = re.compile(rb'h\|' + JOB_CLASS + rb'-(?:[1-9]|[12][0-9]|3[01])-(?:[0-9]|1[0-9]|2[0-3]):(?:[0-9]|[1-5][0-9])\Z')
JOB_STAT_FIELD = re.compile(JOB_CLASS + rb'\|(?:p|f|ms)\Z')
# Extracted from Sidekiq::Scheduled::Enq::LUA_ZPOPBYSCORE in this selected
# OCI, separately from the released SUJ renderer's manifest of 13 scripts.
SIDEKIQ_IMAGE = 'efd8d960dcc0816085f825e37f9550127dbe31bc9249b1481a8b5d2a82662acb'
SIDEKIQ_POP_SHA = b'000a4c2f82df69db1780053377a2c9b0741570e0'
SIDEKIQ_POP_DIGEST = '08a25fda961be740e323e3d081c38a419c0130e28918a2cbd4b80e5d72522f8d'
PUBLIC_INFO = (b'# Server\r\nredis_version:' + REDIS_COMPAT_VERSION +
               b'\r\n# Persistence\r\nloading:0\r\n# Replication\r\nrole:master\r\n')


def read_input(path, maximum, release=False):
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        raise ValueError('Unsafe broker input path')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
        info = os.fstat(source.fileno())
        # The guest image installs these two non-secret assets as root:root 0444.
        # Retain the owner-private contract for portable inputs, tokens and intents.
        immutable_release = (release and path in (CONFIG, SCRIPTS) and
                             (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 0, 0o444))
        owner_private = info.st_uid == os.getuid() and not info.st_mode & 0o077
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                not (immutable_release or owner_private) or info.st_size not in range(1, maximum + 1)):
            raise ValueError('Unsafe broker input custody')
        data = source.read(maximum + 1)
        if len(data) != info.st_size:
            raise ValueError('Broker custody changed during read')
        return data


def private(path, maximum=262144):
    return read_input(path, maximum)


def release_asset(path, maximum):
    return read_input(path, maximum, release=True)


def exact(value, names):
    if type(value) is not dict or set(value) != set(names):
        raise ValueError('Foreign broker or native script manifest')
    return value


class Profile:
    """Release-specific, generation-bound native key/channel/command/script surface."""
    def __init__(self, generation, scripts, image=None):
        if not GENERATION.fullmatch(generation) or type(scripts) is not dict or not scripts or len(scripts) > 64:
            raise ValueError('Unpinned SUJ 8.1.0 script profile')
        self.generation = generation.encode()
        self.scripts = {}
        for sha, digest in scripts.items():
            if not SHA1.fullmatch(sha) or not SHA256.fullmatch(digest):
                raise ValueError('Foreign rendered SUJ script digest')
            self.scripts[sha.encode()] = digest
        # Both source-attested versions contain the identical scheduled poller.
        self.sidekiq_pop = image in (SIDEKIQ_IMAGE, REFRESHED_MANIFEST)
        self.mastodon_501 = image == REFRESHED_MANIFEST
        if SIDEKIQ_POP_SHA in self.scripts:
            raise ValueError('Sidekiq poller script must use its separate restricted source pin')
        if self.sidekiq_pop:
            self.scripts[SIDEKIQ_POP_SHA] = SIDEKIQ_POP_DIGEST

    def key(self, key):
        if not 1 <= len(key) <= 200 or not (KEY.fullmatch(key) or PROCESS.fullmatch(key) and
                key.startswith(b'p0v3-mastodon-' + self.generation + b':') or key in LITERAL_KEYS):
            raise ValueError('Unknown or foreign native Mastodon key')

    def channel(self, channel):
        if not CHANNEL.fullmatch(channel) or len(channel) > 180:
            raise ValueError('Unknown/foreign native PubSub channel')

    @staticmethod
    def scoped_native_key(cmd, key):
        # User#prepare_new_user!, ActivityTracker, HomeFeed/AsyncRefresh and
        # Sidekiq::Scheduled::Poller, RemoteCollections repair and Sidekiq metrics.
        # These are direct key operations, never
        # dynamic Lua keys. Keep the existing provider ACL unchanged.
        return ((cmd in ('PFADD', 'PFCOUNT', 'EXPIRE') and LOGIN_ACTIVITY.fullmatch(key)) or
                (cmd in ('INCRBY', 'GET', 'MGET', 'EXPIRE') and ACCOUNT_ACTIVITY.fullmatch(key)) or
                (cmd in ('INCRBY', 'EXPIRE') and REPLY_ACTIVITY.fullmatch(key)) or
                (cmd in ('TYPE', 'DEL', 'EXISTS', 'HGET', 'HSET', 'HINCRBY', 'EXPIRE') and HOME_REFRESH.fullmatch(key)) or
                (cmd == 'SET' and key == b'process_cleanup') or
                (cmd in ('GET', 'SET') and key == REMOTE_REPAIR) or
                # Ordinary sign-in reads the real value. Administrative challenge overrides are not an app grant.
                (cmd == 'EXISTS' and SIGN_IN_OVERRIDE.fullmatch(key)) or
                (cmd == 'SMEMBERS' and key in ANTISPAM_TEXTS) or
                (cmd in ('DEL', 'INCR', 'EXPIRE') and SECOND_FACTOR_ATTEMPTS.fullmatch(key)) or
                (cmd in ('GET', 'SET', 'EXPIRE', 'INCR', 'DECR') and STATUS_RATE_LIMIT.fullmatch(key)) or
                (cmd in ('HINCRBY', 'EXPIRE') and JOB_STATS.fullmatch(key)) or
                (cmd in ('BITFIELD', 'EXPIRE') and JOB_HISTOGRAM.fullmatch(key)))

    def post_key(self, key):
        if not self.sidekiq_pop or not (POST_RESULT.fullmatch(key) or POST_LOCK.fullmatch(key)):
            raise ValueError('Unreviewed post key')
        return b'p0v3-mastodon-' + self.generation + b':native:' + key

    def checked_key(self, cmd, key):
        if not self.scoped_native_key(cmd, key):
            self.key(key)

    def backend_args(self, cmd, argv):
        # Called only after check(). Rewrite key positions, never data or Lua.
        if cmd in ('UNFILTER_COUNT', 'OAUTH_CREATION_TRACKING_READ', 'CONTEXT_REFRESH_READ'):
            return [argv[0], b'p0v3-mastodon-' + self.generation + b':native:' + argv[1], *argv[2:]]
        if cmd == 'POST_KEY':
            return [argv[0], self.post_key(argv[1]), *argv[2:]]
        if cmd in SINGLE or cmd in ('PFADD', 'BITFIELD'):
            positions = (1,)
        elif cmd in ('PFCOUNT', 'MGET', 'DEL', 'EXISTS'):
            positions = range(1, len(argv))
        else:
            return argv
        native = list(argv)
        for index in positions:
            if self.scoped_native_key(cmd, argv[index]):
                native[index] = b'p0v3-mastodon-' + self.generation + b':native:' + argv[index]
        return native

    def check(self, argv):
        if not argv or len(argv) > MAX_ARGS or sum(map(len, argv)) > MAX_FRAME:
            raise ValueError('Unbounded Redis request')
        try:
            cmd = argv[0].decode('ascii').upper()
        except UnicodeDecodeError as error:
            raise ValueError('Non-ASCII Redis command') from error
        # The exact 5.0.1 OAuth token controller checks this signup marker even
        # for commissioned accounts. Allow only the real, namespaced lookup;
        # never let the app manufacture or bulk-read attribution markers.
        if self.mastodon_501 and cmd == 'GET' and len(argv) == 2 and OAUTH_CREATION_TRACKING.fullmatch(argv[1]):
            return 'OAUTH_CREATION_TRACKING_READ'
        # Statuses::ContextsController constructs AsyncRefresh even for a local
        # direct message. Its two pipelined hash reads are not a remote fetch or
        # a request to start a refresh. Keep every other field and write closed.
        if (self.mastodon_501 and cmd == 'HGET' and len(argv) == 3 and
                CONTEXT_REFRESH.fullmatch(argv[1]) and argv[2] in (b'status', b'result_count')):
            return 'CONTEXT_REFRESH_READ'
        if self.sidekiq_pop and len(argv) >= 2 and UNFILTER_COUNT.fullmatch(argv[1]):
            if (cmd in ('GET', 'INCR', 'DECR') and len(argv) == 2) or (cmd == 'EXPIRE' and argv[2:] == [b'1800']):
                return 'UNFILTER_COUNT'
            raise ValueError('Unreviewed notification merge counter operation')
        if self.sidekiq_pop and len(argv) >= 2 and cmd == 'SET' and POST_LOCK.fullmatch(argv[1]):
            if len(argv) != 6 or not re.fullmatch(UUID4, argv[2]) or argv[3:] not in (
                    [b'PX', b'900000', b'NX'], [b'NX', b'PX', b'900000']):
                raise ValueError('Unreviewed post lease')
            return 'POST_KEY'
        if self.sidekiq_pop and len(argv) >= 2 and cmd in ('GET', 'SETEX') and POST_RESULT.fullmatch(argv[1]):
            if not ((cmd == 'GET' and len(argv) == 2) or (cmd == 'SETEX' and len(argv) == 4 and
                    argv[2] == b'3600' and re.fullmatch(rb'[1-9][0-9]{0,18}', argv[3]))):
                raise ValueError('Unreviewed post result')
            return 'POST_KEY'
        if self.sidekiq_pop and cmd == 'EVAL' and len(argv) == 5 and argv[1:3] == [POST_RELEASE, b'1'] and POST_LOCK.fullmatch(argv[3]) and re.fullmatch(UUID4, argv[4]):
            return 'POST_RELEASE'
        if cmd in ('PFADD', 'PFCOUNT'):
            keys = argv[1:2] if cmd == 'PFADD' else argv[1:]
            if not keys or (cmd == 'PFADD' and len(argv) != 3) or any(not LOGIN_ACTIVITY.fullmatch(k) for k in keys):
                raise ValueError('Unreviewed activity tracker operation')
        elif cmd == 'BITFIELD':
            if (not 8 <= len(argv) <= 108 or (len(argv) - 4) % 4 or len(argv[1]) > 180 or
                    not JOB_HISTOGRAM.fullmatch(argv[1]) or argv[2:4] != [b'OVERFLOW', b'SAT']):
                raise ValueError('Unreviewed Sidekiq histogram operation')
            buckets = set()
            for offset in range(4, len(argv), 4):
                action, encoding, bucket, count = argv[offset:offset + 4]
                if ([action, encoding] != [b'INCRBY', b'u16'] or
                        not re.fullmatch(rb'#(?:[0-9]|1[0-9]|2[0-5])', bucket) or bucket in buckets or
                        not re.fullmatch(rb'[1-9][0-9]{0,18}', count)):
                    raise ValueError('Unreviewed Sidekiq histogram bucket')
                buckets.add(bucket)
        elif cmd in SINGLE:
            if len(argv) < 2: raise ValueError('Missing Redis key')
            self.checked_key(cmd, argv[1])
            key = argv[1]
            if day := REPLY_ACTIVITY.fullmatch(key):
                # Stock ActivityTracker.add(1), then ActiveSupport's six months.
                if int(day[1]) % 86400 or argv[2:] != ([b'1'] if cmd == 'INCRBY' else [b'15778476']):
                    raise ValueError('Unreviewed interaction counter operation')
            if key in ANTISPAM_TEXTS and len(argv) != 2:
                raise ValueError('Unreviewed Mastodon antispam query')
            if SECOND_FACTOR_ATTEMPTS.fullmatch(key) and argv[2:] != ([b'3600'] if cmd == 'EXPIRE' else []):
                raise ValueError('Unreviewed Mastodon second-factor counter operation')
            if STATUS_RATE_LIMIT.fullmatch(key):
                if cmd == 'EXPIRE':
                    if (len(argv) != 3 or not re.fullmatch(rb'[1-9][0-9]{0,4}', argv[2]) or
                            not 2 <= int(argv[2]) <= 10801):
                        raise ValueError('Unreviewed Mastodon status rate retention')
                elif argv[2:] != ([b'0'] if cmd == 'SET' else []):
                    raise ValueError('Unreviewed Mastodon status rate operation')
            if cmd == 'SET' and key == b'process_cleanup' and argv[2:] != [b'1', b'NX', b'EX', b'60']:
                raise ValueError('Unreviewed Sidekiq process cleanup lock')
            if cmd == 'SET' and key == REMOTE_REPAIR and (len(argv) != 3 or not re.fullmatch(rb'[0-9]{0,19}', argv[2])):
                raise ValueError('Unreviewed Mastodon repair cursor')
            if cmd == 'HINCRBY' and JOB_STATS.fullmatch(key) and (len(argv) != 4 or len(argv[2]) > 180 or
                    not JOB_STAT_FIELD.fullmatch(argv[2]) or not re.fullmatch(rb'[0-9]{1,19}', argv[3])):
                raise ValueError('Unreviewed Sidekiq metrics counter')
            if cmd == 'EXPIRE' and (JOB_STATS.fullmatch(key) or JOB_HISTOGRAM.fullmatch(key)):
                if argv[2:] not in ([b'28800'], [b'259200']) or (JOB_HISTOGRAM.fullmatch(key) and argv[2:] != [b'28800']):
                    raise ValueError('Unreviewed Sidekiq metrics retention')
            if cmd in ('HSCAN', 'SSCAN', 'ZSCAN'):
                if len(argv) < 3 or not argv[2].isdigit(): raise ValueError('Invalid keyed scan cursor')
                options = argv[3:]
                while options:
                    if len(options) < 2 or options[0].upper() not in (b'MATCH', b'COUNT'):
                        raise ValueError('Unbounded keyed native scan')
                    if options[0].upper() == b'COUNT' and (not options[1].isdigit() or int(options[1]) > 1024):
                        raise ValueError('Unbounded keyed scan COUNT')
                    if options[0].upper() == b'MATCH' and len(options[1]) > 180:
                        raise ValueError('Unbounded keyed scan MATCH')
                    options = options[2:]
        elif cmd in MULTIKEY:
            if cmd in ('RPOPLPUSH', 'BRPOPLPUSH'):
                if len(argv) != (4 if cmd == 'BRPOPLPUSH' else 3):
                    raise ValueError('Invalid two-key queue operation')
                if cmd == 'BRPOPLPUSH' and (not argv[3].replace(b'.', b'', 1).isdigit() or float(argv[3]) > 5):
                    raise ValueError('Blocking queue operation exceeds limit')
                keys = argv[1:3]
            else:
                if len(argv) < 2: raise ValueError('Missing Redis keys')
                keys = argv[1:]
            if len(keys) != 1 and any(SIGN_IN_OVERRIDE.fullmatch(k) or SECOND_FACTOR_ATTEMPTS.fullmatch(k) for k in keys):
                raise ValueError('Unreviewed multi-key authentication operation')
            for value in keys: self.checked_key(cmd, value)
        elif cmd in BLOCKING:
            if cmd == 'BLMOVE':
                if (len(argv) != 6 or argv[3].upper() not in (b'LEFT', b'RIGHT') or
                        argv[4].upper() not in (b'LEFT', b'RIGHT')):
                    raise ValueError('Invalid native blocking move')
                keys = argv[1:3]
            else:
                if len(argv) < 3: raise ValueError('Invalid blocking queue operation')
                keys = argv[1:-1]
            if not argv[-1].replace(b'.', b'', 1).isdigit() or float(argv[-1]) > 5:
                raise ValueError('Blocking queue operation exceeds limit')
            for value in keys: self.key(value)
        elif cmd == 'MSET':
            if len(argv) < 3 or len(argv) % 2 != 1: raise ValueError('Invalid MSET')
            for key in argv[1::2]: self.key(key)
        elif cmd == 'PUBLISH':
            if len(argv) != 3: raise ValueError('Invalid PUBLISH')
            self.channel(argv[1])
        elif cmd in ('SUBSCRIBE', 'UNSUBSCRIBE'):
            if len(argv) < 2 and cmd != 'UNSUBSCRIBE': raise ValueError('Missing PubSub channel')
            for channel in argv[1:]: self.channel(channel)
        elif cmd in ('SCAN', 'KEYS'):
            # DB1 contains ONLY Mastodon data. Still ban unbounded wildcard metadata.
            if cmd == 'KEYS' or len(argv) < 4 or argv[2].upper() != b'MATCH' or argv[3] not in (
                b'uniquejobs:*', b'queue:*', b'p0v3-mastodon-' + self.generation + b':*'):
                raise ValueError('Unbounded or foreign native Redis key scan')
            if not argv[1].isdigit(): raise ValueError('Invalid SCAN cursor')
            if len(argv) > 4 and (len(argv) != 6 or argv[4].upper() != b'COUNT' or
                    not argv[5].isdigit() or int(argv[5]) > 1024):
                raise ValueError('Unbounded SCAN COUNT')
        elif cmd == 'SCRIPT':
            if len(argv) != 3 or argv[1].upper() != b'LOAD':
                raise ValueError('Unapproved Redis scripting action')
            sha = hashlib.sha1(argv[2]).hexdigest().encode()
            digest = hashlib.sha256(argv[2]).hexdigest()
            if sha not in self.scripts or self.scripts[sha] != digest:
                raise ValueError('Unattested rendered SUJ 8.1.0 Lua source')
        elif cmd == 'EVALSHA':
            if len(argv) < 3 or argv[1].lower() not in self.scripts or not argv[2].isdigit():
                raise ValueError('Unattested native EVALSHA')
            if argv[1].lower() == SIDEKIQ_POP_SHA and (len(argv) != 5 or argv[2] != b'1' or
                    argv[3] not in (b'retry', b'schedule') or not re.fullmatch(rb'[0-9]{1,16}\.[0-9]{1,16}', argv[4])):
                raise ValueError('Unreviewed Sidekiq scheduled-set pop')
            keys = int(argv[2])
            if keys > 64 or len(argv) < 3 + keys: raise ValueError('Unbounded EVALSHA KEYS')
            for key in argv[3:3 + keys]: self.key(key)
        elif cmd == 'INFO':
            if len(argv) not in (1, 2) or len(argv) == 2 and argv[1].lower() not in (
                    b'server', b'persistence', b'replication', b'default'):
                raise ValueError('Foreign Redis INFO section')
        elif cmd == 'CLIENT':
            if (len(argv) < 2 or len(argv) != (3 if argv[1].upper() == b'SETNAME' else 4) or
                    argv[1].upper() not in (b'SETNAME', b'SETINFO') or
                    len(argv) == 4 and argv[2].upper() not in (b'LIB-NAME', b'LIB-VER') or
                    any(len(field) > 96 for field in argv[2:])):
                raise ValueError('Redis client metadata access forbidden')
        elif cmd in NO_KEYS:
            if cmd in ('MULTI', 'EXEC', 'DISCARD', 'UNWATCH', 'QUIT') and len(argv) != 1:
                raise ValueError('Invalid no-key Redis command')
            if cmd == 'ECHO' and len(argv) != 2: raise ValueError('Invalid ECHO')
        else:
            raise ValueError('Redis command outside fixed Mastodon 4.7.4 native profile')
        return cmd


def read_line(sock, limit=256):
    result = bytearray()
    while len(result) <= limit:
        value = sock.recv(1)
        if not value: raise EOFError('Redis peer closed')
        result += value
        if result.endswith(b'\r\n'): return bytes(result[:-2])
    raise ValueError('Unbounded RESP line')


def read_frame(sock, depth=0, budget=None):
    if budget is None: budget = [MAX_FRAME]
    if depth > 12 or budget[0] < 1: raise ValueError('RESP nesting/budget exceeded')
    head = read_line(sock)
    budget[0] -= len(head) + 2
    if not head: raise ValueError('Empty RESP frame')
    marker, value = head[:1], head[1:]
    if marker in (b'+', b'-', b':', b',', b'(', b'#', b'_'):
        return marker, value, marker + head[1:] + b'\r\n'
    if marker in (b'$', b'!', b'='):
        length = int(value)
        if length == -1: return marker, None, head + b'\r\n'
        if length < 0 or length > min(MAX_BULK, budget[0] - 2): raise ValueError('RESP bulk exceeds budget')
        chunks = bytearray()
        while len(chunks) < length + 2:
            part = sock.recv(length + 2 - len(chunks))
            if not part: raise EOFError('Short RESP bulk')
            chunks += part
        if chunks[-2:] != b'\r\n': raise ValueError('Invalid RESP bulk trailer')
        budget[0] -= length + 2
        return marker, bytes(chunks[:-2]), head + b'\r\n' + chunks
    if marker in (b'*', b'~', b'>', b'%', b'|'):
        count = int(value)
        if count == -1: return marker, None, head + b'\r\n'
        if count < 0 or count > MAX_ARGS: raise ValueError('RESP array exceeds budget')
        items, raw = [], bytearray(head + b'\r\n')
        for _ in range(count * (2 if marker in (b'%', b'|') else 1)):
            _, data, part = read_frame(sock, depth + 1, budget)
            items.append(data); raw += part
        return marker, items, bytes(raw)
    raise ValueError('Unsupported RESP frame')


def frame(argv):
    return b'*' + str(len(argv)).encode() + b'\r\n' + b''.join(
        b'$' + str(len(part)).encode() + b'\r\n' + part + b'\r\n' for part in argv)


def public_hello(marker, values, protocol, version):
    if marker != (b'%' if protocol == b'3' else b'*') or not isinstance(values, list) or len(values) != 14:
        raise ValueError('Unexpected provider HELLO native shape')
    observed = dict(zip(values[::2], values[1::2]))
    # Valkey 9 moved its built-in Lua engine into a declared module. Accept
    # only the reviewed built-in, never operator-loaded modules or arguments.
    modules = [[b'name', b'lua', b'ver', b'1', b'path', b'lua', b'args', []]] if version == REFRESHED_VALKEY else []
    if (version not in (VALKEY_VERSION, REFRESHED_VALKEY) or set(observed) != {b'server', b'version', b'proto', b'id', b'mode', b'role', b'modules'} or
            observed[b'version'] != version or observed[b'proto'] != protocol or
            observed[b'mode'] != b'standalone' or observed[b'role'] != b'master' or
            observed[b'modules'] != modules or observed[b'server'] not in (b'valkey', b'redis')):
        raise ValueError('Unreviewed provider native version/role/modules')
    safe = ((b'server', b'redis'), (b'version', version), (b'proto', protocol),
            (b'id', b'0'), (b'mode', b'standalone'), (b'role', b'master'))
    result = bytearray((b'%7' if protocol == b'3' else b'*14') + b'\r\n')
    for key, value in safe:
        result += b'$' + str(len(key)).encode() + b'\r\n' + key + b'\r\n'
        if key in (b'proto', b'id'):
            result += b':' + value + b'\r\n'
        else:
            result += b'$' + str(len(value)).encode() + b'\r\n' + value + b'\r\n'
    result += b'$7\r\nmodules\r\n*0\r\n'
    return bytes(result)


def reply(sock, text):
    sock.sendall(b'-ERR ' + text + b'\r\n')


def provider_info(upstream, version, protocol):
    upstream.sendall(frame((b'INFO',)))
    marker, value, _ = read_frame(upstream)
    # Native Valkey uses a RESP3 verbatim text frame even for bare INFO;
    # Sidekiq's redis-client defaults to HELLO 3, unlike redis-rb/ioredis.
    prefix = b'' if protocol == b'2' else b'txt:'
    if (marker != (b'$' if protocol == b'2' else b'=') or not isinstance(value, bytes) or
            len(value) > 262144 or not value.startswith(prefix)):
        raise ValueError('Unreviewed provider INFO frame')
    lines = value[len(prefix):].split(b'\r\n')
    def exactly(field, expected):
        observations = [line.partition(b':')[2] for line in lines if line.startswith(field + b':')]
        if observations != [expected]: raise ValueError('Provider INFO state changed')
    if version not in (VALKEY_VERSION, REFRESHED_VALKEY):
        raise ValueError('Unreviewed provider pin')
    # Valkey 7.2.15 advertises its native version in HELLO/valkey_version,
    # and reports Redis 7.2.4 compatibility separately in INFO.
    exactly(b'valkey_version', version)
    exactly(b'redis_version', REDIS_COMPAT_VERSION)
    exactly(b'loading', b'0')
    exactly(b'role', b'master')
    return marker, prefix, lines


def provider_lifetime(upstream, version, protocol):
    # Sample on the authenticated *load connection*. A provider restart cannot
    # move this TCP connection to the new process. Never expose its run_id.
    _, _, lines = provider_info(upstream, version, protocol)
    ids = [line[7:] for line in lines if line.startswith(b'run_id:')]
    if len(ids) != 1 or not re.fullmatch(rb'[0-9a-f]{40}', ids[0]):
        raise ValueError('Unproved native provider lifetime')
    return ids[0]


def bounded_info(upstream, version, protocol):
    """Expose only the existing pinned ready-check response."""
    marker, prefix, _ = provider_info(upstream, version, protocol)
    public = prefix + PUBLIC_INFO
    return marker + str(len(public)).encode() + b'\r\n' + public + b'\r\n'


def virtual_select(argv):
    if argv and argv[0].upper() == b'SELECT':
        if len(argv) != 2 or argv[1] != b'0':
            raise ValueError('Only pinned client virtual DB0 is allowed')
        return True
    return False


class Bridge:
    def __init__(self, config):
        exact(config, ('schemaVersion', 'generation', 'versions', 'providerAddress', 'providerPort',
                       'backendCredentialFile', 'frontendCredentialFile',
                       'imageManifestSha256', 'providerVersion', 'renderedScriptsFile',
                       'renderedScriptsFileSha256', 'scriptJournalDirectory'))
        refreshed = config['imageManifestSha256'] == REFRESHED_MANIFEST
        versions = REFRESHED_VERSION if refreshed else VERSION
        valkey = REFRESHED_VALKEY if refreshed else VALKEY_VERSION
        if config['schemaVersion'] != 1 or tuple(config['versions']) != versions or not GENERATION.fullmatch(config['generation']):
            raise ValueError('Foreign Mastodon image/native library pins')
        if config['providerAddress'] != 'valkey' or config['providerPort'] != PORT:
            raise ValueError('Foreign shared provider network')
        if not SHA256.fullmatch(config['imageManifestSha256']) or not SHA256.fullmatch(config['renderedScriptsFileSha256']):
            raise ValueError('Unbound native source-image/script attestation')
        if config['renderedScriptsFile'] != SCRIPTS:
            raise ValueError('Foreign native source attestation path')
        script_bytes = release_asset(SCRIPTS, 65536)
        if hashlib.sha256(script_bytes).hexdigest() != config['renderedScriptsFileSha256']:
            raise ValueError('Native source attestation changed after generation sealing')
        scripts = json.loads(script_bytes)
        exact(scripts, ('schemaVersion', 'generation', 'versions', 'imageManifestSha256', 'renderedSha256'))
        if (scripts['schemaVersion'] != 1 or scripts['generation'] != config['generation'] or
                tuple(scripts['versions']) != versions or
                scripts['imageManifestSha256'] != config['imageManifestSha256']):
            raise ValueError('Foreign source-attested native script closure')
        self.profile = Profile(config['generation'], scripts['renderedSha256'], scripts['imageManifestSha256'])
        if config['providerVersion'] != valkey.decode('ascii'):
            raise ValueError('Unpinned provider native version')
        self.version = config['providerVersion'].encode()
        self.address = (config['providerAddress'], config['providerPort'])
        self.backendSecret = private(config['backendCredentialFile'], 4096).strip()
        self.frontendSecret = private(config['frontendCredentialFile'], 4096).strip()
        if (any(not TOKEN.fullmatch(x.decode('ascii')) for x in (self.backendSecret, self.frontendSecret)) or
                self.backendSecret == self.frontendSecret):
            raise ValueError('Missing/disclosed or reused broker credentials')
        if config['scriptJournalDirectory'] != JOURNAL:
            raise ValueError('Foreign native script intent ledger')
        self.journal = config['scriptJournalDirectory']
        journal_stat = os.stat(self.journal, follow_symlinks=False)
        if (not stat.S_ISDIR(journal_stat.st_mode) or os.path.islink(self.journal) or
                journal_stat.st_uid != os.getuid() or stat.S_IMODE(journal_stat.st_mode) != 0o700):
            raise ValueError('Unprotected native script intent ledger')
        self.active = threading.BoundedSemaphore(MAX_CLIENTS)

    @staticmethod
    def script_exists(upstream, sha):
        upstream.sendall(frame((b'SCRIPT', b'EXISTS', sha)))
        _, _, observed = read_frame(upstream)
        if observed == b'*1\r\n:1\r\n': return True
        if observed == b'*1\r\n:0\r\n': return False
        raise ValueError('Unproved native script cache state')

    def script_state(self, parent, path, state, lifetime):
        # An attempt is durable before sending. A completion is atomic, so a
        # crash while recording it leaves either pending or a proved success.
        fd, temp = tempfile.mkstemp(prefix='.script-state-', dir=self.journal)
        try:
            with os.fdopen(fd, 'wb') as output:
                output.write(state + b' ' + lifetime + b'\n')
                output.flush(); os.fsync(output.fileno())
            os.replace(temp, path)
            os.fsync(parent)
        finally:
            try: os.unlink(temp)
            except FileNotFoundError: pass

    def script_load(self, upstream, argv, protocol):
        sha = hashlib.sha1(argv[2]).hexdigest().encode()
        digest = hashlib.sha256(argv[2]).hexdigest().encode() + b'\n'
        result = b'$40\r\n' + sha + b'\r\n'
        stem = os.path.join(self.journal, self.profile.generation.decode() + '-' + sha.decode())
        intent, state_path = stem + '.intent', stem + '.lifetime'
        parent = os.open(self.journal, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            # Serialize across connection threads and bridge processes sharing
            # this named volume. Keep the legacy intent permanently, including
            # for rollback to a bridge that cannot prove a provider lifetime.
            fcntl.flock(parent, fcntl.LOCK_EX)
            try: old_digest = private(intent, 128)
            except FileNotFoundError: old_digest = None
            try: old_state = private(state_path, 128)
            except FileNotFoundError: old_state = None
            last = None
            if old_state is not None:
                last = re.fullmatch(rb'(pending|observed) ([a-f0-9]{40})\n', old_state)
                if not last or old_digest is None:
                    raise ValueError('Invalid native script lifetime state')
            if old_digest is not None:
                if old_digest != digest:
                    raise ValueError('Native script intent changed')
                if self.script_exists(upstream, sha):
                    # An existing entry is usable, but a read-back alone cannot
                    # turn a legacy or uncertain attempt into a reload grant.
                    return result
                if last is None or last[1] != b'observed':
                    raise ValueError('Native script cache uncertain; no SCRIPT LOAD replay')
            lifetime = provider_lifetime(upstream, self.version, protocol)
            if last is not None and lifetime == last[2]:
                raise ValueError('Native script missing in same provider lifetime')
            if old_digest is None:
                fd = os.open(intent, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'wb') as output:
                    output.write(digest)
                    output.flush(); os.fsync(output.fileno())
            self.script_state(parent, state_path, b'pending', lifetime)
            upstream.sendall(frame(argv))
            marker, value, _ = read_frame(upstream)
            # Valkey 7.2.15 sends the digest as a bulk string in both protocols.
            if marker != b'$' or value != sha or not self.script_exists(upstream, sha):
                raise ValueError('Uncertain native SUJ/Sidekiq script load')
            self.script_state(parent, state_path, b'observed', lifetime)
            return result
        finally:
            os.close(parent)

    def release_post(self, key, owner, protocol):
        # Compare and delete atomically on a private connection. Expiry or a new
        # owner invalidates WATCH. Do not retry an uncertain EXEC.
        nil = b'_\r\n' if protocol == b'3' else b'$-1\r\n'
        with self.backend() as upstream:
            def request(*args):
                upstream.sendall(frame(args))
                return read_frame(upstream)[2]
            if request(b'WATCH', key) != b'+OK\r\n': raise ValueError('Post lease watch refused')
            current = request(b'GET', key)
            if current == b'$-1\r\n': return nil
            if not re.fullmatch(rb'\$36\r\n' + UUID4 + rb'\r\n', current): raise ValueError('Invalid lease')
            if not hmac.compare_digest(current[5:-2], owner): return nil
            if request(b'MULTI') != b'+OK\r\n' or request(b'DEL', key) != b'+QUEUED\r\n':
                raise ValueError('Post lease release refused')
            result = request(b'EXEC')
            if result in (b'*-1\r\n', b'*1\r\n:0\r\n'): return nil
            if result == b'*1\r\n:1\r\n': return b':1\r\n'
            raise ValueError('Post lease release uncertain')

    def backend(self):
        upstream = socket.create_connection(self.address, timeout=5)
        try:
            upstream.settimeout(15)
            # Only the bridge-backend ACL may SELECT DB1. ALL other daemon/provider ACLs
            # deny SELECT. Its finite key/channel/script grants never use ~* or &*.
            # The frontend sees virtual DB0, no provider address or backend credential.
            for command in ((b'AUTH', b'mastodon-bridge', self.backendSecret), (b'SELECT', b'1')):
                upstream.sendall(frame(command))
                if read_frame(upstream)[:2] != (b'+', b'OK'):
                    raise ValueError('DB1 broker credential or SELECT refused')
            return upstream
        except (ValueError, EOFError, OSError):
            upstream.close()
            raise

    def session(self, client):
        upstream = None
        authenticated = False
        protocol = b'2'
        subscribed = transaction = watched = False
        phase = 'request'
        policy_class = 'other'
        try:
            client.settimeout(15)
            while True:
                if subscribed and upstream is not None and select.select([upstream], [], [], 0.05)[0]:
                    _, _, native = read_frame(upstream); client.sendall(native)
                if not select.select([client], [], [], 0.05)[0]: continue
                phase = 'request'
                marker, argv, _ = read_frame(client)
                if marker != b'*' or not argv or any(not isinstance(arg, bytes) for arg in argv):
                    raise ValueError('Only RESP bulk-array requests accepted')
                cmd = argv[0].upper()
                if cmd == b'AUTH':
                    if (len(argv) not in (2, 3) or not hmac.compare_digest(argv[-1], self.frontendSecret) or
                            (len(argv) == 3 and argv[1] != b'mastodon') or authenticated):
                        raise ValueError('Invalid or replayed bridge AUTH')
                    phase = 'auth'
                    upstream = self.backend(); authenticated = True; client.sendall(b'+OK\r\n'); continue
                if cmd == b'HELLO':
                    if (len(argv) not in (5, 7) or argv[1] not in (b'2', b'3') or
                            argv[2].upper() != b'AUTH' or argv[3] != b'mastodon' or
                            not hmac.compare_digest(argv[4], self.frontendSecret) or authenticated or
                            (len(argv) == 7 and (argv[5].upper() != b'SETNAME' or
                             not re.fullmatch(rb'[a-zA-Z0-9_.:@-]{1,96}', argv[6])))):
                        raise ValueError('Unauthenticated Redis HELLO')
                    phase = 'hello'
                    upstream = self.backend(); authenticated = True
                    protocol = argv[1]
                    upstream.sendall(frame((b'HELLO', protocol)))
                    marker, values, _ = read_frame(upstream)
                    client.sendall(public_hello(marker, values, protocol, self.version)); continue
                if not authenticated or upstream is None: raise ValueError('Unauthenticated bridge request')
                if virtual_select(argv):
                    # Local virtual DB0; NEVER forward SELECT to the backend DB1.
                    client.sendall(b'+OK\r\n'); continue
                phase = 'policy'
                # Emit a closed category, not a command or arguments taken from
                # the wire. This distinguishes native startup and queue failures.
                policy_class = ('script' if cmd in (b'EVAL', b'EVALSHA', b'SCRIPT') else
                                'client' if cmd in (b'CLIENT', b'INFO', b'COMMAND') else
                                'queue' if cmd in (b'BRPOP', b'BLPOP', b'BLMOVE', b'BRPOPLPUSH', b'LMOVE', b'LLEN') else
                                'process' if cmd in (b'SET', b'SADD', b'SREM', b'SMEMBERS', b'EXISTS', b'HSET', b'HMSET', b'EXPIRE') else
                                'other')
                action = self.profile.check(argv)
                phase = 'provider'
                if action == 'POST_RELEASE':
                    if subscribed or transaction or watched: raise ValueError('Post release must be standalone')
                    client.sendall(self.release_post(self.profile.post_key(argv[3]), argv[4], protocol)); continue
                if action == 'SCRIPT':
                    client.sendall(self.script_load(upstream, argv, protocol)); continue
                if action == 'INFO':
                    client.sendall(bounded_info(upstream, self.version, protocol)); continue
                upstream.sendall(frame(self.profile.backend_args(action, argv)))
                _, _, native = read_frame(upstream)
                client.sendall(native)
                if action == 'MULTI' and native == b'+OK\r\n': transaction = True
                if action == 'WATCH' and native == b'+OK\r\n': watched = True
                if action == 'UNWATCH' and native == b'+OK\r\n': watched = False
                if action in ('EXEC','DISCARD'): watched = transaction = False
                if action == 'SUBSCRIBE': subscribed = True
                if action == 'UNSUBSCRIBE' and len(argv) == 1: subscribed = False
                if action == 'QUIT': break
        except (ValueError, EOFError, OSError) as error:
            # Emit only a fixed phase tag. Never log exception contents, payloads,
            # token bytes, commands supplied by the peer, key names or replies.
            if authenticated and isinstance(error, ValueError):
                print('mastodon-bridge-refusal-' + phase, file=sys.stderr, flush=True)
                if phase == 'policy':
                    print('mastodon-bridge-policy-' + policy_class, file=sys.stderr, flush=True)
            try: reply(client, b'unapproved native Mastodon Redis operation')
            except OSError: pass
        finally:
            if upstream is not None: upstream.close()
            client.close(); self.active.release()

    def check_ready(self):
        # Same path and custody as the daemon, plus a live authenticated frontend
        # round trip; backend() selects DB1 before acknowledging AUTH.
        with socket.create_connection(('127.0.0.1', PORT), timeout=2) as client:
            for command, expected in (
                    ((b'AUTH', b'mastodon', self.frontendSecret), (b'+', b'OK')),
                    ((b'PING',), (b'+', b'PONG'))):
                client.sendall(frame(command))
                if read_frame(client)[:2] != expected:
                    raise ValueError('Authenticated bridge readiness failed')
            client.sendall(frame((b'INFO',)))
            marker, value, _ = read_frame(client)
            if marker != b'$' or value != PUBLIC_INFO:
                raise ValueError('Pinned provider RESP2 readiness failed')
        with socket.create_connection(('127.0.0.1', PORT), timeout=2) as client:
            client.sendall(frame((b'HELLO', b'3', b'AUTH', b'mastodon', self.frontendSecret)))
            marker, values, _ = read_frame(client)
            expected = [b'server', b'redis', b'version', self.version, b'proto', b'3', b'id', b'0',
                        b'mode', b'standalone', b'role', b'master', b'modules', []]
            if marker != b'%' or values != expected:
                raise ValueError('Authenticated bridge RESP3 hello failed')
            client.sendall(frame((b'INFO',)))
            if read_frame(client)[:2] != (b'=', b'txt:' + PUBLIC_INFO):
                raise ValueError('Pinned provider RESP3 readiness failed')

    def serve(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('0.0.0.0', PORT)); server.listen(MAX_CLIENTS)
        while True:
            client, _ = server.accept()
            if not self.active.acquire(blocking=False):
                client.close(); continue
            threading.Thread(target=self.session, args=(client,), daemon=True).start()


def main():
    args = sys.argv[1:]
    if args not in ([CONFIG], ['--check-ready', CONFIG]):
        raise SystemExit('Fixed Mastodon broker configuration required')
    bridge = Bridge(json.loads(release_asset(CONFIG, 65536)))
    if args[0] == '--check-ready':
        bridge.check_ready()
    else:
        bridge.serve()


if __name__ == '__main__':
    main()
