#!/usr/bin/env python3
"""Optional, offline audit of compiled P0 Quadlets against acquired OCI archives.

Reports byte/source findings, not readiness. No archive member is extracted to
disk, imported, sourced, or executed. zstd layers use the host zstd decoder.
The audit models canonical compiler output, numeric uid:gid and OCI mode bits.
It does not evaluate systemd expansions, site EnvironmentFiles, shell programs,
shared library dependencies beyond a sampled PT_INTERP, or runtime policy.
"""

import argparse
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
import gzip
import hashlib
import json
from pathlib import Path
import posixpath as pp
import re
import shlex
import struct
import subprocess
import tarfile


HEX = re.compile(r'[0-9a-f]{64}\Z')
DEFAULT_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
JSON_LIMIT = 4 << 20
SAMPLE = 4096


def member_path(name):
    if name.startswith('/') or '..' in name.split('/') or '\0' in name:
        raise ValueError(f'unsafe tar member {name!r}')
    return pp.normpath('/' + name)


def digest_name(digest):
    algorithm, _, value = digest.partition(':')
    if algorithm != 'sha256' or not HEX.fullmatch(value):
        raise ValueError(f'unsupported digest {digest!r}')
    return 'blobs/sha256/' + value


def regular_member(outer, name, size=None):
    m = outer.getmember(name)
    if not m.isfile() or m.issparse() or (size is not None and m.size != size):
        raise ValueError(f'{name!r}: not a regular blob of the expected size')
    return m


def read_json(outer, name=None, descriptor=None):
    if descriptor is not None:
        name = digest_name(descriptor['digest'])
    m = regular_member(outer, name, None if descriptor is None else descriptor['size'])
    if m.size > JSON_LIMIT:
        raise ValueError(f'oversized metadata: {name}')
    with outer.extractfile(m) as f:
        data = f.read()
    if descriptor is not None and hashlib.sha256(data).hexdigest() != name.split('/')[-1]:
        raise ValueError(f'digest mismatch: {name}')
    return json.loads(data)


class HashReader:
    def __init__(self, stream):
        self.stream = stream
        self.hash = hashlib.sha256()

    def read(self, n):
        data = self.stream.read(n)
        self.hash.update(data)
        return data


def drain(src, dst=None):
    while data := src.read(1 << 20):
        if dst is not None:
            dst.write(data)


@contextmanager
def layer_stream(raw, media):
    if media.endswith(('+gzip', '.gzip')):
        with gzip.GzipFile(fileobj=raw) as decoder:
            yield decoder
            drain(decoder)
    elif media.endswith('+zstd'):
        # Only the fixed host decoder is executed; input is a bounded blob stream.
        with subprocess.Popen(['zstd', '-dcq'], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as decoder:
            def pump():
                with decoder.stdin:
                    drain(raw, decoder.stdin)

            with ThreadPoolExecutor(1) as pool:
                writer = pool.submit(pump)
                try:
                    yield decoder.stdout
                    drain(decoder.stdout)
                except BaseException:
                    decoder.kill()
                    raise
                writer.result()
                if decoder.wait():
                    raise ValueError('zstd decoder failed')
    elif media.endswith('.tar'):
        yield raw
        drain(raw)
    else:
        raise ValueError(f'unsupported layer media type {media!r}')


@dataclass(slots=True, frozen=True)
class Node:
    kind: str
    mode: int
    uid: int
    gid: int
    link: str = ''
    content: bytes = b''
    applets: frozenset[str] | None = None


DIRECTORY = Node('dir', 0o755, 0, 0)


def busybox_applets(data):
    # Generated applet_names[] is a sorted, NUL-delimited table. Only use a
    # positively identified table, never infer absence from individual strings.
    for match in re.finditer(rb'\0(?:[A-Za-z0-9_.+\[-]+\0){20,}', data):
        names = match[0][1:-1].split(b'\0')
        if names == sorted(set(names)) and {b'cat', b'grep', b'ls', b'mkdir', b'sleep'} <= set(names):
            return frozenset(n.decode('ascii') for n in names)
    return None


def read_layer(archive):
    entries, whiteouts = {}, []
    for m in archive:
        path = member_path(m.name)
        parent, name = pp.split(path)
        if name.startswith('.wh.'):
            if name == '.wh..wh..opq':
                whiteouts.append((parent, True))
            elif name[4:] not in ('', '.', '..'):
                whiteouts.append((pp.join(parent, name[4:]), False))
            else:
                raise ValueError(f'invalid whiteout {path!r}')
            continue
        if m.isdir():
            node = Node('dir', m.mode, m.uid, m.gid)
        elif m.issym():
            node = Node('sym', m.mode, m.uid, m.gid, m.linkname)
        elif m.islnk():
            node = Node('hard', m.mode, m.uid, m.gid, member_path(m.linkname))
        elif m.isfile():
            data, applets = b'', None
            if m.mode & 0o111:
                sample = 4 << 20 if name == 'busybox' else SAMPLE
                with archive.extractfile(m) as f:
                    data = f.read(min(m.size, sample))
                if data.startswith(b'\x7fELF') and name == 'busybox' and m.size <= sample:
                    applets = busybox_applets(data)
                data = data[:SAMPLE] if data.startswith((b'#!', b'\x7fELF')) else b''
            node = Node('file', m.mode, m.uid, m.gid, content=data, applets=applets)
        else:
            node = Node('special', m.mode, m.uid, m.gid)
        entries[path] = node
    return entries, whiteouts


def apply_layer(tree, entries, whiteouts):
    def remove(path, opaque=False):
        if tree.get(path, DIRECTORY).kind == 'dir':
            for child in [p for p in tree if p.startswith(path.rstrip('/') + '/') and p != path]:
                del tree[child]
        if not opaque:
            tree.pop(path, None)

    def parents(path):
        parent = pp.dirname(path)
        if path == '/':
            return
        if parent in tree:
            if tree[parent].kind != 'dir':
                raise ValueError(f'tar member {path!r} beneath non-directory {parent!r}')
            return
        parents(parent)
        tree[parent] = DIRECTORY

    def put(path, node):
        parents(path)
        if node.kind != 'dir' and path in tree and tree[path].kind == 'dir':
            remove(path)
        tree[path] = node

    for path, opaque in whiteouts:
        remove(path, opaque)
    pending = {}
    for path, node in entries.items():
        if node.kind == 'hard':
            target = None if node.link in pending else tree.get(node.link)
            if target is None:
                pending[path] = node.link
                continue
            if target.kind == 'dir':
                raise ValueError(f'hardlink {path!r} targets a directory')
            node = target
        put(path, node)
    while pending:
        resolved = [p for p, link in pending.items() if link in tree and link not in pending]
        if not resolved:
            raise ValueError(f'unresolved hardlink {next(iter(pending.items()))!r}')
        for p in resolved:
            target = tree[pending.pop(p)]
            if target.kind == 'dir':
                raise ValueError(f'hardlink {p!r} targets a directory')
            put(p, target)


def load_image(path, image_id):
    tree = {'/': DIRECTORY}
    layer_count = 0
    with tarfile.open(path, 'r:') as outer:
        names = [m.name for m in outer.getmembers()]
        if len(set(names)) != len(names):
            raise ValueError('duplicate outer archive member')
        matches = []
        for descriptor in read_json(outer, 'index.json')['manifests']:
            manifest = read_json(outer, descriptor=descriptor)
            if manifest.get('config', {}).get('digest') == 'sha256:' + image_id:
                matches.append(manifest)
        if len(matches) != 1:
            raise ValueError(f'expected one manifest for config {image_id}, found {len(matches)}')
        manifest = matches[0]
        config = read_json(outer, descriptor=manifest['config'])['config']
        for layer in manifest['layers']:
            name = digest_name(layer['digest'])
            try:
                with outer.extractfile(regular_member(outer, name, layer['size'])) as blob:
                    raw = HashReader(blob)
                    with layer_stream(raw, layer['mediaType']) as stream:
                        with tarfile.open(fileobj=stream, mode='r|', bufsize=128 << 10) as archive:
                            entries, whiteouts = read_layer(archive)
                    if raw.hash.hexdigest() != name.split('/')[-1]:
                        raise ValueError('layer digest mismatch')
                    apply_layer(tree, entries, whiteouts)
                layer_count += 1
            except Exception as exc:
                raise ValueError(f'{layer["digest"]}: {exc}') from exc
    return config, tree, layer_count


class LookupErrorDetail(ValueError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


class View:
    def __init__(self, tree, mounts, uid, gid):
        self.tree, self.mounts, self.uid, self.gid = tree, mounts, uid, gid

    def allowed(self, node, bit, directory=False):
        if self.uid == 0:
            return directory or bit != 1 or bool(node.mode & 0o111)
        shift = 6 if self.uid == node.uid else 3 if self.gid == node.gid else 0
        return bool(node.mode & (bit << shift))

    def denied(self, path, node):
        raise LookupErrorDetail('permission', f'{path} mode {node.mode:04o} '
                                f'owner {node.uid}:{node.gid}, user {self.uid}:{self.gid}')

    def resolve(self, path):
        # Walk in guest order: link/.. is not equivalent to lexically deleting link.
        todo, stack, links = path.split('/'), [], 0
        while todo:
            suffix = '/' + '/'.join(stack + todo)
            if '..' not in todo:
                suffix = '/' + pp.normpath(suffix).lstrip('/')
                for mount in self.mounts:
                    if suffix == mount or suffix.startswith(mount.rstrip('/') + '/'):
                        raise LookupErrorDetail('mount', f'{mount} is supplied by Quadlet')
            part, *todo = todo
            if part in ('', '.'):
                continue
            if part == '..':
                if stack:
                    stack.pop()
                continue
            candidate = '/' + '/'.join([*stack, part])
            if candidate in self.mounts:
                raise LookupErrorDetail('mount', f'{candidate} is supplied by Quadlet')
            node = self.tree.get(candidate)
            if node is None:
                raise LookupErrorDetail('missing', f'{candidate} absent from OCI')
            if node.kind == 'sym':
                links += 1
                if links > 40 or not node.link or '\0' in node.link:
                    raise LookupErrorDetail('path', f'unresolvable symlink at {candidate}')
                if node.link.startswith('/'):
                    stack = []
                todo = node.link.split('/') + todo
                continue
            if todo:
                if node.kind != 'dir':
                    raise LookupErrorDetail('path', f'{candidate} is not a directory')
                if not self.allowed(node, 1, directory=True):
                    self.denied(candidate, node)
            stack.append(part)
        path = '/' + '/'.join(stack)
        return path, self.tree[path]


def words(value):
    # Canonical compiler emits quoted argv and C escapes, not arbitrary unit syntax.
    tokens = re.findall(r'"(?:[^"\\]|\\.)*"|[^\s"]+', value)
    return [json.loads(t) if t.startswith('"') else t for t in tokens]


def quadlet(path):
    values = defaultdict(list)
    section = None
    for line in path.read_text().splitlines():
        if line.startswith('['):
            section = line
        if '=' in line and section in ('[Container]', '[Service]'):
            key, value = line.split('=', 1)
            values[key].append(value)
    return values


def last(unit, key, default=None):
    return unit[key][-1] if unit[key] else default


# Explicit external commands in the compiled guest-ready shell expressions.
# Do not "parse" arbitrary shell (e.g. SQL heredocs, arguments or sourced code).
PROBE_COMMANDS = {
    'ntfy': ('wget', 'grep'), 'mastodon-redis-bridge': ('stat',),
    'memcached': ('nc', 'grep'), 'valkey': ('valkey-cli',),
    'opensearch': ('curl', 'grep'), 'mariadb': ('mariadb', 'grep'),
    'huly-cockroach': ('curl',), 'bao': ('/usr/bin/bao', 'grep'),
    'huly-elastic': ('curl',),
}


# Literal commands reviewed in the compiler's shell argv for these units.
# psql initializers share the separate line-anchored rule below.
LAUNCH_COMMANDS = {
    'backend': ('/home/frappe/frappe-bench/env/bin/gunicorn',),
    'bookstack-files-init': ('cp', 'mkdir', 'chmod', 'sync'),
    'bookstack-migrate': ('php',),
    'crowdsec-guard-init': ('ls', 'mkdir', 'cp', 'touch', 'cscli', 'chmod', 'sync'),
    'donetick-actors-init': ('/bin/sh',),
    'firefly-files-init': ('cp',), 'firefly-importer-files-init': ('cp',),
    'firefly-migrate': ('php',), 'firefly-runtime-config': ('php',),
    'forgejo-owner-init': ('/usr/local/bin/forgejo', 'sync'),
    'huly-elastic-config-init': ('ls', 'cp', 'sed', '/usr/share/elasticsearch/bin/elasticsearch-keystore'),
    'jellyfin-media-init': ('mkdir', 'cp', 'chmod', '/usr/lib/jellyfin-ffmpeg/ffmpeg'),
    'kopia-task': ('/bin/kopia',),
    'mail': ('cmp', '/usr/local/bin/stalwart'),
    'mariadb-init': ('mariadb-install-db', 'mariadbd'),
    'mastodon-bridge-journal-init': ('ls', 'chmod', 'stat'),
    'mastodon-db-migrate': ('bundle',),
    'onlyoffice-docservice': ('/usr/bin/python3',),
    'onlyoffice-state-init': ('ls', 'mkdir', 'sync'),
    'opensearch': ('mkdir', '/usr/share/opensearch/bin/opensearch'),
    'opensearch-config-init': ('cp', 'rm', 'sed', 'mkdir'),
    'opensearch-security-init': ('/usr/share/opensearch/plugins/opensearch-security/tools/securityadmin.sh', 'curl'),
    'postgres-init': ('/usr/lib/postgresql/17/bin/initdb',),
    'qbittorrent-config-init': ('mkdir', 'cp', 'chmod'),
    'searxng': ('/usr/local/searxng/.venv/bin/granian',),
    'searxng-corpus-init': ('/usr/local/searxng/.venv/bin/python',),
    'sogod': ('/usr/local/sbin/sogod',),
}


def literal_in(exe, body):
    return re.search(r'(?<![\w./-])' + re.escape(exe) + r'(?=\s|$)', body)


def interpreter(data):
    if data.startswith(b'#!'):
        line = data[:256].split(b'\n', 1)[0][2:].strip(b' \t')
        parts = re.split(br'[ \t]+', line, maxsplit=1) if line else []
        if not parts:
            return ()
        exe = parts[0].decode('utf-8', 'surrogateescape')
        # Linux passes the whole remainder as one argument; env -S splits it.
        if pp.basename(exe) == 'env' and len(parts) == 2:
            arg = parts[1].decode('utf-8', 'surrogateescape')
            if arg.startswith('-S '):
                split = shlex.split(arg[3:])
                if split and not split[0].startswith('-') and '=' not in split[0]:
                    return exe, split[0]
            elif arg and not arg.startswith('-') and '=' not in arg:
                return exe, arg
        return (exe,)
    if data.startswith(b'\x7fELF') and len(data) >= 64 and data[4] in (1, 2) and data[5] in (1, 2):
        wide = data[4] == 2
        endian = '<' if data[5] == 1 else '>'
        start, = struct.unpack_from(endian + ('Q' if wide else 'I'), data, 32 if wide else 28)
        size, count = struct.unpack_from(endian + 'HH', data, 54 if wide else 42)
        for offset in range(start, min(start + size * count, len(data) - (56 if wide else 32) + 1), size or 1):
            header = struct.unpack_from(endian + ('IIQQQQQQ' if wide else 'IIIIIIII'), data, offset)
            if header[0] == 3:  # PT_INTERP
                at, length = (header[2], header[5]) if wide else (header[1], header[4])
                if length and at + length <= len(data):
                    return (data[at:at + length].rstrip(b'\0').decode('utf-8', 'surrogateescape'),)
    return ()


def check_unit(name, unit, config, tree):
    mounts = {words(v)[0].split(':')[1] for v in unit['Volume']}
    mounts.update(words(v)[0].split(':')[0] for v in unit['Tmpfs'])
    user = last(unit, 'User', config.get('User') or '0:0')
    if not re.fullmatch(r'\d+:\d+', user):
        raise ValueError(f'non-numeric or implicit group in User={user!r}')
    view = View(tree, mounts, *map(int, user.split(':')))
    wd = (words(last(unit, 'WorkingDir'))[0] if unit['WorkingDir'] else config.get('WorkingDir')) or '/'
    env = dict(v.split('=', 1) for v in config.get('Env', []) if '=' in v)
    for v in unit['Environment']:
        env.update(pair.split('=', 1) for pair in words(v) if '=' in pair)
    path = env.get('PATH', DEFAULT_PATH)
    ep = words(last(unit, 'Entrypoint')) if unit['Entrypoint'] else config.get('Entrypoint') or []
    cmd = words(last(unit, 'Exec')) if unit['Exec'] else ([] if unit['Entrypoint'] else config.get('Cmd') or [])
    argv = ep + cmd
    traces, diagnostics = [], []

    def report(role, target, error):
        diagnostics.append((error.status, f'{role} {target!r}: {error}'))

    def check(role, exe, cwd=wd, seen=()):
        if not exe or exe in seen or len(seen) >= 8:
            diagnostics.append(('path', f'{role} {exe!r}: empty executable or interpreter chain loop'))
            return False
        candidates = [pp.join(cwd, exe)] if '/' in exe else [pp.join(cwd, d, exe) for d in path.split(':')]
        errors = []
        for candidate in candidates:
            try:
                resolved, node = view.resolve(candidate)
                if node.kind != 'file':
                    raise LookupErrorDetail('path', f'{resolved} is not a regular file')
                if not view.allowed(node, 1) or (node.content.startswith(b'#!') and not view.allowed(node, 4)):
                    view.denied(resolved, node)
            except LookupErrorDetail as exc:
                errors.append(exc)
                continue
            traces.append((role, exe, resolved))
            applet = pp.basename(exe)
            if node.applets is not None and applet != 'busybox' and applet not in node.applets:
                diagnostics.append(('missing', f'{role} {exe!r}: applet {applet!r} absent from {resolved}'))
            for dep in interpreter(node.content):
                check(f'{role} interpreter of {exe}', dep, cwd, (*seen, exe))
            return node
        if errors:
            best = min(errors, key=lambda e: {'mount': 0, 'permission': 1, 'path': 2, 'missing': 3}[e.status])
            if '/' not in exe and best.status == 'missing':
                best = LookupErrorDetail('missing', f'not on image/Quadlet PATH={path}')
            report(role, exe, best)
        return False

    def check_dir(role, directory):
        try:
            resolved, node = view.resolve(directory)
            if node.kind != 'dir':
                raise LookupErrorDetail('path', f'{resolved} is not a directory')
            if not view.allowed(node, 1, directory=True):
                view.denied(resolved, node)
        except LookupErrorDetail as exc:
            report(role, directory, exc)

    def check_script(operand):
        try:
            resolved, node = view.resolve(pp.join(wd, operand))
            if node.kind != 'file':
                raise LookupErrorDetail('path', f'{resolved} is not a regular file')
            if not view.allowed(node, 4):
                view.denied(resolved, node)
            traces.append(('script operand', operand, resolved))
        except LookupErrorDetail as exc:
            report('script operand', operand, exc)

    def inspect_runtime_args(launcher, args):
        if launcher == 'node':
            while len(args) >= 2 and args[0] == '--require':
                if args[1].startswith('/'):
                    check_script(args[1])
                args = args[2:]
        elif launcher.startswith('python'):
            while args and args[0] in ('-I', '-u'):
                args = args[1:]
        if args and not args[0].startswith('-'):
            check_script(args[0])

    short = name.removeprefix('p0v3-vm-')
    check_dir('working directory', wd)
    if not argv:
        diagnostics.append(('source', 'empty launch argv'))
    elif executable := check('launcher', argv[0]):
        launcher = pp.basename(argv[0])
        if launcher in ('tini', 'docker-init'):
            child = argv[1:]
            while child and child[0] in ('-s', '-g', '-v', '-vv', '-vvv', '-w', '-p', '-e'):
                child = child[2 if child[0] in ('-p', '-e') else 1:]
            if child and child[0] == '--':
                child = child[1:]
            if check('tini child', child[0] if child else '') and len(child) >= 3:
                if pp.basename(child[0]) == 'bundle' and child[1] == 'exec' and child[2] in ('puma', 'sidekiq'):
                    check('Bundler launcher stub', '/usr/local/bundle/bin/' + child[2])
        elif launcher in ('sh', 'bash') and len(argv) >= 3 and argv[1] in ('-c', '-ec'):
            body = argv[2]
            cwd = wd
            if first_cd := re.match(r'cd (/[^\s;]+);', body):
                cwd = first_cd[1]
                check_dir('shell cd', cwd)
            for exe in LAUNCH_COMMANDS.get(short, ()):
                if literal_in(exe, body):
                    check('launch shell command', exe, cwd)
            if re.search(r'^psql\s+.*<<', body, re.M):
                check('launch shell command', 'psql', cwd)
            if short == 'donetick-actors-init' and '/run/secrets/donetick-actor-enroll.sh' in body:
                for exe in ('/donetick', 'mkdir', 'sleep', 'sync'):
                    check('Donetick release script command (source)', exe, cwd)
                busybox = check('Donetick release script command (source)', 'busybox', cwd)
                if busybox and busybox.applets is None:
                    diagnostics.append(('source', 'BusyBox applet table not identified for Donetick release script'))
                elif busybox:
                    for applet in sorted({'cat', 'seq', 'wget', 'grep'} - busybox.applets):
                        diagnostics.append(('missing', f'Donetick release script: BusyBox applet {applet!r} absent'))
            if short == 'onlyoffice-docservice' and (child := re.search(
                r'/run/secrets/process-init\.py (/\S+)', body
            )):
                check('release process-init child (source)', child[1], cwd)
        elif launcher.startswith('python') or launcher in ('node', 'php'):
            inspect_runtime_args(launcher, argv[1:])
            if len(argv) > 2 and argv[1] == '/run/secrets/process-init.py':
                # Release ERP/Seafile process-init wrappers Popen(sys.argv[1:]).
                check('release process-init child (source)', argv[2])
        elif launcher == 'docker-php-serversideup-entrypoint' and argv[1:] == ['/init']:
            if b'exec "$@"' in executable.content:
                check('serversideup entrypoint child (source)', argv[1])
        elif launcher == 'docker-entrypoint.sh' and argv[1:2] == ['node'] and b'exec "$@"' in executable.content:
            if check('node entrypoint child (source)', argv[1]):
                inspect_runtime_args('node', argv[2:])
        elif argv[0] == '/run.sh' and b'exec grafana server' in executable.content:
            check('Grafana launcher child (source)', 'grafana')
        elif argv[0] == '/opt/keycloak/bin/kc.sh' and b'JAVA="java"' in executable.content:
            java = env.get('JAVA') or (pp.join(env['JAVA_HOME'], 'bin/java') if env.get('JAVA_HOME') else 'java')
            check('Keycloak launcher JVM (image env/source)', java)
    probe = []
    for value in unit['ExecStartPost']:
        args = words(value)
        if args and args[0] == '/usr/libexec/p0/guest-ready':
            probe = args[2:]
            if len(probe) < 2 or probe[0] not in ('exec', 'http'):
                raise ValueError('malformed guest-ready argv')
            if probe[0] == 'exec' and check('readiness executable', probe[1]):
                if probe[1] == 'pg_isready' and re.fullmatch(r'/usr/lib/postgresql/\d+/bin/postgres', argv[0]):
                    check('PostgreSQL readiness client (selected major)', pp.join(pp.dirname(argv[0]), 'pg_isready'))
                for exe in PROBE_COMMANDS.get(short, ()):
                    if len(probe) > 3 and pp.basename(probe[1]) in ('sh', 'bash') and literal_in(exe, probe[3]):
                        check('readiness shell command', exe)
    return dict(unit=name, uid_gid=user, workdir=wd, path=path, argv=argv, probe=probe,
                source=last(unit, 'AuditSource', f'units/{name}.container'),
                resolutions=traces, diagnostics=diagnostics)


def run_image(job):
    archive, image_id, units = job
    try:
        config, tree, layers = load_image(archive, image_id)
    except Exception as exc:
        return archive.name, 0, [], [(name, str(exc)) for name, _ in units]
    results, errors = [], []
    for name, unit in units:
        try:
            results.append(check_unit(name, unit, config, tree))
        except Exception as exc:
            errors.append((name, str(exc)))
    return archive.name, layers, results, errors


def kopia_task(path):
    """Recognize only the compiled task's literal container launcher stanza."""
    text = path.read_text()
    image = re.search(r'^image=([0-9a-f]{64})$', text, re.M)
    user = re.search(r'--user=(\d+:\d+)\s', text)
    entrypoint = re.search(r'--entrypoint=(/[^\s]+)\s', text)
    shell = re.search(r'''"\$image" -ec '([^']+)' sh "\$@"''', text)
    if not (image and user and entrypoint and shell and re.search(r'^\s*exec /bin/kopia ', shell[1], re.M)):
        raise ValueError('unrecognized Kopia task launcher stanza')
    unit = defaultdict(list, Image=[image[1]], User=[user[1]], Entrypoint=[json.dumps(entrypoint[1])],
                       Exec=['"-ec" ' + json.dumps(shell[1])], AuditSource=['tasks/kopia-task'])
    return unit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('oci_cache', type=Path)
    parser.add_argument('--jobs', type=int, default=1)
    parser.add_argument('--json', type=Path, help='write argv, resolutions and findings for every audited unit')
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    images = {}
    for line in (args.bundle / 'images.tsv').read_text().splitlines():
        name, image_id = line.split('\t')
        if not re.fullmatch(r'[a-z0-9][a-z0-9.-]*\.oci', name) or not HEX.fullmatch(image_id):
            parser.error(f'invalid image mapping: {line!r}')
        # Some image names can share an identical image ID.
        images.setdefault(image_id, name)
    units_by_image = defaultdict(list)
    services = (args.bundle / 'services.list').read_text().splitlines()
    jobs, errors = [], []
    if len(services) != len(set(services)):
        parser.error('duplicate services.list entry')
    for service in sorted(services):
        if not re.fullmatch(r'[a-z0-9][a-z0-9-]*\.service', service):
            parser.error(f'unrecognized services.list entry: {service!r}')
        name = service.removesuffix('.service')
        path = args.bundle / 'units' / (name + '.container')
        try:
            unit = quadlet(path)
            units_by_image[last(unit, 'Image')].append((name, unit))
        except (ValueError, OSError) as exc:
            errors.append((name, str(exc)))
    task = args.bundle / 'tasks' / 'kopia-task'
    if task.is_file():
        try:
            unit = kopia_task(task)
            units_by_image[last(unit, 'Image')].append(('kopia-task', unit))
        except (ValueError, OSError) as exc:
            errors.append(('kopia-task', str(exc)))
    for image, units in units_by_image.items():
        if image not in images:
            errors.extend((name, f'Image={image!r} missing from images.tsv') for name, _ in units)
        else:
            jobs.append((args.oci_cache / images[image], image, units))
    records, layer_count = [], 0
    with ProcessPoolExecutor(args.jobs) as pool:
        for archive, layers, results, failures in pool.map(run_image, jobs):
            layer_count += layers
            errors.extend((name, f'{archive}: {error}') for name, error in failures)
            for result in results:
                result['archive'] = archive
                records.append(result)
    records.sort(key=lambda r: r['unit'])
    findings = deferred = 0
    for result in records:
        for status, detail in result['diagnostics']:
            if status == 'mount':
                deferred += 1
                continue
            findings += 1
            print(f'{status}: {result["unit"]} ({result["archive"]}): {detail}')
    for name, error in errors:
        print(f'audit-error: {name}: {error}')
    quadlets = sum(r['source'].startswith('units/') for r in records)
    print(f'Audited {quadlets}/{len(services)} Quadlets and {len(records) - quadlets} manual task(s), '
          f'{len(jobs)} selected cache archives, {layer_count} verified layers; '
          f'{findings} findings, {deferred} mount boundaries, {len(errors)} audit errors. '
          'Static bytes/source only; not a readiness or qualification gate.')
    if args.json:
        args.json.write_text(json.dumps(dict(units=records, errors=errors), indent=2) + '\n')
    return 1 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
