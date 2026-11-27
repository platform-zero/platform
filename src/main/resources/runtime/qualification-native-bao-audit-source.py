"""Fixed owner-side OpenBao 2.7.2 audit reader. No raw rows on stdout or stderr."""
import datetime
import json
import os
import re
import stat
import sys

UUID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
PATHS = {('auth/keykeeper-oidc/oidc/callback', 'read'), ('auth/keykeeper-jwt/login', 'update')}
WINDOW = 8 * 1024 * 1024


def need(ok):
    if not ok:
        raise ValueError('audit source refused')


def strict(raw):
    def pairs(items):
        obj = dict(items)
        need(len(obj) == len(items))
        return obj
    return json.loads(raw, object_pairs_hook=pairs)


def read_window(directory, uid):
    need(os.path.isabs(directory) and os.path.normpath(directory) == directory)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open('/', flags)
    try:
        for part in directory.split('/')[1:]:
            child = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open('audit.log', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            s = os.fstat(stream.fileno())
            need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600 and s.st_uid == uid and s.st_nlink == 1)
            offset = max(0, s.st_size - WINDOW)
            stream.seek(offset)
            data = stream.read(s.st_size - offset)
            current = os.stat('audit.log', dir_fd=parent, follow_symlinks=False)
            need(len(data) == s.st_size - offset and (current.st_dev, current.st_ino) == (s.st_dev, s.st_ino) and
                 current.st_size >= s.st_size and current.st_mode == s.st_mode and current.st_nlink == 1)
    finally:
        os.close(parent)
    if offset:
        data = data.partition(b'\n')[2]  # drop a potentially partial first row
    return data.rsplit(b'\n', 1)[0] if b'\n' in data else b''


def select(data, query):
    need(set(query) == {'notBeforeMillis', 'requests'} and type(query['notBeforeMillis']) is int and
         query['notBeforeMillis'] > 0)
    expected = query['requests']
    need(isinstance(expected, dict) and len(expected) == 3)
    need(sum(scope[2] is None for scope in expected.values()) == 1)
    for request_id, scope in expected.items():
        path, operation, actor = scope
        need(re.fullmatch(UUID, request_id) and
             ((path, operation) in PATHS and re.fullmatch(UUID, actor) or
              operation == 'read' and actor is None and re.fullmatch('identity/group/id/' + UUID, path)))
    seen = {key: set() for key in expected}
    selected = []
    for line in data.split(b'\n'):
        if not line:
            continue
        need(len(line) <= 1024 * 1024)
        row = strict(line)
        request = row.get('request', {})
        request_id = request.get('id')
        if request_id not in expected:
            continue
        path, operation, actor = expected[request_id]
        kind = row['type']
        observed = datetime.datetime.fromisoformat(row['time'])
        need(observed.utcoffset() == datetime.timedelta(0) and observed.timestamp() * 1000 >= query['notBeforeMillis'] and
             not row.get('error') and request['path'] == path and request['operation'] == operation and
             request['namespace']['id'] == 'root' and request['namespace'].get('path', '') == '' and
             (kind == 'request' and not seen[request_id] or kind == 'response' and seen[request_id] == {'request'}))
        projected = {'type': kind, 'request': {'id': request_id, 'path': path, 'operation': operation}}
        if kind == 'response' and actor is not None:
            # The issuing auth is nested. Top-level auth is the *request* actor.
            need(row['response']['auth']['entity_id'] == actor)
            projected['response'] = {'auth': {'entity_id': actor}}
        seen[request_id].add(kind)
        selected.append(projected)
    need(all(kinds == {'request', 'response'} for kinds in seen.values()))
    return selected


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(8193)
        need(0 < len(raw) <= 8192)
        rows = select(read_window(sys.argv[1], int(sys.argv[2])), strict(raw))
        for row in rows:
            print(json.dumps(row, separators=(',', ':')))
    except Exception:
        sys.exit(1)  # never print parser errors, inputs, or native values
