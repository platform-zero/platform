"""Strict reader of the owner-pinned portable-site.json wire. No ambient site selection."""
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from types import MappingProxyType
from urllib.parse import urlsplit

_FIELDS = frozenset(('schemaVersion', 'siteId', 'generation', 'candidateSha256', 'controllerSha256',
                    'suiteSha256', 'sitePolicySha256', 'privateDomain', 'issuer', 'hosts',
                    'controlSocket', 'evidenceRoot'))
_HASH = re.compile(r'[0-9a-f]{64}')
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
_GENERATION = re.compile(r'q-[0-9a-f]{12}')


def _need(value, message):
    if not value:
        raise ValueError(message)


def _pairs(items):
    result = {}
    for key, value in items:
        _need(key not in result, 'Duplicate portable site key')
        result[key] = value
    return result


def _absolute(text):
    _need(type(text) is str and '\0' not in text, 'Portable path must be a string')
    path = Path(text)
    _need(path.is_absolute() and path.name and str(path) == text and '..' not in path.parts and
          not text.startswith('//'), 'Noncanonical portable site path')
    return path


def _private_directory(path):
    before = path.lstat()
    _need(path.resolve(strict=True) == path and stat.S_ISDIR(before.st_mode) and before.st_uid == os.getuid()
          and stat.S_IMODE(before.st_mode) == 0o700, 'Unsafe portable site directory')


def _identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid, info.st_size, info.st_mtime_ns


def _read(file, digest):
    _need(isinstance(digest, str) and _HASH.fullmatch(digest), 'Missing portable site pin')
    path = _absolute(file)
    _private_directory(path.parent)
    before = path.lstat()
    _need(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
          before.st_uid == os.getuid() and stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= 65536,
          'Unsafe portable site input')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        _need(_identity(os.fstat(stream.fileno())) == _identity(before), 'Changed portable site input')
        data = stream.read(65537)
        _need(_identity(os.fstat(stream.fileno())) == _identity(before) == _identity(path.lstat()) and
              len(data) == before.st_size and sha256(data).hexdigest() == digest, 'Changed portable site projection')
    return json.loads(data.decode('utf-8'), object_pairs_hook=_pairs)


def _dns(name):
    return type(name) is str and 0 < len(name) <= 253 and all(_LABEL.fullmatch(x) for x in name.split('.'))


@dataclass(frozen=True)
class Site:
    site_id: str
    generation: str
    candidate_sha256: str
    controller_sha256: str
    suite_sha256: str
    site_policy_sha256: str
    domain: str
    issuer: str
    hosts: MappingProxyType
    control_socket: Path
    evidence_root: Path

    def require_binding(self, site_id, generation, candidate_sha256, controller_sha256, suite_sha256):
        _need((self.site_id, self.generation, self.candidate_sha256, self.controller_sha256, self.suite_sha256) ==
              (site_id, generation, candidate_sha256, controller_sha256, suite_sha256), 'Foreign portable site binding')
        return self

    def host(self, role):
        _need(role in self.hosts, 'Unselected graph route role')
        return self.hosts[role]

    def route(self, url, role=None):
        parts = urlsplit(url)
        expected = self.hosts.values() if role is None else (self.host(role),)
        _need(type(url) is str and url == parts.geturl() and url.startswith('https://') and
              parts.netloc == parts.hostname and parts.hostname in expected and
              '?' not in url and '#' not in url and not any(ord(x) < 32 for x in url),
              'Noncanonical or unselected private HTTPS route')
        return parts


def read_site(file, digest, *, check_host_paths=True):
    obj = _read(file, digest)
    _need(type(obj) is dict and set(obj) == _FIELDS and type(obj['schemaVersion']) is int and obj['schemaVersion'] == 1 and
          all(type(obj[key]) is str for key in _FIELDS - {'schemaVersion', 'hosts'}), 'Unexpected portable site projection fields')
    _need(re.fullmatch(r'[a-z][a-z0-9-]{0,11}(?<!-)', obj['siteId']) and _GENERATION.fullmatch(obj['generation']) and
          all(_HASH.fullmatch(obj[key]) for key in ('candidateSha256', 'controllerSha256', 'suiteSha256', 'sitePolicySha256')),
          'Malformed portable site identity')
    domain, hosts = obj['privateDomain'], obj['hosts']
    _need(_dns(domain) and '.' in domain and not domain.rsplit('.', 1)[-1].isdigit() and type(hosts) is dict and
          0 < len(hosts) <= 128 and all(_dns(k) and _dns(v) and v == (domain if k == 'apex' else k + '.' + domain)
                                       for k, v in hosts.items()) and
          hosts.get('auth') == 'auth.' + domain and obj['issuer'] == 'https://auth.' + domain + '/realms/p0v3',
          'Foreign issuer or private graph hosts')
    socket, evidence = _absolute(obj['controlSocket']), _absolute(obj['evidenceRoot'])
    _need(len(os.fsencode(socket)) <= 107, 'Portable Unix socket path exceeds 107 UTF-8 bytes')
    if check_host_paths:
        _private_directory(socket.parent)
        _private_directory(evidence)
    return Site(obj['siteId'], obj['generation'], obj['candidateSha256'], obj['controllerSha256'], obj['suiteSha256'],
                obj['sitePolicySha256'], domain, obj['issuer'], MappingProxyType(hosts), socket, evidence)


def bound_site(invocation, artifact_directory, *, stopped_install=False):
    binding = invocation['binding']
    if 'portableSite' not in binding:
        return None  # historical invocation wire only
    selected = binding['portableSite']
    _need(type(selected) is dict and set(selected) == {'pin', 'siteId', 'candidateSha256', 'controllerSha256', 'suiteSha256'} and
          type(selected['pin']) is dict and set(selected['pin']) == {'path', 'sha256'}, 'Unbound portable site')
    pin = selected['pin']
    # QClient mounts the case at /case. The owner materializes the identical protected
    # bytes at one fixed path; a caller cannot change the path under that mount.
    case = _absolute(artifact_directory)
    original = _absolute(pin['path'])
    file = str(case / 'owner-proofs' / 'portable-site.json') if case == Path('/case') else str(original)
    _need(not stopped_install or (case != Path('/case') and binding['phase'] == 'INSTALL'),
          'Only an original host INSTALL can use retained site proof without a runtime directory')
    permitted = read_site(file, pin['sha256'], check_host_paths=(case != Path('/case') and not stopped_install))
    if stopped_install:
        _private_directory(permitted.evidence_root)
    permitted.require_binding(selected['siteId'], binding['generationId'], selected['candidateSha256'],
                              selected['controllerSha256'], selected['suiteSha256'])
    _need(permitted.site_policy_sha256 == binding['candidate']['sitePolicySha256'], 'Foreign portable site policy')
    return permitted


def request_site(request):
    return bound_site(request['invocation'], request['artifactDirectory'])


def selected_host(request, role, historical):
    site = request_site(request)
    return historical if site is None else site.host(role)


def selected_issuer(request, historical):
    site = request_site(request)
    return historical if site is None else site.issuer


def selected_url(request, role, historical):
    site = request_site(request)
    if site is None:
        return historical
    path = urlsplit(historical).path
    value = 'https://' + site.host(role) + path
    site.route(value, role)
    return value
