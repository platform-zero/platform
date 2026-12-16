#!/usr/bin/env python3
"""Local protocol/negative regression tests. These transcripts are not witness evidence."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import mock_open, patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('observability_evidence', HERE / 'qualify-observability-evidence.py')
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)

AT = '1780000100'
START = '1780000000.125'
STAMP = '1780000094.875'
OLD_BOOT = 'a' * 32
NEW_BOOT = 'b' * 32
RESTORE_BOOT = 'c' * 32
IMAGE = '876ae6bcb0d6c9190d799e82c996fbe5faecdaaa0ec84f5e7dd272c0542ea63c'
SELECTOR = 'process_start_time_seconds{instance="prometheus:9090",job="prometheus"}'
METRIC = {'__name__': 'process_start_time_seconds', 'instance': 'prometheus:9090', 'job': 'prometheus'}
ISSUER = ('https://auth.p0.home.arpa/realms/p0v3/protocol/openid-connect/auth?'
          'client_id=p0v3-edge&code_challenge=' + 'x'*43 + '&code_challenge_method=S256'
          '&redirect_uri=https%3A%2F%2Fkeycloak-auth.p0.home.arpa%2Foauth2%2Fcallback'
          '&response_type=code&scope=openid+profile+email&state=REDACTED%3A%2Fapi%2Fv1%2Fquery%3Fquery%3Dprocess_start_time_seconds')
DATE = 'Date: Fri, 29 May 2026 00:01:40 GMT\r\n'


def oracle(boot):
    sha = hashlib.sha256(('\n'.join(('p0-prometheus-self-scrape-v1', IMAGE, SELECTOR, AT, boot, START, STAMP)) + '\n').encode())
    return f'{AT}-{boot}-{sha.hexdigest()}'


def row(phase, boot, held=None):
    return f'P0-OBSERVABILITY prometheus-historical-samples partial {phase} {held or oracle(OLD_BOOT)} {boot}'


def payload(kind, result):
    return json.dumps({'status': 'success', 'data': {'resultType': kind, 'result': result}}, separators=(',', ':'))


def vector(at=AT, value=START, labels=METRIC):
    return payload('vector', [{'metric': labels, 'value': [int(at), value]}])


def scalar(at=AT, value=STAMP):
    return payload('scalar', [int(at), value])


def http(status, body='', headers=''):
    return f'HTTP/1.0 {status} Fixture\r\n{headers}Content-Length: {len(body)}\r\n\r\n{body}'


# Source-shaped, synthetic redacted wire data, not captures. Keep these bodies
# literal (independent of the generic fixture generator and Bash parser).
NATIVE_VECTOR = ('HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nVary: Origin\r\n' + DATE +
                 'Content-Length: 201\r\nConnection: close\r\n\r\n'
                 '{"status":"success","data":{"resultType":"vector","result":[{"metric":'
                 '{"__name__":"process_start_time_seconds","instance":"prometheus:9090","job":"prometheus"},'
                 '"value":[1780000100,"1780000000.125"]}]}}')
NATIVE_SCALAR = ('HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n' + DATE + 'Connection: close\r\n\r\n'
                 '{"status":"success","data":{"resultType":"scalar","result":[1780000100,"1780000094.875"]}}')
NATIVE_EMPTY = ('HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 63\r\n\r\n'
                '{"status":"success","data":{"resultType":"vector","result":[]}}')
REDIRECT_BODY = f'<a href="{ISSUER.replace("&", "&amp;")}">Found</a>.\n\n'
EDGE_REDIRECT = ('HTTP/1.0 302 Found\r\nServer: Caddy\r\nContent-Type: text/html; charset=utf-8\r\n'
                 'Cache-Control: no-cache, no-store, must-revalidate\r\n'
                 'Set-Cookie: _oauth2_proxy_csrf=REDACTED; Path=/; Secure; HttpOnly\r\n'
                 f'Location: {ISSUER}\r\n' + DATE + f'Content-Length: {len(REDIRECT_BODY)}\r\n\r\n{REDIRECT_BODY}')
EDGE_MISS = 'HTTP/1.0 404 Not Found\r\nServer: Caddy\r\n' + DATE + 'Content-Length: 0\r\n\r\n'


class GuestProjection(unittest.TestCase):
    def shell(self, code, *args):
        return subprocess.run(['/bin/bash', '-c', 'set -euo pipefail; source "$1"; shift; ' + code,
                               'test-only', str(HERE / 'qualify-observability.sh'), *args],
                              check=False, text=True, capture_output=True, timeout=5)

    def probe(self, phase='restored', held=None, **changes):
        held = oracle(OLD_BOOT) if held is None else held
        values = dict(current=http(200, vector()), timestamp=http(200, scalar()),
                      empty=http(200, payload('vector', [])), anonymous=http(302, headers=f'Location: {ISSUER}\r\n'),
                      wrong=http(404), retry='no')
        values.update(changes)
        return self.shell(r'''
            phase=$1; held=$2; expected_at=$3; mock_vector=$4; mock_stamp=$5; mock_empty=$6; mock_anon=$7; mock_wrong=$8
            retry=$9; calls=0
            current_boot=${10}
            guest_boot() { printf '%s\n' "$current_boot"; }
            date() { printf '%s\n' "$expected_at"; }
            sleep() { ((calls+=1)); }
            endpoint() {
                case "$1:$2" in
                    prometheus:prometheus-web) printf '%s\n' 'prom 10.1.2.3';;
                    caddy:identity-web) printf '%s\n' 'caddy 10.1.2.4';;
                    *) return 9;;
                esac
            }
            native_http() {
                case "$1" in
                    "$query$encoded&time=$expected_at")
                        if [[ $retry == yes && $calls == 0 ]]; then printf '%s' "$mock_empty"
                        elif [[ $retry != yes || $calls == 1 ]]; then printf '%s' "$mock_vector"
                        else return 9; fi;;
                    "${query}scalar%28timestamp%28$encoded%29%29&time=$expected_at") printf '%s' "$mock_stamp";;
                    "$query$encoded&time=1") printf '%s' "$mock_empty";;
                    *) return 9;;
                esac
            }
            edge_http() {
                [[ $1 == "$query$encoded&time=$expected_at" ]] || return 9
                case $2 in
                    prometheus.p0.home.arpa) printf '%s' "$mock_anon";;
                    metrics.p0.home.arpa) printf '%s' "$mock_wrong";;
                    *) return 9;;
                esac
            }
            if [[ $phase == fresh ]]; then qualify "$phase"; else qualify "$phase" "$held"; fi
        ''', phase, held, AT, *values.values(), NEW_BOOT)

    def refused(self, **kwargs):
        result = self.probe(**kwargs)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((result.stdout, result.stderr), ('', ''))

    def test_projection_compares_both_native_fields_at_same_instant(self):
        boot = NEW_BOOT
        for phase in ('fresh', 'reboot', 'restored'):
            with self.subTest(phase=phase):
                result = self.probe(phase)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), row(phase, boot, oracle(boot if phase == 'fresh' else OLD_BOOT)))
                self.assertNotIn(START, result.stdout)
                self.assertNotIn(STAMP, result.stdout)
                self.assertEqual(result.stderr, '')

    def test_source_shaped_redacted_transcripts_and_fresh_only_empty_retry(self):
        self.assertEqual(NATIVE_VECTOR.partition('\r\n\r\n')[2], vector())
        real = dict(current=NATIVE_VECTOR, timestamp=NATIVE_SCALAR, empty=NATIVE_EMPTY,
                    anonymous=EDGE_REDIRECT, wrong=EDGE_MISS)
        boot = NEW_BOOT
        for phase, retry in (('fresh', 'yes'), ('reboot', 'no'), ('restored', 'no')):
            with self.subTest(phase=phase):
                result = self.probe(phase, retry=retry, **real)
                wanted = row(phase, boot, oracle(boot if phase == 'fresh' else OLD_BOOT))
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, wanted+'\n', ''))
        self.refused(phase='reboot', retry='yes', **real)
        self.refused(phase='restored', retry='yes', **real)

    def test_refuses_changed_or_missing_source_result(self):
        for changes in (
            dict(held=''), dict(held=oracle(NEW_BOOT)[:-1] + ('0' if oracle(NEW_BOOT)[-1] != '0' else '1')),
            dict(current=http(200, payload('vector', []))), dict(current=http(200, vector(labels={**METRIC, 'job': 'foreign'}))),
            dict(current=http(200, vector(value='1780000001'))), dict(timestamp=http(200, scalar(value='1780000095'))),
            dict(timestamp=http(200, scalar(at='1780000101'))), dict(timestamp=http(200, scalar(value='1780000101'))),
            dict(timestamp=http(200, scalar(value='NaN'))), dict(timestamp=http(200, scalar(value='1780000010'))),
            dict(current=http(200, payload('vector', json.loads(vector())['data']['result'] * 2))),
            dict(current=http(200, vector()[:-1])), dict(current=http(500, vector())),
            dict(empty=http(200, vector())), dict(empty=http(404)),
        ):
            with self.subTest(changes=changes):
                self.refused(**changes)
        self.refused(held=oracle(NEW_BOOT))

    def test_refuses_wrong_origin_and_authorization_bypass_or_uncertainty(self):
        for changes in (
            dict(anonymous=http(200, vector())), dict(wrong=http(200, vector())),
            dict(anonymous=http(403, vector())), dict(wrong=http(404, vector())),
            dict(anonymous=http(503)), dict(anonymous=''), dict(wrong=http(403)),
            dict(wrong=http(302, headers=f'Location: {ISSUER}\r\n')),
            dict(anonymous=http(302, headers=f'Location: {ISSUER.replace("auth.p0", "wrong.p0")}\r\n')),
            dict(anonymous=http(302, headers=f'Location: {ISSUER.replace("p0v3-edge", "foreign")}\r\n')),
            dict(anonymous=http(302, headers=f'Location: {ISSUER}\r\nLocation: {ISSUER}\r\n')),
            dict(anonymous=http(302, headers=f'Location: {ISSUER}&client_id=foreign\r\n')),
            dict(anonymous=http(302, headers=f'Location: {ISSUER}&client%5Fid=foreign\r\n')),
            dict(anonymous=http(302, REDIRECT_BODY + vector(), headers=f'Location: {ISSUER}\r\n')),
            dict(anonymous=http(403, headers='Content-Encoding: gzip\r\n')),
        ):
            with self.subTest(changes=changes):
                self.refused(**changes)

    def test_endpoint_is_bound_to_running_local_candidate_and_exact_network(self):
        for line, accepted in (
            (f'true sha256:{IMAGE} 87 10.89.2.4', True),
            (f'true {IMAGE} 87 10.89.2.4', True),
            (f'false {IMAGE} 87 10.89.2.4', False),
            (f'true {IMAGE} 0 10.89.2.4', False),
            (f'true {IMAGE} 87 10.89.2.999', False),
            (f'true {IMAGE} 87 192.0.2.4', False),
            (f'true {"f" * 64} 87 10.89.2.4', False),
        ):
            with self.subTest(line=line):
                result = self.shell(r'''
                    inspect_line=$1
                    timeout() {
                        [[ $1:$2:$3:$4 == --foreground:-k:1:5 ]] || return 9
                        shift 4; "$@"
                    }
                    podman() {
                        [[ $# == 7 && $1:$2:$3:$4:$5:$7 == --remote=false:inspect:--type:container:--format:p0v3-vm-prometheus &&
                           $6 == *'"p0v3-vm-net-prometheus-web"'* ]] || return 9
                        printf '%s\n' "$inspect_line"
                    }
                    endpoint prometheus prometheus-web
                ''', line)
                self.assertEqual(result.returncode == 0, accepted)
                self.assertEqual(result.stdout, line + '\n' if accepted else '')

    def test_native_uses_only_selected_ip_and_get_without_following(self):
        result = self.shell(r'''
            prom_ip=10.89.2.4
            timeout() {
                [[ $# == 10 && $1:$2:$3:$4:$5:$6 == --foreground:-k:1:5:/bin/bash:-c &&
                   $7 == *'/dev/tcp/$1/9090'* && $7 == *'GET %s HTTP/1.0\r\nHost: prometheus:9090\r\nConnection: close'* &&
                   $7 == *'head -c 8193'* && $8:$9:${10} == 'probe:10.89.2.4:/api/v1/query?time=1' ]]
            }
            native_http '/api/v1/query?time=1'
        ''')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))

    def test_edge_keeps_verified_sni_when_request_host_is_wrong(self):
        result = self.shell(r'''
            edge_ip=10.89.2.4
            timeout() {
                [[ $1:$2:$3:$4 == --foreground:-k:1:7 ]] || return 9
                shift 4; "$@"
            }
            openssl() {
                [[ $* == "s_client -quiet -ignore_unexpected_eof -connect 10.89.2.4:443 -servername prometheus.p0.home.arpa -verify_hostname prometheus.p0.home.arpa -verify_return_error -CAfile $ca -no-CApath -no-CAstore" ]] || return 9
                IFS= read -r method && IFS= read -r target && IFS= read -r conn && IFS= read -r end || return 9
                [[ $method == $'GET /api/v1/query?time=1 HTTP/1.0\r' &&
                   $target == $'Host: metrics.p0.home.arpa\r' && $conn == $'Connection: close\r' && $end == $'\r' ]]
            }
            edge_http '/api/v1/query?time=1' metrics.p0.home.arpa
        ''')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))

    def test_bounded_http_framing(self):
        for response in (
            b'HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nx',
            b'HTTP/1.0 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx',
            b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n',
            b'HTTP/1.0 200 OK\r\n\r\nx\x00', b'HTTP/1.0 200 OK\r\n\r\n' + b'x' * 8193,
        ):
            result = self.shell(r'''printf '%b' "$1" | parse_native''', response.decode().replace('\x00', r'\0'))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, '')


class HostEvidence(unittest.TestCase):
    def test_exact_projection_and_custody(self):
        fresh = evidence.readback([row('fresh', OLD_BOOT)], 'fresh')
        reboot = evidence.readback([row('reboot', NEW_BOOT)], 'reboot', fresh=fresh)
        restored = evidence.readback([row('restored', RESTORE_BOOT)], 'restored', fresh=fresh, reboot=reboot)
        self.assertEqual(fresh.oracle, restored.oracle)
        self.assertEqual(evidence.project(row('fresh', OLD_BOOT)), row('fresh', OLD_BOOT))
        for text in ('raw app output', row('fresh', OLD_BOOT) + ' raw body', row('fresh', OLD_BOOT).replace('partial', 'pass')):
            self.assertIsNone(evidence.project(text))

    def test_refuses_absent_foreign_duplicate_and_replacement_results(self):
        fresh = evidence.readback([row('fresh', OLD_BOOT)], 'fresh')
        reboot = evidence.readback([row('reboot', NEW_BOOT)], 'reboot', fresh=fresh)
        for rows, phase, custody in (
            ([], 'fresh', {}), ([row('fresh', OLD_BOOT)] * 2, 'fresh', {}),
            ([row('fresh', NEW_BOOT)], 'fresh', {}),
            ([row('fresh', OLD_BOOT)], 'reboot', {'fresh': fresh}),
            ([row('reboot', OLD_BOOT)], 'reboot', {'fresh': fresh}),
            ([row('reboot', NEW_BOOT)], 'reboot', {}),
            ([row('reboot', NEW_BOOT, oracle(NEW_BOOT))], 'reboot', {'fresh': fresh}),
            ([row('restored', NEW_BOOT)], 'restored', {'fresh': fresh, 'reboot': reboot}),
            ([row('restored', RESTORE_BOOT)], 'restored', {'fresh': fresh}),
        ):
            with self.subTest(phase=phase, rows=rows), self.assertRaises(ValueError):
                evidence.readback(rows, phase, **custody)


class CommissionIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.object(sys, 'path', [str(HERE.parent), *sys.path]):
            module = importlib.util.spec_from_file_location('commission_host', HERE.parent / 'test-commission-ovmf.py')
            cls.host = importlib.util.module_from_spec(module)
            module.loader.exec_module(cls.host)

    def test_cli_rejects_incomplete_or_wrong_lifecycle_before_io(self):
        cmd = [sys.executable, '-EB', str(HERE.parent / 'test-commission-ovmf.py'), '/fixture/image', '/fixture/new',
               '--prometheus-history']
        for flags in ([], ['--reboot'], ['--cold-restore'], ['--reboot', '--cold-restore', '--expect-units', '134'],
                      ['--reboot', '--cold-restore', '--report-only'], ['--reboot', '--cold-restore', '--without-commission']):
            result = subprocess.run(cmd + flags, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertIn('requires a new full commissioning with --reboot and --cold-restore', result.stderr)

    def test_guest_gate_and_credential_command_contract(self):
        shell = r'''
source "$1"; phase=$2; history=$3; expected=$4; require_policy=$5; auth_ok=$6
native_complete=$7; initializers_ok=$8; rss_ok=$9; CREDENTIALS_DIRECTORY=${10}; fixture=${11}
env() {
    [[ $1:$2:$3:$4:$5:$6:$7:$8 == "-i:PATH=/usr/sbin:/usr/bin:/sbin:/bin:timeout:-k:2:105:/bin/bash:$CREDENTIALS_DIRECTORY/p0-observability" ]] || return 1
    case $phase in
        commissioned) [[ $# == 9 && $9 == fresh ]] || return 1;;
        reboot|restored) [[ $# == 10 && $9 == "$phase" && ${10} == "$fixture" ]] || return 1;;
        *) return 1;;
    esac
    printf 'SECRET-STDERR\n' >&2
    printf 'P0-OBSERVABILITY prometheus-historical-samples partial %s %s %s\n' "$9" "$fixture" aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
}
finish_ready
'''
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp)
            (fixture / 'p0-observability').write_text('# inert fixture\n')
            held = fixture / 'p0-observability-held'
            for phase, state, expect_helper, suffix in (
                ('commissioned', (), True, 'ready native-systemd'),
                ('reboot', (), True, 'ready native-systemd'),
                ('restored', (), True, 'ready native-systemd'),
                ('report', (), False, 'rejected prometheus-history-failed'),
                ('unclaimed', (), False, 'rejected prometheus-history-failed'),
                ('standalone', (), False, 'rejected prometheus-history-failed'),
                ('commissioned', (0, ''), False, 'ready native-systemd'),
                ('commissioned', (1, '118'), True, 'ready native-systemd'),
                ('reboot', (1, '118'), True, 'ready native-systemd'),
                ('restored', (1, '118'), True, 'ready native-systemd'),
                ('commissioned', (1, '119'), False, 'rejected prometheus-history-failed'),
                ('commissioned', (1, '134'), False, 'rejected prometheus-history-failed'),
                ('commissioned', (2, 'no'), False, 'rejected prometheus-history-failed'),
                ('commissioned', (3, 'no'), False, 'rejected native-check-failed'),
                ('commissioned', (4, 'no'), False, 'rejected prometheus-history-failed'),
                ('restored', (5, 'no'), False, 'rejected prometheus-history-failed'),
                ('commissioned', (6, 'no'), False, 'rejected prometheus-history-failed'),
            ):
                with self.subTest(phase=phase, state=state):
                    bits = ['prometheus-history', '135', *(['yes'] * 5)]
                    if state:
                        bits[state[0]] = state[1]
                    if phase in ('reboot', 'restored'):
                        held.write_text(oracle(OLD_BOOT) + '\n')
                    else:
                        held.unlink(missing_ok=True)
                    result = subprocess.run(['/bin/bash', '-c', shell, 'fixture', str(self.host.OBSERVER),
                                             phase, *bits, tmp, oracle(OLD_BOOT)], capture_output=True, text=True, timeout=5)
                    expected = [row('fresh' if phase == 'commissioned' else phase, OLD_BOOT)] if expect_helper else []
                    self.assertEqual((result.returncode, result.stdout.splitlines(), result.stderr),
                                     (0, expected + [f'P0-COMMISSION final {phase} {suffix}'], ''))

    def test_run_requires_independent_cold_checks_before_and_after_history(self):
        host = self.host
        root, run = Path('/synthetic/root'), Path('/synthetic/run')
        source, restored = run / 'site.raw', run / 'restored.raw'
        fresh, reboot = object(), object()
        meta = SimpleNamespace(st_dev=1, st_ino=2, st_size=3, st_mtime_ns=4, st_ctime_ns=5, st_nlink=1)
        args = SimpleNamespace(cold_restore=True, report_only=False, without_commission=False, reboot=True,
                               expect_units=135, prometheus_history=True)

        def exercise(scenario):
            events = []

            def call(cmd, **kwargs):
                if cmd[0] == 'qemu-img':
                    return '{"format-specific":{"data":{}}}'
                if cmd[0] == '/usr/sbin/blkid':
                    return '00000000-0000-0000-0000-000000000000\n'
                if cmd[0] == 'age-keygen':
                    return 'synthetic-public-recipient\n'
                if cmd[0] == '/usr/sbin/e2fsck':
                    events.append(('fsck', cmd[-1]))
                if Path(cmd[0]).name == 'cold-site.py':
                    events.append((cmd[1], kwargs.get('failure')))

            def digest(path):
                events.append(('digest', path))
                if path == restored and scenario == 'changed-restore':
                    return 'wrong'
                if path == source and scenario == 'changed-source' and events.count(('digest', path)) == 2:
                    return 'wrong'
                return 'root' if path == root else 'cold-site'

            def observe(_args, image, output, disk, _uuid, phase, policy=None, **custody):
                events.append(('observe', phase))
                self.assertEqual((image, output, disk), (root, run, restored if phase == 'restored' else source))
                self.assertEqual(policy, b'public fixture' if phase == 'commissioned' else None)
                if phase == 'unclaimed':
                    return 'unclaimed', None
                if phase == 'commissioned':
                    return 'ready', fresh
                if phase == 'reboot':
                    self.assertEqual(custody, {'fresh': fresh})
                    return 'ready', reboot
                self.assertEqual(custody, {'fresh': fresh, 'reboot': reboot})
                return 'ready', object()

            with (patch.object(host, 'call', side_effect=call), patch.object(host, 'digest', side_effect=digest),
                  patch.object(host, 'observe', side_effect=observe), patch.object(Path, 'open', mock_open()),
                  patch.object(Path, 'write_text'), patch.object(Path, 'stat', return_value=meta),
                  patch.object(Path, 'samefile', return_value=scenario == 'aliased'),
                  patch.object(Path, 'exists', return_value=scenario == 'wrong-identity-published'),
                  patch('builtins.print') as printed):
                if scenario == 'ok':
                    host.run_checks(args, root, run, b'public fixture')
                    self.assertTrue(printed.call_args.args[0].startswith('PARTIAL: '))
                else:
                    with self.assertRaises(RuntimeError):
                        host.run_checks(args, root, run, b'public fixture')
                    printed.assert_not_called()
            return events

        self.assertEqual(exercise('ok'), [('digest', root), ('observe', 'unclaimed'), ('observe', 'commissioned'),
                         ('observe', 'reboot'), ('fsck', source), ('digest', source), ('backup', None),
                         ('restore', 'age failed'), ('restore', None), ('restore', 'output already exists'),
                         ('digest', restored), ('observe', 'restored'), ('fsck', restored), ('digest', source), ('digest', root)])
        for scenario in ('aliased', 'wrong-identity-published', 'changed-restore'):
            self.assertNotIn(('observe', 'restored'), exercise(scenario))
        self.assertIn(('observe', 'restored'), exercise('changed-source'))

    def test_host_phase_routing_allowances_and_readiness_refusals(self):
        host = self.host
        uuid = '00000000-0000-0000-0000-000000000000'
        args = SimpleNamespace(seconds=100, expect_units=135, without_commission=False, prometheus_history=True,
                               memory_mib=512, cpus=1, shutdown_seconds=17)
        stage_names = {'commissioned': 'fresh', 'reboot': 'reboot', 'restored': 'restored'}
        scenario = 'ok'

        def fake_boot(out, root, disk, name, marker, phase, **kwargs):
            stage = stage_names.get(phase) if args.prometheus_history else None
            self.assertEqual(kwargs['observer_seconds'], 190 + (110 if stage else 0))
            self.assertEqual(kwargs['boot_seconds'], 220 + (110 if stage else 0))
            self.assertEqual(kwargs['shutdown_seconds'], 17)
            self.assertEqual(kwargs['observer_args'], (100, 135, 'yes') + (('prometheus-history',) if stage else ()))
            credentials = kwargs['public_credentials']
            imports = kwargs['import_credentials']
            self.assertEqual(host.HISTORY_SCRIPT in credentials, bool(stage))
            self.assertEqual(host.HISTORY_SCRIPT in imports, bool(stage))
            recovery = stage in ('reboot', 'restored')
            self.assertEqual(host.HISTORY_HELD in imports, recovery)
            self.assertEqual(credentials.get(host.HISTORY_HELD), (oracle(OLD_BOOT)+'\n').encode() if recovery else None)
            self.assertEqual(host.CREDENTIAL in credentials, phase == 'commissioned')
            encoded = host.diagnostics(phase, host.OBSERVER, kwargs['observer_seconds'], independent=True,
                                       public_credentials=credentials, import_credentials=imports,
                                       observer_args=kwargs['observer_args'])
            decoded = dict((item.split(':', 1)[1].split('=', 1)[0], base64.b64decode(item.split('=', 3)[-1]))
                           for item in encoded[1::2])
            unit = decoded['systemd.extra-unit.p0-cold-observe.service']
            self.assertTrue(all(f'ImportCredential={key}\n'.encode() in unit for key in imports))
            self.assertEqual({key: decoded[key] for key in credentials}, credentials)
            self.assertNotIn(oracle(OLD_BOOT).encode(), unit)
            self.assertEqual(disk, Path('/synthetic/independent' if phase == 'restored' else '/synthetic/source'))
            boot_id = {'fresh': OLD_BOOT, 'reboot': NEW_BOOT, 'restored': RESTORE_BOOT}.get(stage, OLD_BOOT)
            outcome = ('unclaimed site-is-unclaimed' if phase == 'unclaimed' else
                       'rejected prometheus-history-failed' if scenario == 'failed' else 'ready native-systemd')
            final = marker + outcome
            lines = [host.MARK + 'mount ok ' + uuid, host.MARK + 'selected 135 1 0']
            classes = ['completed' if phase == 'commissioned' or scenario == 'replay' else 'prior-completion'] + ['ready'] * 134
            lines += [f'{host.MARK}unit p0v3-vm-u{i}.service {state} loaded active running success 1 0 - -'
                      for i, state in enumerate(classes)]
            if scenario == 'duplicate-unit':
                lines.append(lines[-1])
            lines += [f'{host.MARK}unit {unit}.service {state} loaded active running success 1 0 - -'
                      for unit, state in [('p0-site-prepare', 'failed' if phase == 'unclaimed' else 'ready'), ('p0-appliance', 'ready')]]
            lines += [host.MARK + 'check ' + check for check in ('units ready', 'kopia manual', 'commissioning ok')]
            lines += [host.MARK + 'custody rss native-disabled']
            lines += [host.MARK + 'native ' + kind + ' verified' for kind in ('owner-db', 'issuer-https', 'anonymous-denial',
                      'bookstack-grant', 'qbittorrent-session', 'erp-serving-cutover', 'portal-login-redirect')]
            if scenario != 'missing-valkey':
                lines.append(host.MARK + 'native valkey-acl verified')
            if scenario == 'conflicting-valkey':
                lines.append(host.MARK + 'native valkey-acl failed')
            observation = row(stage or 'fresh', boot_id)
            if scenario == 'replacement':
                observation = row(stage, boot_id, oracle(NEW_BOOT))
            if scenario == 'out-of-order':
                lines.append(final)
            if scenario != 'missing':
                lines.append('[ 10.1] p0-cold-observer[1]: ' + observation)
            if scenario == 'duplicate-row':
                lines.append(observation)
            if scenario == 'malformed-row':
                lines.append(observation + ' DO-NOT-LOG')
            if scenario != 'out-of-order':
                lines.append(final)
            if scenario == 'duplicate-final':
                lines.append(final)
            projected = list(filter(None, map(kwargs['serial_project'], lines)))
            self.assertNotIn('DO-NOT-LOG', '\n'.join(projected))
            if not stage:
                self.assertFalse(any(s.startswith(evidence.PREFIX) for s in projected))
            (out / f'{phase}.serial.log').write_text('\n'.join(projected) + '\n')
            return final

        with tempfile.TemporaryDirectory() as tmp, patch.object(host, 'boot', side_effect=fake_boot) as boot:
            def see(phase, **custody):
                disk = Path('/synthetic/independent' if phase == 'restored' else '/synthetic/source')
                policy = b'public fixture' if phase == 'commissioned' else None
                return host.observe(args, Path('/synthetic/root'), Path(tmp), disk, uuid, phase, policy, **custody)

            self.assertEqual(see('unclaimed'), ('unclaimed', None))
            self.assertEqual(see('report'), ('ready', None))
            with self.assertRaisesRegex(RuntimeError, 'host-held'):
                see('reboot')
            self.assertEqual(boot.call_count, 2)
            _, fresh = see('commissioned')
            _, reboot = see('reboot', fresh=fresh)
            _, restored = see('restored', fresh=fresh, reboot=reboot)
            self.assertEqual(restored.oracle, fresh.oracle)
            for scenario in ('failed', 'missing', 'replacement', 'replay', 'missing-valkey', 'conflicting-valkey', 'duplicate-unit', 'duplicate-row',
                             'malformed-row', 'out-of-order', 'duplicate-final'):
                with self.subTest(scenario=scenario), self.assertRaises((RuntimeError, ValueError)):
                    see('restored', fresh=fresh, reboot=reboot)
            args.prometheus_history = False
            scenario = 'ok'
            self.assertEqual(see('commissioned'), ('ready', None))


if __name__ == '__main__':
    unittest.main()
