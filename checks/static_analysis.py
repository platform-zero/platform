"""Blocking source checks. Work on a private copy, not the compiler's live class directories."""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import runner
from catalog import ROOT, Suite


# Explicit rules, not formatting or a baseline of existing warnings.
RUFF = 'F601,F602,F631,F632,F634,F701,F702,F704,F706,F707,F722,F821,F822,F823,PLE,B012,B014,B025,B032'
JS = ('no-constant-binary-expression', 'no-dupe-keys', 'no-dupe-args', 'no-duplicate-case',
      'no-func-assign', 'no-unreachable', 'no-unsafe-finally', 'no-unsafe-optional-chaining',
      'no-async-promise-executor', 'no-self-assign', 'valid-typeof', 'use-isnan')
YAML = '{rules: {key-duplicates: enable, anchors: {forbid-undeclared-aliases: true, forbid-duplicated-anchors: true}}}'


def snapshot(dest):
    paths = subprocess.check_output(['git', 'ls-files', '-co', '--exclude-standard', '-z'], cwd=ROOT)
    digest = hashlib.sha256()
    files = []
    for name in sorted(set(paths.decode().split('\0')) - {''}):
        source = ROOT / name
        if source.is_symlink():
            if not source.resolve(strict=True).is_relative_to(ROOT):
                raise ValueError('external source link: ' + name)
            continue  # aliases are checked at their real paths
        if not source.exists():  # unstaged deletion
            continue
        if not source.is_file() or source.resolve() != source:
            raise ValueError('indirect or nonregular input: ' + name)
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(source, target)
        digest.update(name.encode() + b'\0' + hashlib.sha256(target.read_bytes()).digest())
        files.append(name)
    return files, digest.hexdigest()


def strict_json(text):
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError('duplicate JSON key')
        return dict(pairs)

    def invalid(value):
        raise ValueError('non-finite JSON number')

    json.loads(text, object_pairs_hook=unique, parse_constant=invalid)


def selections(tree, files):
    groups = {key: [] for key in ('python', 'shell', 'javascript', 'typescript', 'php', 'yaml', 'json')}
    suffixes = {'.py': 'python', '.sh': 'shell', '.js': 'javascript', '.cjs': 'javascript',
                '.mjs': 'javascript', '.ts': 'typescript', '.yml': 'yaml', '.yaml': 'yaml',
                '.php': 'php', '.json': 'json'}
    for name in files:
        path = tree / name
        group = suffixes.get(path.suffix)
        if not path.suffix:
            with path.open('rb') as stream:
                line = stream.readline(256)
            if line.startswith(b'#!'):
                if b'python' in line:
                    group = 'python'
                elif re.search(rb'\b(?:ba|da)?sh\b', line):
                    group = 'shell'
        if group:
            groups[group].append('./' + name)
    return groups


def diagnostic_lines(tool, output, tree):
    lines = output.replace(str(tree) + '/', '').splitlines()
    if tool == 'ruff':
        return [s for s in lines if s and s != 'All checks passed!' and not re.fullmatch(r'Found \d+ errors?\.', s)]
    if tool == 'gradle':
        return [s for s in lines if s.startswith(('w: ', 'e: '))]
    if tool == 'php':
        return [s for s in lines if s and not s.startswith('No syntax errors detected in ')]
    return [s for s in lines if s.strip()]


def execute(tool, args, tree, tmp, cwd='.'):
    if runner.missing(tool):
        return dict(status='blocked', error='missing ' + tool)
    suite = Suite('', '', '', 'go' if tool in ('go>=1.25', 'staticcheck') else '', (tool,), [])
    env = runner.environment(suite, tmp)
    if suite.engine == 'go':
        # Staticcheck invokes go by name, even when CHECK_GO selects a different binary.
        if runner.missing('go>=1.25'):
            return dict(status='blocked', error='missing Go >=1.25')
        go = Path(shutil.which(runner.GO, path=runner.PATH)).resolve()
        env['PATH'] = str(go.parent) + ':' + env['PATH']
        env['GOFLAGS'] = '-mod=readonly'
    secret = tool == 'gitleaks'
    proc = subprocess.Popen(args, cwd=tree / cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        raw, _ = proc.communicate(timeout=900 if tool == 'gradle' else 180)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        raise
    if secret:
        # Never include the scanner's messages, surrounding lines or match fields.
        if proc.returncode not in (0, 1):
            return dict(status='error', error='secret scan failed', exit=proc.returncode)
        rows = json.loads((tmp / 'secrets.json').read_bytes())
        findings = [f"{r['File']}:{r['StartLine']}: {r['RuleID']}" for r in rows]
        if bool(findings) != bool(proc.returncode):
            raise ValueError('inconsistent secret scan report')
    else:
        output = raw.decode(errors='replace')
        findings = diagnostic_lines(tool, output, tree)
        if tool == 'php' and proc.returncode == 0:
            # PHP versions before 8.3 silently lint just the first path.
            checked = [s.removeprefix('No syntax errors detected in ') for s in output.splitlines()
                       if s.startswith('No syntax errors detected in ')]
            if sorted(checked) != sorted(args[3:]):
                return dict(status='error', error='incomplete PHP lint; require PHP >=8.3')
        if tool == 'gradle' and proc.returncode == 0 and 'BUILD SUCCESSFUL' not in output:
            return dict(status='error', error='missing Gradle completion')
        if proc.returncode and (not findings or tool == 'gradle' or (proc.returncode != 1 and tool != 'php')):
            return dict(status='error', exit=proc.returncode, error='command failed',
                        diagnostics=output.replace(str(tree) + '/', '').splitlines()[-40:])
    return dict(status='failed' if findings or proc.returncode else 'passed', exit=proc.returncode,
                diagnostics=findings)


def collect(tree, files, tmp):
    groups = selections(tree, files)
    results = []

    def check(name, tool, args, inputs, cwd='.'):
        row = dict(name=name, inputs=len(inputs))
        results.append(row)
        if not inputs:
            row.update(status='error', error='no inputs')
            return
        try:
            row.update(execute(tool, args, tree, tmp, cwd))
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            row.update(status='error', error='secret scan unavailable' if tool == 'gitleaks' else str(exc))

    # Scan the source copy before any compiler can create output files.
    check('secrets', 'gitleaks', ['gitleaks', 'dir', '--redact=100', '--no-banner', '--report-format',
          'json', '--report-path', str(tmp / 'secrets.json'), '.'], files)
    errors = []
    for name in groups['json']:
        try:
            strict_json((tree / name).read_bytes())
        except ValueError as exc:
            errors.append(f'{name}: {exc}')
    results.append(dict(name='json', inputs=len(groups['json']), diagnostics=errors,
                        status='failed' if errors or not groups['json'] else 'passed'))
    py = groups['python']
    check('ruff', 'ruff', ['ruff', 'check', '--quiet', '--no-cache', '--isolated', '--no-fix', '--target-version',
          'py313', '--select', RUFF, '--output-format', 'concise', *py], py)
    sh = groups['shell']
    shellcheck = ['shellcheck', '--norc', '-S', 'warning', '-f', 'gcc']
    fragment = './image/tests/guest-seafile-observe.sh'
    if fragment in sh:
        sh.remove(fragment)
        check('shellcheck:observer', 'shellcheck', [*shellcheck, '-s', 'bash', fragment], [fragment])
    check('shellcheck', 'shellcheck', [*shellcheck, *sh], sh)
    yaml = groups['yaml']
    check('yamllint', 'yamllint', ['yamllint', '-f', 'parsable', '-d', YAML, *yaml], yaml)
    js = groups['javascript']
    rules = [arg for rule in JS for arg in ('--rule', rule + ':error')]
    check('eslint', 'eslint', ['eslint', '--no-config-lookup', '--no-ignore', '--no-inline-config',
          '--no-color', *rules, *js], js)
    ts = groups['typescript']
    check('typescript-syntax', 'tsc', ['tsc', '--noEmit', '--noCheck', '--target', 'es2022', *ts], ts)
    php = groups['php']
    check('php-syntax', 'php', ['php', '-n', '-l', *php], php)
    for module in ('qbittorrent', 'sogo'):
        path = f'graph/components/{module}/sso'
        inputs = [p for p in files if p.startswith(path + '/') and p.endswith('.go')]
        check('vet:' + module, 'go>=1.25', [runner.GO, 'vet', '-mod=readonly', './...'], inputs, path)
        check('staticcheck:' + module, 'staticcheck', ['staticcheck', '-checks=SA*', './...'], inputs, path)
    for name in ('grafana-people', 'guard-decisions', 'kopia-verify', 'vm-metrics'):
        pair = [f'image/guest/{name}{suffix}.go' for suffix in ('', '_test')]
        check('vet:' + name, 'go>=1.25', [runner.GO, 'vet', *pair], pair)
        check('staticcheck:' + name, 'staticcheck', ['staticcheck', '-checks=SA*', *pair], pair)
    for area, cwd in [('compiler', '.'), ('qualification', 'qualification')]:
        inputs = [p for p in files if p.startswith(area + '/src/') and p.endswith('.kt') and '/extension/' not in p]
        check('kotlin:' + area, 'gradle', ['./gradlew', '--offline', '--no-daemon', '--no-build-cache',
              '--console=plain', '--max-workers=2', '-Dorg.gradle.jvmargs=-Xmx2g -XX:ActiveProcessorCount=4',
              '-Pkotlin.compiler.execution.strategy=in-process', 'compileKotlin', 'compileTestKotlin'], inputs, cwd)
    return results


def main():
    parser = argparse.ArgumentParser(prog='./check static', description=__doc__)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    data = dict(schema=1, target='static', status='error', checks=[])
    try:
        if os.geteuid() == 0:
            raise ValueError('run checks as an unprivileged user')
        with tempfile.TemporaryDirectory(prefix='p0s-', dir=os.getenv('CHECK_TMPDIR', '/var/tmp')) as folder:
            tmp = Path(folder).resolve()
            if tmp.is_relative_to(ROOT):
                raise ValueError('use scratch outside the checkout')
            tree = tmp / 'source'
            files, digest = snapshot(tree)
            data.update(sourceSha256=digest, dirty=bool(subprocess.check_output(
                ['git', 'status', '--porcelain'], cwd=ROOT)), revision=subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
            data['checks'] = collect(tree, files, tmp)
            counts = Counter(row['status'] for row in data['checks'])
            data.update(summary=dict(counts), status='ok' if set(counts) == {'passed'} else 'incomplete')
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        data['error'] = str(exc)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        for row in data['checks']:
            print(row['status'], row['name'], row.get('error', ''))
            for line in row.get('diagnostics', []):
                print(' ', line)
        print(data['status'], data.get('error', data.get('summary')))
    return int(data['status'] != 'ok')
