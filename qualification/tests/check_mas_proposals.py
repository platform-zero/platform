#!/usr/bin/env python3
"""Apply the MAS proposals ONLY to disposable public source copies. No Gradle, guest or download."""
from pathlib import Path
import json
import re
import shutil
import subprocess
import tempfile
import textwrap
from mas_selected_kotlin import prepare

ROOT = Path(__file__).resolve().parents[2]
PROPOSALS = ROOT / 'qualification/coordination/browser-audit/proposals'
KT = Path('compiler/compat/kotlin/net/datamancy/platform')
CACHE = Path.home()/'.gradle/caches/modules-2/files-2.1'


def run(*cmd, cwd, expect=0):
    result = subprocess.run(list(map(str, cmd)), cwd=cwd, capture_output=True, timeout=60)
    if result.returncode != expect:
        raise RuntimeError(f'{cmd[0]} exited {result.returncode}: {result.stderr.decode()[:3000]}')
    return result.stdout.decode()


def jar(group, name, version):
    p, = (CACHE/group/name/version).glob(f'*/{name}-{version}.jar')
    return p


def control(d):
    run('git','init','-q',cwd=d)
    for part in ('peer', 'roster', 'verification', 'selector','entry'):
        patch = PROPOSALS/f'matrix-authentication-service-{part}.patch'
        for src in re.findall(r'^--- a/([^\n]+)$', patch.read_text(), re.M):
            dst = d/src
            if not dst.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT/src, dst)
        run('git','apply','--check',patch,cwd=d)
        run('git','apply',patch,cwd=d)
    manifest = Path('qualification/cases/manifest.json')
    old, proposed = (json.loads((root/manifest).read_bytes()) for root in (ROOT, d))
    row, = (r for r in old['cases'] if r['serviceId']=='matrix-authentication-service' and r['variant']=='BROWSER')
    assert row['url'] == 'https://login.datamancy.net/'
    row['url'] = 'https://matrix-auth.datamancy.net/'
    next_row, = (r for r in proposed['cases'] if r['adapter']==row['adapter'])
    assert set(row['runnerFiles']) < set(next_row['runnerFiles']);row['runnerFiles']=next_row['runnerFiles']
    assert old == proposed  # no second row or other product changes
    # Validate the public fresh record without invoking root commissioning or touching any site.
    for f in ('guest/owner-access.sh','guest/site-render.sh','guest/site-commission.sh','guest/prepare-site.sh','build-debian13.sh','tests/private-browser-transport.sh'):
        run('bash','-n',d/'image'/f,cwd=d)
    notice = d/'notice.txt'; notice.write_text('Synthetic notice only.\n')
    cmd = ['python3','-B',d/'image/commission-policy.py','--owner-login','exampleowner','--owner-email','exampleowner@p0.invalid','--planka-notice',notice]
    record = d/'record'; roster=['--mas-roster','examplefirst','examplesecond','examplethird']
    run(*cmd,*roster,record,expect=2,cwd=d)
    run(*cmd,'--private-owner-mail','--mas-roster','exampleowner','examplesecond','examplethird',record,expect=2,cwd=d)
    run(*cmd,'--private-owner-mail',*roster,record,cwd=d)
    assert record.read_bytes().startswith(b'P0-COMMISSION-MAS1\n') and b'qbittorrent=not-accepted\n' in record.read_bytes()
    parser=(d/'image/guest/site-commission.sh').read_text().split('declare -A people\n',1)[1].split('has_site_history()',1)[0]
    source='set -euo pipefail\nexport LC_ALL=C\nfail(){ exit 7; }\ndeclare -A people\n'+parser+'validate "$1"; printf "%s" "$mas_roster"'
    assert run('bash','-c',source,'--',record,cwd=d)=='enrolled'
    clean = record.read_bytes()
    for bad in (clean.replace(b'MAS1', b'V5'), clean+b'wiki-member-a=examplefirst\n'):
        record.write_bytes(bad); run('bash','-c',source,'--',record,cwd=d,expect=7)
    record.write_bytes(clean.replace(b'examplethird', b'examplefirst'))
    run('bash','-c',source,'--',record,cwd=d,expect=7)
    ordinary=d/'ordinary'; run(*cmd,ordinary,cwd=d)
    assert run('bash','-c',source,'--',ordinary,cwd=d)=='off'

    # Exercise the patched release-capability guards in isolation; never run enroll.
    guard = (d/'image/guest/site-commission.sh').read_text().split('    if grep -Fxq mas-roster',1)[1].split('    if [[ $seafile_roster == enrolled',1)[0]
    guard = source.split('validate "$1";',1)[0]+'validate "$1"; requirements=$2; if grep -Fxq mas-roster'+guard
    req=d/'site-policy.list'; req.write_text('mas-roster\n')
    run('bash','-c',guard,'--',ordinary,req,cwd=d,expect=7)  # no adoption of V1
    record.unlink(); run(*cmd,'--private-owner-mail',*roster,record,cwd=d)
    run('bash','-c',guard,'--',record,req,cwd=d,expect=7)  # incomplete release
    alt=d/'site-mas-templates'; alt.mkdir()
    for f in ('identity-realm.json','identity-runtime.env','mail-seed.json','mail-users.json','mas.yaml'):
        (alt/f).touch()
    run('bash','-c',guard,'--',record,req,cwd=d)
    req.write_text('owner-login\n'); run('bash','-c',guard,'--',record,req,cwd=d,expect=7)

    # Compile just the two proposed transforms and the real shared template function,
    # using already cached Kotlin jars, never the appliance, Gradle or release artifacts.
    lib=[jar('org.jetbrains.kotlin','kotlin-stdlib','2.2.20'),
         *[jar('org.jetbrains.kotlinx','kotlinx-serialization-'+part+'-jvm','1.9.0') for part in ('json','core')]]
    compiler=[*lib,*[jar('org.jetbrains.kotlin', 'kotlin-'+name,version) for name,version in
        [('compiler-embeddable','2.2.20'),('script-runtime','2.2.20'),('reflect','1.6.10'),('daemon-embeddable','2.2.20')]],
        jar('org.jetbrains.kotlinx','kotlinx-coroutines-core-jvm','1.8.0'),jar('org.jetbrains','annotations','13.0')]
    cp=lambda paths: ':'.join(map(str,paths))
    # Compile the selected compiler's pure provider-attachment algorithm as-is on
    # the small model; the rest of the compiler loads OCI, which is outside this test.
    src=(d/KT/'CanonicalGuestCompiler.kt').read_text()
    closure='internal fun validateClosure('+src.split('internal fun validateClosure(',1)[1].split('    private fun acquired(',1)[0]
    (d/'Closure.kt').write_text('package net.datamancy.platform\n'+closure)
    run('java','-Xmx384m','-cp',cp(compiler),'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-no-stdlib','-no-reflect',
        '-Xplugin='+str(jar('org.jetbrains.kotlin','kotlin-serialization-compiler-plugin-embeddable','2.2.20')),
        '-classpath',cp(lib),*prepare(d,ROOT),d/KT/'GuestMasRoster.kt',d/KT/'GuestMasPeer.kt',ROOT/KT/'GuestWikiMembers.kt',
        ROOT/'qualification/tests/mas-roster-offline.kt',d/'Closure.kt',
        ROOT/'graph/planning/kotlin/net/datamancy/platform/DependencyOrder.kt','-d',d/'classes',cwd=d)
    print(run('python3','-B',ROOT/'qualification/tests/mas_v2_boundary.py',d,ROOT,cp([*lib,d/'classes']),cwd=d).strip())
    # Use the selected renderer's literal block, not a hand-indented policy lookalike.
    renderer=ROOT/'src/main/kotlin/net/datamancy/platform/MatrixIdentityRuntime.kt'
    tmpl=renderer.read_text().split('internal fun serverInputs(',1)[1].split('"mas.yaml" to """',1)[1].split('""".trimIndent()',1)[0]
    (d/'mas.template').write_text(textwrap.dedent(tmpl).strip('\n').replace('$allowedUsernames','')+'\n')
    print(run('java','-Xmx128m','-cp',cp([*lib,d/'classes']),'net.datamancy.platform.Mas_roster_offlineKt',d/'mas.template',cwd=d).strip())
    print('OK: five patches applied to temporary copies; shell syntax, fresh MAS1, mixed/unknown profile rejection, no-mail/duplicate rejection, V1 unchanged')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('run without optimization')
    with tempfile.TemporaryDirectory(dir=ROOT,prefix='.m') as tmp:
        control(Path(tmp))
