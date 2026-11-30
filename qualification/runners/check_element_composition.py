"""Apply the single chat proposal to the named PUBLIC baseline and execute offline.
No deployment, OCI, dependency fetch, service port, production fixture, or receipt.
The host path uses a short owner-private directory on this worktree filesystem.
"""
from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile
import textwrap

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]; BASE='3a7b35b620633f4eb7df09859b3a2cd50197fe36';PEER='901079db2f43ef7a8816a7485c8eefc4c01be538'
PATCH=ROOT/'qualification/coordination/browser-audit/proposals/element-chat-boundary.patch'
KT=Path('compiler/compat/kotlin/net/datamancy/platform')
OWN=('element-browser.py','guest_element_host.py','guest_element_driver.cjs','guest_element_login.cjs','guest_element_ui.cjs',
     'guest_element_contract.cjs','guest_element_phase.cjs','guest_element_writes.cjs','test_guest_element_chat.cjs',
     'element_playwright_double.cjs','test_element_host_path.py')

def cmd(*a,cwd=ROOT,rc=0):
    p=subprocess.run(list(map(str,a)),cwd=cwd,stdout=subprocess.PIPE,timeout=120)
    if p.returncode!=rc:raise RuntimeError(f'{a[0]}: expected {rc}, got {p.returncode}')
    return p.stdout

def show(rev,path):return cmd('git','show',rev+':'+path)

def profiles(d):
    parser=(d/'image/guest/site-commission.sh').read_text().split('declare -A people\n',1)[1].split('has_site_history()',1)[0]
    parse='set -euo pipefail; export LC_ALL=C; fail(){ exit 7; }; declare -A people\n'+parser+'validate "$1"; printf %s "$element_roster"'
    n=d/'notice';n.write_text('Source control only.\n');record=d/'policy-input';legacy=d/'baseline-record'
    flags=['--owner-login','labowner','--owner-email','labowner@p0.invalid','--planka-notice',n];e=['--element-roster','chalkcreator','chalkmember','chalkvisitor'];mail=['--private-owner-mail']
    for version,opts in [('V1',[]),('V2',mail),('V3',mail+['--wiki-roster','firstwiki','nextwiki','lastwiki']),('V4',mail+['--seafile-roster','firstfile','lastfile']),('ELEMENT1',mail+e)]:
        cmd('python3','-B',d/'image/commission-policy.py',*flags,*opts,record)
        b=record.read_bytes();assert b.startswith(('P0-COMMISSION-'+version+'\n').encode()) and b'qbittorrent=not-accepted\n' in b
        assert cmd('bash','-c',parse,'--',record)==(b'enrolled' if version=='ELEMENT1' else b'off')
        if version!='ELEMENT1':
            cmd('python3','-B',ROOT/'image/commission-policy.py',*flags,*opts,legacy);assert b==legacy.read_bytes();legacy.unlink()
        record.unlink()
    for bad in [b.replace(b'ELEMENT1',b'V5'),b+b'wiki-member-a=firstwiki\n',b+b'unknown-roster=one\n',b.replace(b'chalkmember',b'chalkcreator')]:
        record.write_bytes(bad);cmd('bash','-c',parse,'--',record,rc=7);record.unlink()
    for f in ('build-debian13.sh','guest/owner-access.sh','guest/prepare-site.sh','guest/site-commission.sh','guest/site-render.sh','tests/private-browser-transport.sh'):
        cmd('bash','-n',d/'image'/f)
    source=(d/'image/tests/private-browser-transport.sh').read_text();perl=source.split("<<'PERL'\n",1)[1].split('\nPERL',1)[0];f=d/'relay.pl';f.write_text(perl);cmd('perl','-c',f)
    print('Profile controls: unchanged V1–V4 encodings, Element opt-in, mixed/unknown/duplicate refusal.')

def kotlin(d):
    # Use the peer's committed lightweight graph/realm carriers, not another compiler
    # or worker tree. Only Element's registration literals and role fields differ.
    model=show(PEER,'qualification/tests/mas-roster-offline.kt').decode().replace('GuestMasRoster','GuestElementRoster').replace('policy:mas-member-a','policy:element-member-a').replace("'{{p0:policy:mas-member-b}}'","'{{p0:policy:element-member-b}}', '{{p0:policy:element-nonmember}}'").replace('val field="mas-$role"','val field="element-$role"').replace('two permitted and one upstream-only','three ordinary Matrix accounts; no membership seeded')
    tmp=d/'Roster.kt';tmp.write_text(model);s=(d/KT/'CanonicalGuestCompiler.kt').read_text();closure=d/'Closure.kt';closure.write_text('package net.datamancy.platform\ninternal fun validateClosure('+s.split('internal fun validateClosure(',1)[1].split('    private fun acquired(',1)[0]);cache=Path.home()/'.gradle/caches/modules-2/files-2.1'
    def jar(group,name,ver):p,=(cache/group/name/ver).glob('*/'+name+'-'+ver+'.jar');return p
    lib=[jar('org.jetbrains.kotlin','kotlin-stdlib','2.2.20'),*[jar('org.jetbrains.kotlinx','kotlinx-serialization-'+n+'-jvm','1.9.0') for n in ('json','core')]]
    compiler=[*lib,*[jar('org.jetbrains.kotlin','kotlin-'+n,v) for n,v in [('compiler-embeddable','2.2.20'),('script-runtime','2.2.20'),('reflect','1.6.10'),('daemon-embeddable','2.2.20')]],jar('org.jetbrains.kotlinx','kotlinx-coroutines-core-jvm','1.8.0'),jar('org.jetbrains','annotations','13.0')];cp=lambda a:os.pathsep.join(map(str,a))
    cmd('java','-Xmx384m','-cp',cp(compiler),'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-no-stdlib','-no-reflect','-classpath',cp(lib),tmp,closure,d/KT/'GuestElementRoster.kt',d/KT/'GuestMasPeer.kt',d/KT/'GuestWikiMembers.kt',d/'graph/planning/kotlin/net/datamancy/platform/DependencyOrder.kt','-d',d/'classes')
    literal=(d/'src/main/kotlin/net/datamancy/platform/MatrixIdentityRuntime.kt').read_text().split('internal fun serverInputs(',1)[1].split('"mas.yaml" to """',1)[1].split('""".trimIndent()',1)[0]
    f=d/'mas.template';f.write_text(textwrap.dedent(literal).strip('\n').replace('$allowedUsernames','')+'\n');print(cmd('java','-Xmx128m','-cp',cp(lib+[d/'classes']),'net.datamancy.platform.RosterKt',f).decode().strip())

def main():
    if not __debug__:raise SystemExit('controls require assertions')
    with tempfile.TemporaryDirectory(prefix='element-review-') as tmp:
        d=Path(tmp);archive=d/'base.tar';cmd('git','archive','-o',archive,BASE);cmd('tar','xf',archive,cwd=d);archive.unlink()
        for n in OWN:shutil.copy2(HERE/n,d/'qualification/runners'/n)
        cmd('git','apply','--check',PATCH,cwd=d);cmd('git','apply',PATCH,cwd=d)
        for f in ('guest_mas_account.cjs','guest_mas_fixture.py'):assert (d/'qualification/runners'/f).read_bytes()==show(PEER,'qualification/runners/'+f)
        profiles(d);kotlin(d)
        print(cmd('node','--test',d/'qualification/runners/test_guest_element_chat.cjs').decode().strip())
        print(cmd('python3','-B',d/'qualification/runners/test_element_host_path.py').decode().strip())

if __name__=='__main__':main()
