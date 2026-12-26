#!/usr/bin/env python3
"""Boot a new NIC-free Services site for a scoped CA journey or Prometheus fault test."""
import argparse
from contextlib import ExitStack, contextmanager
from functools import cache
import os
from pathlib import Path
import re
import resource
import socket
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE),str(HERE.parent/'qualification/full_stack'),str(HERE.parent/'qualification/journey_core')]
from ovmf_test import boot, digest, need
from pair import COMMISSION_SECONDS, SERVICES_CPUS


def sibling_only(journey):
    return (journey or '').startswith('workplace.') or journey in ('provider.matrix-authentication-service','provider.synapse')


@cache
def integrated_ids():
    from journey_registry import behavior, binding, required_cases
    return frozenset(behavior(case,False,binding(case,'sso',integrated=True))['id']
                     for case in required_cases(True)) | {'provider.keycloak-auth-gateway'}


def project(line, *, integrated=False):
    match = re.fullmatch(r'\[ *[0-9]+\.[0-9]+\] p0-cold-observer\[[0-9]+\]: (.*)',line)
    if not match:
        return None
    text = match[1]
    if re.fullmatch(r'P0_CA_BAO (admission|target|custody|sealed|initialize|threshold|unsealed|leader|mount|policy|versions|reader|retire|denial|readback|lookup|restricted|secret|compare|cut|restart|recovered|cleanup)',text):
        print(text,flush=True)
        return None
    if re.fullmatch(r'P0_CA_ASSIGNMENT (admission|deployment|accounts|handoff|creation|witness|enrollment|service|recheck|'
                    r'plan|trust|transport|grant|launch|receipt|cleanup|blocked|passed|unavailable|unknown|failed|'
                    r'(reader|outsider)(identity|request|response)|(repository|collaborator|issue)(unexpected|auth|denied|missing|invalid))',text):
        print(text,flush=True)
        return None
    if re.fullmatch(r'P0_CA_PREPARE (missing|permissions|policy|inputs|image|site|other)',text):
        print(text,flush=True)
        return None
    if text.startswith(('P0_CA_BOOT failed ','P0_CA_BOOT waiting ')):
        _,state,unit = text.split(' ',2)
        units = (HERE.parent/'qualification/full_stack/boot-units.list').read_text().splitlines()
        safe = unit if unit in units else 'unclassified'
        if state=='failed':
            # Pair receipts deliberately discard exceptions; emit only the
            # allowlisted unit here, never the original serial line.
            print('Services failed before CA:',safe,flush=True)
            raise RuntimeError('Services failed before CA: '+safe)
        print('Services boot waiting:',safe,flush=True)
        return None
    if re.fullmatch(r'P0_CA_EDGE (discovery|http|dns|connect|timeout|tls|exec)',text):
        print('Returning edge check:',text.split()[1],flush=True)
        return None
    if re.fullmatch(r'P0_CA_INDEX (check (admission|witness)|(admin|node|reader) (tls|missing|timeout|transport|unexpected|400|401|403|404|409|429|500|503))',text):
        print(text,flush=True)
        return None
    if re.fullmatch(r'P0_CA_DECISION (plan|isolation|settings|agent|database|claim|lifecycle|recheck|completion|observer)',text):
        print(text,flush=True)
        return None
    if text=='P0_CA_RETURN early-trigger':
        print(text,flush=True)
        return None
    if text.startswith('P0_CA_RETURN '):
        import json
        stages=json.loads((HERE.parent/'qualification/journey_core/gateway-steps.json').read_bytes())
        from failure_steps import known_step
        _,_,detail=text.partition(' ')
        key,_,stage=detail.partition(' ')
        if re.fullmatch(r'postgres\.binding-(firefly|forgejo|keycloak|mastodon|planka|wikijs)',key):
            if stage in ('blocked','unknown','failed','unavailable','absent'):print(text,flush=True)
            return None
        if (key in ('prometheus.query-window','node-exporter.scrape-exporter','prometheus.api-window',
                    'node-exporter.target','provider.keycloak-auth-gateway','searxng.search-local','keycloak.return-to-consumer','provider.mastodon-rss-publisher','grafana.save-dashboard','jupyterhub.isolate-workspace','jupyter-notebook.execute-notebook','homeassistant.toggle-virtual','jellyfin.play-resume','kopia.verify-repository','sogo.save-draft') and
                (known_step((key.split('.')[0],'web'),stage) or stage in ('blocked','unknown','failed','unavailable','absent','fenced','plan','trust',
                           'transport','grant','launch','receipt','cleanup',*stages))):
            print(text,flush=True)
        return None
    if re.fullmatch(r'CA fixture line: [1-9][0-9]{0,3}',text):
        print(text,flush=True)
        return None
    if match:=re.fullmatch(r'CA Wiki stage: ([0-9]|1[01])',text):
        steps=('admission','owner','token','publish','editor','search','render','revision','history','rotation','revocation','exclusion')
        print('CA Wiki stage:',steps[int(match[1])],flush=True)
        return None
    if match:=re.fullmatch(r'CA Workplace fault: ([a-z_]{1,24}) [1-9][0-9]{0,3} ([a-z]{1,12})',text):
        from lane_cycle import diagnostic
        if diagnostic(match[1],match[2]):
            print(text,flush=True)
        return None
    if text.startswith('CA Workplace missing: '):
        # Historical diagnostics only; no commissioning or execution here.
        from lane_cycle import LANE_FIXTURES
        if text in {'CA Workplace missing: '+app for app,_ in LANE_FIXTURES.values()}:
            print(text,flush=True)
        return None
    if text in {'CA Workplace failed: '+phase for phase in ('launch','install','restart','receipt')}:
        print(text,flush=True)
        return None
    if text in ('CA Android template ready','CA Android clone retired'):
        print(text,flush=True)
        return text if integrated else None
    if re.fullmatch(r'CA client exit: (generic|signal-range|unit-range|other)',text):
        print(text,flush=True)
        return None
    if text.startswith('CA issuer boundary: '):
        from failure_steps import issuer_failure
        if issuer_failure(text.removeprefix('CA issuer boundary: ')):print(text,flush=True)
        return None
    if match:=re.fullmatch(r'CA gateway boundary: (exit|timeout|invalid-receipt) ([a-z-]{1,40})',text):
        from failure_steps import known_step
        if match[2]=='unobserved' or known_step(('prometheus','web'),match[2]):print(text,flush=True)
        return None
    if text.startswith('CA fresh case failed: '):
        phase, _, step = text.removeprefix('CA fresh case failed: ').partition(' ')
        if phase in ('fixture-handoff','client-start','client-exit','client-timeout','handoff-close'):
            from failure_steps import known_handoff_step, known_step
            from journey_registry import required_cases
            known = any(known_step(case,step) or known_handoff_step(case,step,phase) for case in required_cases(True))
            print('CA phase:',phase,step if known else 'unclassified',flush=True)
        return None
    if text.startswith('CA fresh execution failed: '):
        failure = text.removeprefix('CA fresh execution failed: ')
        if failure in ('PermissionError','ValueError','FileNotFoundError','RuntimeError','CalledProcessError','TimeoutExpired'):
            print('CA execution:',failure,flush=True)
        return None
    if re.fullmatch(r'P0_CA_CADENCE returning( [a-f0-9]{64}){2}( [1-9][0-9]{8,9}){2}',text):
        return text
    if re.fullmatch(r'P0_CA_BOOT_READ (initial|returning)( [a-f0-9]{64}){2,4}',text):
        return text
    if re.fullmatch(r'P0_CA_PAIRED [0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12} [0-9a-f]{64}',text):
        return text
    if text in ('P0_CA_DEVELOPMENT finished','P0_CA_VERIFIED passed','P0_CA_FENCE verified','P0_CA_SYNTHETIC edge','P0_CA_SYNTHETIC raft','P0_CA_RESULT complete','P0_CA_RESULT android-unavailable'):
        return text
    if re.fullmatch(r'P0_CA_CASE [a-z][a-z0-9-]{0,48}\.[a-z][a-z0-9-]{0,48} (running|passed|blocked|unavailable|failed)',text):
        if text.split()[1] not in integrated_ids():
            need(not integrated,'unexpected integrated case')
            return None
        print(text,flush=True)
        return text
    if re.fullmatch(r'Canonical observer failed at line [0-9]{1,4}',text):
        print(text,flush=True)
        raise RuntimeError(text)
    return None


def task_cut(line,phase,prior=None):
    need(phase==('initial' if prior is None else 'returning') and
         re.fullmatch(r'P0_CA_BOOT_READ '+phase+r'( [0-9a-f]{64}){4}',line),'missing assignment cut')
    values=line.split()[2:]
    if prior is not None:
        need(len(prior)==4 and values[0]==prior[0] and all(a!=b for a,b in zip(values[1:],prior[1:],strict=True)),
             'foreign site, reused boot or stale assignment read')
    return values


def scoped(journey, mode):
    from journey_registry import scoped_case
    from disposable_vm import fixture_inputs
    need(not sibling_only(journey),'standalone Workplace requires the sibling launcher; nested execution retired')
    if journey=='rehearsal.openbao':
        need(mode=='sso','synthetic custody requires the isolated SSO fixture')
        return ['--private-owner-mail','--disposable-openbao','human','--decline-qbittorrent-notice'],900
    if journey=='rehearsal.caddy':
        need(mode=='sso','synthetic edge requires the isolated SSO fixture')
        return ['--private-owner-mail','--prometheus-roster','--decline-qbittorrent-notice'],480
    if journey=='returning-issue':
        need(mode=='direct','dedicated Forgejo site required')
        # The direct graph requires FORGEJO1 even for a read-only rehearsal.
        # These fixture accounts receive no issue grant or collaboration credit.
        return [*fixture_inputs('forgejo-direct')[1],'--decline-qbittorrent-notice'],900
    if journey=='returning-assignment':
        need(mode=='direct','dedicated assignment site required')
        return ['--donetick-native-roster','cataskreader','cataskdenied'],1500
    if journey=='returning-decisions':
        need(mode=='direct','dedicated direct guard required')
        return [],900
    if journey=='returning-corpus':
        need(mode=='sso','private corpus requires the gateway')
        return ['--private-owner-mail','--search-roster','cacorpusreader','cacorpusdenied'],900
    if journey=='provider.keycloak-auth-gateway':
        need(mode=='sso','gateway requires an SSO consumer')
        return scoped('prometheus.query-window','sso')
    if journey=='provider.mariadb':
        need(mode=='direct','use the OnlyOffice direct selection')
        return fixture_inputs('onlyoffice-direct')[1],900
    if journey=='provider.valkey':
        need(mode=='direct','use the standalone Seafile direct selection')
        return fixture_inputs('seafile-direct')[1],420
    if journey=='provider.memcached':
        need(mode=='direct','use the standalone SOGo direct selection')
        return fixture_inputs('sogo')[1],360
    (app,kind),spec = scoped_case(journey,mode)
    if spec.suite=='decisions':
        return [],spec.seconds
    if spec.suite=='offline-recovery':
        raise ValueError('manual restore requires independent recovery custody')
    if app=='qbittorrent':
        return ([] if mode=='direct' else ['--private-owner-mail','--prometheus-roster']),spec.seconds
    need(spec.script.endswith('.cjs') or kind=='stock-android', 'requires special transport')
    native, roster, *_ = fixture_inputs(spec.suite)
    return ([] if native else ['--private-owner-mail'])+roster,spec.seconds


class PairObservation:
    """Only a complete ordered, cleanly shut down integrated VM may be scored."""
    def __init__(self, runner, android_pin=None):
        self.runner = runner
        self.android_pin = android_pin
        self.events = []
        self.completion = None

    def filter(self,line):
        value = project(line,integrated=True)
        if value is None:
            return None
        # The UART stays open through shutdown. Never accept a second result,
        # a different mode's completion or events after the final marker.
        need(self.completion is None,'evidence after qualification completion')
        if value.startswith(('P0_CA_CASE ','CA Android ')):
            self.events.append(value)
        elif self.runner is not None:
            need(value.startswith('P0_CA_PAIRED '),'unexpected qualification evidence')
            self.completion = value
        return value

    def check_events(self,*,missing_phones=False):
        from pair import services_events
        need(self.events==list(services_events(missing_phones=missing_phones)),
             'missing or out-of-order CA observation')

    def diagnostic(self,evidence):
        need(self.runner is None,'cannot score diagnostic evidence')
        incomplete=evidence=='P0_CA_RESULT android-unavailable'
        need(incomplete or evidence=='P0_CA_RESULT complete','missing integrated report')
        self.check_events(missing_phones=incomplete)
        need(not incomplete,'incomplete integrated report: 26 passed, 6 Android unavailable')

    def verify(self,evidence):
        from journey_registry import required_cases
        self.check_events()
        need(self.completion is not None and self.completion==evidence,'missing original completion')
        marker,identity,pin = evidence.split()
        need(marker=='P0_CA_PAIRED' and pin==self.runner,'wrong installed CA runner')
        self.site_id = identity
        self.pending = list(required_cases(True))

    def score(self,case):
        need(self.pending and self.pending.pop(0)==case,'unexpected pair case')


def android_digest(path):
    from android_media import MAX
    before=path.stat()
    need(path.is_file() and not before.st_mode & 0o222 and 0<before.st_size<=MAX and before.st_size%4096==0,
         'invalid or writable Android payload')
    pin=digest(path)
    after=path.stat()
    need(os.path.samestat(before,after) and before.st_size==after.st_size and before.st_ctime_ns==after.st_ctime_ns,
         'Android payload changed while hashing')
    return pin


def paired(image,pin,scratch,output,*,android,expected_plan):
    from pair import pair_binding, required_cases, run_pair
    android = android.resolve(strict=True)
    android_pin = android_digest(android)
    binding = pair_binding(required_cases(True),False,pin,android_pin)
    if output is None:
        import json
        need(digest(image)==pin,'reviewed image SHA-256 required')
        print(json.dumps(dict(binding,imageSha256=pin),sort_keys=True))
        return True

    @contextmanager
    def fresh_site(media,number):
        observation = PairObservation(binding['runnerSha256'],android_pin)
        run(media,pin,scratch,journey='integrated',pair=observation,android=android)
        yield observation
        need(not observation.pending,'unconsumed CA evidence')

    return run_pair(image,output,fresh_site,PairObservation.score,expected_sha256=pin,
                    android_pin=android_pin,expected_plan=expected_plan)


def run(image, pin, scratch, *, browser=False, journey=None, mode='sso', disruptive=False, component=None,
        workplace=None, workplace_pin=None, static=False, linked=False, reboot=False, restore_store=None, cold_scratch=None,
        pair=None, android=None, scheduled=False, hourly=False, real_search=False, probe_fence=False, dev_driver=None,
        develop=None,warm=False,rwfs_profile=False):
    # A placement and CPU choice, not authority for a journey or a series.
    if rwfs_profile:
        need(pair is None and mode=='sso' and journey in ('integrated','provider.opensearch') and
             not (develop or dev_driver or browser or scheduled or reboot or warm),
             'RWFS profile requires standalone integrated clients or OpenSearch recovery')
        need(journey!='provider.opensearch' or cold_scratch is not None,
             'RWFS recovery needs separate archive and restore scratch')
    need(not warm or develop is not None,'warm reads require a development input')
    editor=None
    if develop is not None:
        from development import Input
        need(journey and pair is None and dev_driver is None and not any((reboot,restore_store,scheduled,hourly,
             browser,component,probe_fence,disruptive,real_search,cold_scratch)), 'scoped development only')
        editor=Input(journey,mode,develop,warm)
    if dev_driver is not None:
        from android_media import DRIVERS,driver_payload
        need(journey in DRIVERS and android is not None and pair is None and not any((reboot,restore_store,
             scheduled,hourly,browser,component,probe_fence,disruptive,real_search)), 'scoped phone development only')
        payload=driver_payload(journey,dev_driver)
    need(not probe_fence or (journey in ('returning-assignment','returning-decisions') and mode=='direct' and
         disruptive and not (browser or scheduled or reboot or restore_store or android)),
         'fence probe requires a separate disruptive direct rehearsal')
    need(real_search==(journey in ('workplace.searxng.real-search','workplace.integrated')),
         'real upstream search requires its own explicit authorization')
    first_only=('returning-corpus','returning-decisions','returning-assignment','returning-issue')
    need(not scheduled or journey in ('returning-metrics','returning-services','returning-dashboard','returning-workers','returning-editors','returning-home','returning-playback','returning-household','returning-draft',*first_only),
         'scheduled proof requires returning-metrics, returning-services, returning-dashboard, returning-workers, returning-editors, returning-home, returning-playback, returning-household, returning-draft or an authorized first-install returning client')
    need(journey not in first_only or not reboot,'this rehearsal is first-install only')
    need(not hourly or (scheduled and reboot),'hourly proof requires --scheduled --reboot')
    need(pair is None or journey=='integrated','pair requires integrated clients')
    if rwfs_profile or pair is not None:
        from site_recovery_test_support import require_ssd
        require_ssd(scratch, separate_from=cold_scratch)
    timer_cut = reboot and scheduled
    cycling = (reboot and not timer_cut) or restore_store is not None
    need(not (reboot and restore_store is not None),'select reboot or restore')
    task_restore = journey=='returning-assignment' and restore_store is not None
    if task_restore:
        need(mode=='direct' and not (scheduled or hourly or probe_fence or browser or android or component or cold_scratch),
             'dedicated manual assignment restoration required')
    maria = journey=='provider.mariadb'
    index = journey=='provider.opensearch'
    need(cold_scratch is None or index,'separate cold scratch requires an OpenSearch cut')
    if index:
        need(restore_store is not None and not browser and mode=='sso','OpenSearch requires a private cold restore')
    elif maria:
        need(restore_store is not None and not browser and mode=='direct','MariaDB requires a direct Office cold restore')
    else:
        need(task_restore or not cycling or (not browser and not journey and mode=='sso'),'restore or reboot requires the scoped Prometheus SSO fixture')
    lanes = sibling_only(journey)
    need(component is None or (reboot and not journey and not browser and not scheduled),'component rehearsal requires a scoped reboot')
    need(disruptive==(journey in ('provider.memcached','provider.valkey','returning-assignment','returning-issue','rehearsal.caddy','rehearsal.openbao') or probe_fence or lanes or maria or index or component is not None),'unexpected or missing --disruptive authorization')
    need(not lanes and not real_search,'standalone Workplace requires the sibling launcher; nested execution retired')
    need(workplace is None and workplace_pin is None and not static and not linked,'unexpected Workplace input')
    if android is not None:
        need(journey and (journey=='integrated' or '.phone-' in journey),'invalid Android selection')
        android = android.resolve(strict=True)
        android_pin = android_digest(android)
        need(pair is None or pair.android_pin==android_pin,'Android media changed between installations')
    need(digest(image) == pin, 'reviewed image SHA-256 required')
    # OpenSearch is infrastructure, not a selectable SSO application. Use the
    # actual full release rather than inventing an auth entry or smaller disk.
    full_cache = mode=='sso' and journey in ('provider.memcached','provider.valkey')
    full = index or full_cache or journey in ('integrated','returning-metrics','returning-services','returning-dashboard','returning-workers','returning-editors','returning-home','returning-playback','returning-household','returning-backup','returning-terminal','returning-draft','provider.mastodon-rss-publisher')
    if index:
        import shutil
        need(shutil.which('zstd'),'OpenSearch recovery needs zstd')
        if cold_scratch is None:
            need(shutil.disk_usage(scratch).free >= (3*160+18)*1024**3,'insufficient full cold-cut scratch')
        else:
            from site_recovery_test_support import recovery_store
            # Do not count the same free space twice. The original keeps the
            # full 178 GiB SSD admission; the second volume holds both copies.
            recovery_store(cold_scratch,scratch,Path(restore_store))
            need(cold_scratch.stat().st_dev!=scratch.stat().st_dev and
                 shutil.disk_usage(cold_scratch).free >= (2*160+18)*1024**3,
                 'need an independent volume with space for archive and restore')
    if full or (journey and journey.startswith('qbittorrent.')):
        from qbt_notice import saved
        need(saved(),'missing qBittorrent notice acknowledgement')
    from elastic_memory import Controller, guest_args
    if full:
        need(mode=='sso','integrated case roster requires SSO')
    large = full or android is not None
    if large:
        # One 160 GiB site plus the existing 18 GiB host margin.
        from shared_vm import DISK, admit
        admit(scratch,elastic=True)
    with ExitStack() as cleanup, tempfile.TemporaryDirectory(dir=scratch, prefix='ca-') as temp:
        work = Path(temp)
        cold_work = work if cold_scratch is None else Path(cleanup.enter_context(
            tempfile.TemporaryDirectory(dir=cold_scratch,prefix='ca-cut-')))
        site = work/'site.raw'
        with site.open('xb') as disk:
            disk.truncate(DISK*1024**2 if large else 32*1024**3)
        subprocess.run(['mke2fs','-q','-F','-t','ext4','-L','P0SITE','-E',
                        'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0',site], check=True)
        if restore_store is not None:
            from site_recovery_test_support import (cold_copy, file_identity, fsck, provision_recovery,
                                                    recovery_store, site_disk_uuid)
            root = recovery_store(restore_store,work,cold_work)
            store = Path(cleanup.enter_context(tempfile.TemporaryDirectory(dir=root,prefix='ca-')))
            binding = provision_recovery(store,work,site_disk_uuid(site))
        notice = work/'notice'
        notice.write_text('Disposable browser test site.\n')
        policy = work/'commission'
        if full:
            roster = ['--private-owner-mail','--full-stack-sso-media']
            budget = 84000 if journey=='integrated' else 3600
        else:
            roster, budget = scoped(journey,mode) if journey else (['--private-owner-mail','--prometheus-roster'],0)
        credentials = {'p0-ca-disposable':b'fresh-v1'} if browser or journey else {}
        if dev_driver is not None:
            credentials['p0-ca-dev-driver']=payload
        if editor:
            credentials['p0-ca-edit']=b'warm' if warm else b'edit'
        if journey=='rehearsal.openbao':
            credentials['p0-ca-bao-observer']=(HERE/'tests/assurance-bao.py').read_bytes()
        if task_restore:credentials['p0-ca-task-cut']=b'prepare'
        if journey=='returning-issue':
            credentials['p0-ca-issue-create']=(HERE/'tests/assurance-issue-create.py').read_bytes()
        if journey in ('returning-assignment','returning-issue'):
            credentials['p0-ca-task-observer']=(HERE/'tests/assurance-assignment.py').read_bytes()
        if journey=='returning-decisions':
            credentials['p0-ca-guard-observer']=(HERE/'tests/assurance-decisions.py').read_bytes()
        if probe_fence:
            credentials['p0-ca-fence-observer']=(HERE/'tests/assurance-fence.py').read_bytes()
        if timer_cut:
            credentials['p0-ca-timer-cut']=b'hourly-v1' if hourly else b'stage-v1'
        if disruptive and journey:
            credentials['p0-ca-disruptive'] = journey.encode('ascii')
        if journey:
            credentials['p0-ca-journey'] = journey.encode('ascii')
            credentials['p0-ca-mode'] = mode.encode('ascii')
        if (full and not index) or (journey and journey.startswith('livekit.')):
            credentials['p0-rtc-lan-v1'] = b'v1 02:00:00:52:54:02 172.31.251.2/30\n'
        seconds = (COMMISSION_SECONDS if full else 2200)+budget if journey else 1240 if browser else 840
        subprocess.run([HERE/'build-profile.sh','policy','--owner-login','labowner',
                        '--owner-email','labowner@p0.invalid','--planka-notice',notice,
                        *roster,policy], check=True)
        observation=pair or (PairObservation(None) if journey=='integrated' else None)
        # The serial loop polls controller failures even while the guest is silent.
        def observe(name, args, marker, public):
            log = scratch/(work.name+('-returning' if name=='returning' else '')+'-memory.jsonl')
            host, peer = socket.socketpair()
            with host, peer:
                memory = Controller(8,log,work/(name+'.sock'),host,lambda: None)
                print(f'CA elastic memory: 8 GiB base, 32 GiB ceiling; telemetry: {log}',flush=True)
                port,projector=editor.connect(cleanup,project) if editor else (None,observation.filter if observation else project)
                # Only the return boot measures the two real ticks. Staging a
                # fresh site must not spend the hourly witness's time budget.
                timeout = 7200 if hourly and name=='returning' else seconds
                evidence = boot(work, image, site, name, marker, 'services',
                     observer=HERE/'tests/assurance-observer.sh', memory_mib=None,
                     cpus=SERVICES_CPUS if (journey=='integrated' or index) else 6,
                     os_phase=('restart' if name=='returning' else 'install') if reboot else None,
                     elastic=(memory,peer,guest_args),android_image=android,
                     boot_seconds=timeout+60, observer_seconds=timeout,
                     independent=True, shutdown_seconds=300 if full else 100,
                     serial_project=projector,edit_port=port,
                     observer_args=args, import_credentials=tuple(k for k in credentials if k in public), public_credentials=public)
            need(digest(image) == pin, 'image changed during observation')
            if android is not None:
                need(android_digest(android)==android_pin,'Android payload changed during observation')
            return evidence
        public = {'p0-commission-v1':policy.read_bytes(),**credentials}
        if editor or dev_driver is not None:
            if dev_driver is not None:print('CA development only, driver SHA-256:',dev_driver,flush=True)
            marker='P0_CA_DEVELOPMENT finished'
            need(observe('assurance',('journey','development'),marker,public)==marker,'development observation missing')
        elif pair is not None:
            evidence = observe('assurance',('journey','pair',pair.runner),'P0_CA_PAIRED ',public)
            pair.verify(evidence)
        elif observation:
            observation.diagnostic(observe('assurance',('journey',),'P0_CA_RESULT ',public))
        elif journey in ('rehearsal.caddy','rehearsal.openbao'):
            marker='P0_CA_SYNTHETIC '+('edge' if journey=='rehearsal.caddy' else 'raft')
            need(observe('assurance',('journey',),marker,public)==marker,'missing disposable component witness')
        elif probe_fence:
            marker='P0_CA_FENCE verified'
            need(observe('assurance',('journey','fence'),marker,public)==marker,'missing independent fence witness')
        elif timer_cut:
            staged=observe('assurance',('journey','stage-timer'),'P0_CA_BOOT_READ initial ',public)
            _,_,site_hash,boot_hash=staged.split()
            # The return boot gets no commission, first-boot or RTC credential.
            mode_arg='hourly' if hourly else 'scheduled'
            marker='P0_CA_CADENCE returning ' if hourly else 'P0_CA_BOOT_READ returning '
            returned=observe('returning',('journey',mode_arg,site_hash,boot_hash),marker,
                             {key:credentials[key] for key in ('p0-ca-journey','p0-ca-mode')})
            _,_,same,different,*ticks=returned.split()
            need(same==site_hash and different!=boot_hash,'timer did not run on the same site after reboot')
            if hourly:
                first,second=map(int,ticks)
                # Include systemd's default one-minute accuracy window after jitter.
                need(900_000_000<=first<=1_260_000_000 and 3_600_000_000<=second-first<=3_960_000_000,
                     'unexpected timer cadence')
                print('P0_CA_CADENCE verified',first,second,flush=True)
            else:
                need(not ticks,'unexpected timer evidence')
                print('P0_CA_SCHEDULED verified',flush=True)
        elif task_restore:
            initial=observe('assurance',('journey','initial'),'P0_CA_BOOT_READ initial ',public)
            first=task_cut(initial,'initial')
            original=site
            fsck(original)
            site,cut,_=cold_copy(cold_work,original,3600,recovery=(store,binding))
            returning={k:v for k,v in credentials.items() if k!='p0-ca-disposable'}
            returning['p0-ca-task-cut']=' '.join(first).encode('ascii')
            second=observe('returning',('journey','returning'),'P0_CA_BOOT_READ returning ',returning)
            task_cut(second,'returning',first)
            need(file_identity(original)==cut,'original changed during restored read')
            fsck(site)
            print('P0_CA_ASSIGNMENT_RESTORE verified',flush=True)
        elif cycling:
            database = 'MariaDB' if maria else 'OpenSearch' if index else 'PostgreSQL'
            recovery_case = 'mariadb' if maria else 'opensearch' if index else 'restore'
            extra = (recovery_case,) if restore_store is not None else ()
            if component is not None: extra=('component',)
            initial = observe('assurance',('initial',*extra),'P0_CA_BOOT_READ initial ',public)
            first = initial.split()
            need(len(first)==(6 if restore_store is not None else 5),'missing original CA history witness')
            if restore_store is not None:
                original = site
                fsck(original)
                site, cut, _ = cold_copy(cold_work,original,3600,recovery=(store,binding),compress=index)
                extra = (recovery_case,first[4])
            if component is not None:
                from component_rehearsal import offline_patch
                offline_patch(work,image,component)
            returning = observe('returning',('returning',*extra),'P0_CA_BOOT_READ returning ',{})
            second = returning.split()
            need(len(second)==len(first) and first[-1]==second[-1],'original CA history record missing or changed')
            need(first[2]==second[2] and first[3]!=second[3],'reboot did not preserve site or change boot')
            if restore_store is not None:
                need(second[4]==first[4],f'restored {database} records differ')
                need(file_identity(original)==cut,'original changed during restored boot')
                fsck(site)
                print('P0_CA_RESTORE verified',flush=True)
            else:
                print('P0_CA_REBOOT verified',flush=True)
                if component is not None: print('P0_CA_COMPONENT verified',flush=True)
        else:
            args = ('journey','scheduled') if scheduled else ('journey',) if journey else ('browser',) if browser else ()
            observe('assurance',args,'P0_CA_VERIFIED passed',public)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    parser.add_argument('--sha256', required=True)
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument('--series-plan',action='store_true',help='print the private series binding without booting')
    parser.add_argument('--series-plan-sha256',help='independently reviewed pairPlanSha256 for --series-output')
    operation.add_argument('--series-output','--pair-output',dest='pair_output',type=Path,
                           help='ten consecutive clean integrated Services sites, new receipt directory')
    parser.add_argument('--rwfs-profile',action='store_true',
                        help='development only: require SSD scratch for standalone integrated clients or OpenSearch recovery')
    parser.add_argument('--cold-scratch',type=Path,help='separate private volume for full OpenSearch cold archive and restore')
    parser.add_argument('--restore-store',type=Path,help='verify probes after encrypted restore; separate private directory for disposable custody')
    parser.add_argument('--reboot',action='store_true',help='two boots of the same Prometheus site, or stage synthetic grants before --scheduled')
    operation.add_argument('--component',type=Path,help='private Caddy 2.11.9 archive for --reboot --disruptive on the 2.11.7 test fixture')
    operation.add_argument('--browser',action='store_true',help='require the installed Chromium journey too')
    operation.add_argument('--journey',help='installed behavior ID, returning-metrics, returning-services (four SSO pairs and isolated RSS), returning-dashboard, returning-workers, returning-editors, returning-home, returning-playback, returning-household, returning-backup, returning-terminal, returning-draft, returning-corpus, returning-assignment, returning-issue or returning-decisions for disposable commissioning, or integrated for the full SSO clients')
    parser.add_argument('--mode',choices=('direct','sso'),default='sso')
    parser.add_argument('--probe-fence',action='store_true',help='after a direct manual assignment or guard check, verify withheld authority and interrupted publication on this disposable disk')
    parser.add_argument('--scheduled',action='store_true',help='require the actual installed timer for the returning operation')
    parser.add_argument('--hourly',action='store_true',help='also require the next genuine hourly activation after --scheduled --reboot')
    parser.add_argument('--disruptive',action='store_true',help='authorize only the selected disposable disruption')
    parser.add_argument('--android-image',type=Path,help='operator-supplied read-only SquashFS pinned in Services')
    parser.add_argument('--dev-phone-driver',metavar='SHA256',help='scoped diagnosis only: supply the pinned public checkout driver to the restricted client')
    parser.add_argument('--develop',metavar='NAME=SHA256',help='apply one reviewed public client file only inside a disposable OCI client; never score')
    parser.add_argument('--warm',action='store_true',help='metrics only: read additional NAME=SHA256 lines on stdin, blank line ends session')
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    need((args.pair_output is not None)==(args.series_plan_sha256 is not None),'--series-output requires --series-plan-sha256')
    if args.series_plan or args.pair_output is not None:
        need(not args.rwfs_profile and args.develop is None and not args.warm and args.dev_phone_driver is None and args.mode=='sso' and not (args.reboot or args.hourly or args.scheduled or args.probe_fence or args.cold_scratch or args.restore_store or args.disruptive),
             'private SSO qualification only')
        need(args.android_image is not None,'full qualification requires the pinned Android image')
        sys.exit(0 if paired(args.image,args.sha256,args.scratch.resolve(strict=True),args.pair_output,
                             android=args.android_image,expected_plan=args.series_plan_sha256) else 1)
    run(args.image.resolve(strict=True), args.sha256, args.scratch.resolve(strict=True),
        rwfs_profile=args.rwfs_profile,browser=args.browser,journey=args.journey,mode=args.mode,disruptive=args.disruptive,
        reboot=args.reboot,restore_store=args.restore_store,cold_scratch=args.cold_scratch,component=args.component,
        android=args.android_image,scheduled=args.scheduled,hourly=args.hourly,probe_fence=args.probe_fence,dev_driver=args.dev_phone_driver,develop=args.develop,warm=args.warm)
