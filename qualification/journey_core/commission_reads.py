"""One disposable commissioning exercise, never a fallback for installed reads."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import time

from fresh import (CUMULATIVE, HERE, METRICS, RUN, channel, gateway_cases, launch,
                   observer, observer_credentials, required_cases, resolve, scoped_script, suites)
from gateway_grants import ACTORS, CORPUS, IDENTITY, SITE, PLAN, GRANTS, ROLES, FIXTURES, admit, binding, enroll, read_grant, unique
from failure_steps import client_step
from pair import CaseFailure
from actions import case_suite
from catalog import case_roster
import workspace_case as workspace
import home_case as house
import collaboration
import chore_case as chore
import desk_case as desk
import finance_case as finance
import social_case as social
import delivery_case as delivery
import board_case as board
import mas_case as chat
import handbook_case as handbook
import files_case as files
import media_case as media
import kopia_case as backup
from decision_case import Console as guard
import draft_case as draft
import transfer_case as terminal
from contextlib import nullcontext
import dashboard_case as dashboard
import rss_case

FULL_READS = (*METRICS,CORPUS,IDENTITY)
BATCHES = {'returning-metrics':METRICS,'returning-services':(*FULL_READS,rss_case.KEY),
           'returning-dashboard':(dashboard.KEY,),'returning-workers':tuple(workspace.CAST),
           'manual-files':(files.FILES,),'manual-files-phone':(files.PHONE,),'manual-office':(files.OFFICE,),'manual-handbook':(handbook.KEY,),'manual-board':(board.KEY,),'manual-chat':(chat.KEY,),'manual-chat-phone':(chat.PHONE,),'manual-guard':(guard.KEY,),'manual-call':(chat.CALL,),'manual-call-phone':(chat.MOBILE,),'manual-delivery':(delivery.KEY,),'manual-social':(social.KEY,),'manual-social-phone':(social.PHONE,),'manual-expense':(finance.EXPENSE,),'manual-import':(finance.IMPORT,),
           'manual-collaboration':(collaboration.KEY,),'manual-task':(chore.KEY,),'manual-desk':(desk.KEY,),
           'returning-draft':(draft.KEY,),'returning-home':(house.KEY,),'manual-home-phone':(house.PHONE,),'manual-media-phone':(media.PHONE,),'returning-playback':(media.KEY,),
           'returning-household':(house.KEY,media.KEY),'returning-backup':(backup.KEY,), 'returning-terminal':(terminal.KEY,),
           'returning-editors':(dashboard.KEY,*workspace.CAST)}


APPLICATIONS={op.KEY:op for op in (guard,house,media,draft,terminal,collaboration,chore,desk,social,delivery,board,chat,handbook,*files.LIBRARIES.values(),*finance.LEDGERS.values())}
MANUAL={guard.KEY:guard.OP,**{k:op.OP for k,op in files.LIBRARIES.items()},handbook.KEY:handbook.OP,board.KEY:board.OP,chat.KEY:chat.OP,chat.PHONE:chat.PHONE_OP,**chat.CALLS,delivery.KEY:delivery.OP,social.KEY:social.OP,social.PHONE:social.PHONE_OP,**{k:op.OP for k,op in finance.LEDGERS.items()},terminal.KEY:'isolated-tags-once',house.PHONE:'pair-phone-once',media.PHONE:'pair-playback-once',
        collaboration.KEY:'bounded-collaboration',chore.KEY:'complete-task-once',desk.KEY:desk.OP}
NO_TIMER={backup.KEY,*MANUAL}
CLIENT_STAGE={*chat.CASTS,collaboration.KEY,chore.KEY,social.KEY,delivery.KEY,board.KEY,handbook.KEY,*files.LIBRARIES,*finance.LEDGERS}


def enrolled(home,uid,key,site,now,*,hourly=False,fixture=True,draft_epoch=None):
    path = home/'enrolled.json'
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as stream:
        meta = os.fstat(stream.fileno())
        if (not uid or meta.st_uid!=uid or meta.st_mode!=stat.S_IFREG|0o600 or
                meta.st_nlink!=1 or not 0<meta.st_size<=4096):
            raise PermissionError('untrusted enrollment')
        roles = json.loads(stream.read(4097),object_pairs_hook=unique)
    users=json.loads((SITE/'inputs/identity-realm.json').read_bytes())['users']
    if key==backup.KEY:
        record=backup.scope()
        if (set(roles)!=set(backup.CAST) or record['site']!=site or hourly or
                roles['owner']['subject']!=record['subjects'][0] or 'subject' in roles['outsider']):
            raise PermissionError('wrong verification handoff')
        roles['outsider']['subject']=record['subjects'][1]
        raw=json.dumps(dict(roles,binding=record,boot=backup.c.BOOT.read_text().strip(),until=now+3600)).encode()
        backup.admit(raw)
        return raw
    if key in workspace.CAST or key in (house.KEY,media.KEY,draft.KEY,*MANUAL):
        if key in workspace.CAST:cast,record=workspace.CAST[key],workspace.scope(key)
        elif key==house.PHONE:
            cast,record=house.household(key)[1],house.scope(key)
        elif key in chat.CASTS:cast,record=chat.CASTS[key],chat.bind(key)
        elif key==social.PHONE:cast,record=social.PHONE_CAST,social.scope(key)
        elif key==media.PHONE:
            cast,record=media.household(key)[1],media.scope(key=key)
            record['asset']=roles.pop('asset')
        else:
            operation=APPLICATIONS[key]
            cast=operation.CAST
            if key in finance.LEDGERS:
                record=operation.bind(roles.pop('seed'))
                if record['accounts']!=roles.pop('accounts'):raise PermissionError('finance account identity mismatch')
            elif key in (board.KEY,handbook.KEY):
                record=operation.scope()
                if roles.pop('native')!=record['native']:raise PermissionError('application actor mismatch')
            elif key in files.LIBRARIES:record=operation.bind(commissioned=True)
            elif key==delivery.KEY:record=delivery.bind()
            elif key==draft.KEY:
                initial=roles.pop('initial')
                if type(draft_epoch) is not int or set(initial)!={'tag','uid','prior'}:raise PermissionError('missing private draft seed')
                prior=initial['prior']
                record=draft.initial(draft_epoch,initial['tag'],draft.number(initial['uid'].encode('ascii')),
                                     None if prior is None else draft.number(prior.encode('ascii')))
            else:record=operation.scope()
            if key==media.KEY:record['asset']=roles.pop('asset')
        if set(roles)!=set(cast) or record['site']!=site:raise PermissionError('wrong actor handoff')
        for role,name in cast.items():
            subject,=[u['id'] for u in users if u['username']==name]
            console=(key in (guard.KEY,chore.KEY,desk.KEY) and role=='owner') or (key in (finance.EXPENSE,social.KEY) and role=='nonmember')
            if console and roles[role].pop('subject')!=subject:raise PermissionError('console subject mismatch')
            if set(roles[role])!={'user','password','secret'}:raise PermissionError('wrong actor projection')
            roles[role]['subject']=subject
        if key in MANUAL:
            if hourly:raise PermissionError('manual operation only')
            from ca_custody import BOOT
            roles.update(boot=BOOT.read_text().strip(),operation=MANUAL[key])
        raw=json.dumps(dict(roles,binding=record,until=now+(7200 if hourly else 3600))).encode()
        if key in workspace.CAST:workspace.admit(raw,key)
        elif key==house.PHONE:house.admit(raw,key=key)
        elif key==media.PHONE:media.admit(raw,key=key)
        elif key in (chat.PHONE,chat.MOBILE):chat.phone_admit(raw,key=key)
        elif key==chat.CALL:chat.call_admit(raw)
        elif key==chat.KEY:chat.admit(raw)
        elif key==social.PHONE:social.phone_admit(raw,key=key)
        else:operation.admit(raw)
        return raw
    if key==dashboard.KEY:
        if set(roles)!={'uid',*dashboard.ROLES}:raise PermissionError('invalid dashboard handoff')
        subjects=[]
        for name in dashboard.NAMES:
            subject,=[u['id'] for u in users if u['username']==name]
            subjects.append(subject)
        asset,_=dashboard.stored(roles.pop('uid'),subjects)
        record=dict(dashboard.scope(),subjects=subjects,**asset)
        if record['site']!=site:raise PermissionError('wrong dashboard site')
        raw=json.dumps(dict(roles,binding=record,until=now+(7200 if hourly else 3600))).encode()
        dashboard.admit(raw)
        return raw
    if set(roles)!=set(ROLES):
        raise PermissionError('unexpected enrollment')
    # Pin subjects from the original disposable roster, independently of the
    # browser and of the live issuer records checked at each returning read.
    expected = (FIXTURES if fixture else ACTORS)[key]
    for role,name in zip(ROLES,expected):
        console = key==IDENTITY and role=='owner'
        if set(roles[role])!=({'user','password','secret','subject'} if console else {'user','password','secret'}):
            raise PermissionError('unexpected actor projection')
        subject,=[user['id'] for user in users if user['username']==name]
        if console and roles[role]['subject']!=subject:
            raise PermissionError('account console subject mismatch')
        roles[role]['subject']=subject
    # Only the explicitly requested cadence test needs two activations an
    # hour apart. Set one absolute expiry on enrollment, never on delivery.
    grant = dict(roles,site=site,journey=key,planSha256=hashlib.sha256(PLAN.read_bytes()).hexdigest(),
                 until=now+(7200 if hourly else 3600))
    admit(grant,key,site,now,fixture=fixture)
    return json.dumps(grant).encode()


def transfer(source,target,site,now,*,hourly=False,request='returning-metrics'):
    keys = BATCHES[request]
    if NO_TIMER.intersection(keys):raise PermissionError('manual verification only')
    # Cross-filesystem move. Publish both accounts together; failure consumes
    # this disposable site. Never replace, renew, or retry a fenced grant.
    if os.geteuid() or os.path.lexists(target): raise PermissionError('occupied timer handoff')
    meta=source.lstat()
    if meta.st_uid or meta.st_mode!=stat.S_IFDIR|0o700 or set(source.iterdir())!={source/(key+'.json') for key in keys}:
        raise PermissionError('untrusted timer handoff')
    pending=target.with_name(target.name+'.pending')
    pending.mkdir(mode=0o700)
    for key in keys:
        path=source/(key+'.json')
        data,_=read_grant(path)
        grant=json.loads(data,object_pairs_hook=unique)
        if key in workspace.CAST:
            if workspace.admit(data,key)!=workspace.scope(key):raise PermissionError('changed worker assignments')
        elif key in (rss_case.KEY,dashboard.KEY,house.KEY,media.KEY,draft.KEY):
            operation={op.KEY:op for op in (dashboard,house,media,draft,rss_case)}[key]
            if operation.admit(data)['site']!=site:raise PermissionError('wrong operation site')
        else:
            admit(grant,key,site,now,fixture=True)
        if grant['until']<=now+(5400 if hourly else 1500): raise PermissionError('insufficient remaining grant lifetime')
        with os.fdopen(os.open(pending/path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o400),'wb') as stream:
            stream.write(data)
        path.unlink()
    source.rmdir()
    pending.rename(target)


# Only the actors whose journey actually uses the account console need
# profile access. Resolve group ancestry and composite roles at the issuer;
# template role declarations alone do not establish effective access.
CONSOLE_USERS={guard.KEY:('guardoperator',),social.KEY:('socialwriter','socialexcluded'),finance.EXPENSE:('ledgerwriter','ledgerdenied'),desk.KEY:('deskwriter',),dashboard.KEY:('dashviewer','dashdenied'),
               collaboration.KEY:('fjcollab','fjexcluded'),chore.KEY:('tasklead',),
               house.KEY:('homewebresident','homewebexcluded'),workspace.HUB:('alice',),
               media.KEY:('mediawebviewer','mediawebexcluded')}
PROFILE_SQL=b"""BEGIN READ ONLY; SET LOCAL statement_timeout='5s';
WITH RECURSIVE actor AS (
 SELECT u.id,u.realm_id FROM public.user_entity u JOIN public.realm r ON u.realm_id=r.id
 WHERE r.name='p0v3' AND r.enabled AND u.enabled AND u.username=:'name' AND u.id=:'id'
 AND u.service_account_client_link IS NULL),
memberships(grp) AS (
 SELECT m.group_id FROM public.user_group_membership m JOIN actor u ON u.id=m.user_id
 UNION SELECT g.parent_group FROM memberships s JOIN public.keycloak_group g ON g.id=s.grp
 WHERE g.parent_group IS NOT NULL),
assigned(rid) AS (
 SELECT m.role_id FROM public.user_role_mapping m JOIN actor u ON u.id=m.user_id
 UNION SELECT m.role_id FROM public.group_role_mapping m JOIN memberships g ON g.grp=m.group_id),
allroles(rid) AS (
 SELECT rid FROM assigned UNION SELECT m.child_role FROM public.composite_role m JOIN allroles a ON a.rid=m.composite)
SELECT EXISTS(SELECT FROM allroles s JOIN public.keycloak_role k ON k.id=s.rid JOIN public.client b ON b.id=k.client
 WHERE b.realm_id=a.realm_id AND b.client_id='account' AND k.name IN ('view-profile','manage-account'))
FROM actor a; ROLLBACK;"""


def check_profiles(keys):
    from uuid import UUID
    required={name for key in keys for name in CONSOLE_USERS.get(key,())}
    if not required:return
    users=json.loads((SITE/'inputs/identity-realm.json').read_bytes(),object_pairs_hook=unique)['users']
    for name in sorted(required):
        subject,=[u['id'] for u in users if u['username']==name and u['enabled'] is True]
        if str(UUID(subject))!=subject:raise PermissionError('invalid console identity')
        command=['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw','-v','ON_ERROR_STOP=1',
                 '-U','postgres','-d','keycloak','-v','name='+name,'-v','id='+subject]
        if sp.run(command,input=PROFILE_SQL,capture_output=True,timeout=12,check=True).stdout!=b't\n':
            raise PermissionError('required account-console access not established')


def commission(inventory,request):
    # No qualification credit. The full and scoped reader pairs are disjoint.
    if (request not in ('returning-corpus',*BATCHES) or os.path.lexists(GRANTS) or
            Path(os.environ['CREDENTIALS_DIRECTORY'],'p0-ca-journey').read_bytes()!=request.encode()):
        raise PermissionError('not an empty disposable operator fixture')
    cut=Path(os.environ['CREDENTIALS_DIRECTORY'])/'p0-ca-timer-cut'
    staging_request=cut.read_bytes() if cut.exists() else None
    if staging_request not in (None,b'stage-v1',b'hourly-v1'):
        raise PermissionError('invalid timer staging request')
    hourly=staging_request==b'hourly-v1'
    site = (SITE/'site-id').read_text().strip()
    corpus = request=='returning-corpus'
    full = request=='returning-services'
    if full:
        publisher=rss_case.scope()
        rss_case.observe(publisher)
    keys = (CORPUS,) if corpus else tuple(k for k in BATCHES[request] if k!=rss_case.KEY)
    applications={**APPLICATIONS,dashboard.KEY:dashboard,backup.KEY:backup,house.PHONE:house,media.PHONE:media,social.PHONE:social,**dict.fromkeys(chat.CASTS,chat)}
    draft_epoch=draft.empty() if draft.KEY in keys else None
    delivery_binding=delivery.bind() if delivery.KEY in keys else None
    original={}
    if guard.KEY in keys:original[guard.KEY]=guard.scope()
    if board.KEY in keys:original[board.KEY]=board.scope(initial=True)
    if handbook.KEY in keys:original[handbook.KEY]=handbook.scope()
    for key in keys:
        if key in files.LIBRARIES:
            original[key]=files.LIBRARIES[key].bind()
            if key==files.PHONE:files.devices(False)
    if staging_request and NO_TIMER.intersection(keys):raise PermissionError('no custody transfer')
    for key in keys:
        if key==house.PHONE:house.scope(key);house.ready(key=key)
        elif key==media.PHONE:
            original[key]=media.scope(key=key);media.phone_devices(original[key])
        elif key in chat.CASTS:original[key]=chat.preflight(key)
        elif key in (board.KEY,handbook.KEY):applications[key].empty()
        elif key==chore.KEY:chore.scope();chore.empty()
        elif key==desk.KEY:desk.scope();desk.inventory()
        elif key in finance.LEDGERS:applications[key].empty()
        elif key==social.KEY:social.inventory(social.scope())
        elif key==social.PHONE:
            original[key]=social.scope(key);social.phone_inventory(original[key]);social.phone_tokens(original[key],paired=False)
        elif key in applications and key!=backup.KEY:applications[key].scope()
        if key in workspace.CAST:workspace.scope(key)
    check_profiles(keys)
    if CORPUS in keys:
        from private_corpus import verify
        verify(fixture=full)
    targets = {}
    for key in keys:
        if key in applications or key in workspace.CAST:row,=[r for r in inventory if r['id']==key]
        else:row,_ = gateway_cases(inventory,key)
        case,spec = resolve(row,not corpus)
        targets[case] = key,spec
    if corpus:
        if staging_request or spec.suite!='searxng':
            raise PermissionError('invalid corpus rehearsal')
        script = scoped_script(spec)
        credentials,_ = observer_credentials({case:spec.suite},False,False)
        cases = tuple(targets)
    else:
        fixtures = suites(True)
        script = RUN/'operators'
        observer(script,fixtures,installed_sso=not os.path.lexists('/run/p0-ca-first-boot'),**CUMULATIVE)
        credentials,_ = observer_credentials(fixtures,True,False)
        cases = required_cases(True)
    if backup.KEY in keys:credentials['p0-ca-kopia-window']=b'disposable-manual-v1'
    if terminal.KEY in keys:
        if keys!=(terminal.KEY,) or cases[-1]!=('qbittorrent','web'):raise PermissionError('terminal operation must be last')
        credentials['p0-qbt-bridge']=(HERE/'terminal_local.py').read_bytes()
    grants = {}
    with channel(script,credentials,terminal_only=terminal.KEY in keys) as session:
        if not corpus: session.ready()
        for index,case in enumerate(cases):
            if case not in targets:
                session.advance(index,False)
                continue
            key,spec = targets[case]
            if key in grants:
                raise ValueError('repeated operator')
            suite=spec.suite if corpus else case_suite(case,spec.suite,True,True)
            with (session.terminal_transport() if key==terminal.KEY else nullcontext()), session.handoff(index,suite,scoped=corpus) as env:
                if key==terminal.KEY:terminal.isolated()
                env.update(PW_JOURNEY_SITE=session.origin_profile)
                try:
                    mode='commission-full-corpus' if full and key==CORPUS else 'commission'
                    command=['node',HERE/'gateway-client.cjs',mode,key,*spec.args]
                    if key in workspace.CAST:
                        command=['node',HERE.parent/'journeys/jupyterhub/installed.cjs','commission',key]
                    elif key in applications:
                        env.update(spec.settings,PW_CASE_ROSTER=case_roster(case,**CUMULATIVE))
                        if key in CLIENT_STAGE:env['PW_FULL_FAILURE_STEP']=case[0]
                        script_name='web.cjs' if key in chat.CASTS else 'installed.cjs'
                        if key==guard.KEY:script_name='sso.cjs'
                        product='element' if key in chat.CALLS else case[0]
                        command=['node',HERE.parent/'journeys'/product/script_name,'commission']
                    launch(command,env=env,
                           timeout=spec.seconds,check=True,stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
                except sp.CalledProcessError as exc:
                    if key in CLIENT_STAGE:
                        from actions import timed_out_step
                        raise CaseFailure('client-exit',timed_out_step(env,case)) from None
                    raise CaseFailure('client-exit',client_step(case,exc.returncode)) from None
                except sp.TimeoutExpired:
                    if key in CLIENT_STAGE:
                        from actions import timed_out_step
                        step=timed_out_step(env,case)
                        if step:raise CaseFailure('client-timeout',step) from None
                    raise CaseFailure('client-timeout') from None
                grants[key] = enrolled(Path(env['PW_SITE']),session.client_uid(),key,site,int(time.time()),hourly=hourly,fixture=not corpus,draft_epoch=draft_epoch)
                if key==delivery.KEY:delivery.commissioned(delivery_binding,json.loads(grants[key])['binding'])
                if key in files.LIBRARIES:
                    binding=json.loads(grants[key])['binding']
                    if not binding['defaults'] or dict(binding,defaults=[])!=original[key]:
                        raise PermissionError('Files identities changed during commissioning')
                elif key in chat.CASTS:
                    binding=json.loads(grants[key])['binding']
                    if binding!=dict(original[key],mas=binding['mas']):raise PermissionError('changed Matrix actors')
                elif key==media.PHONE:
                    binding=json.loads(grants[key])['binding']
                    if binding!=dict(original[key],asset=binding['asset']):raise PermissionError('changed playback actors')
                    media.phone_devices(binding)
                elif key in original and json.loads(grants[key])['binding']!=original[key]:
                    raise PermissionError('application identities changed during enrollment')
    if set(grants)!=set(keys):
        raise RuntimeError('incomplete commission')
    # enrolled() supplies subjects from the original realm, not the client.
    # Pin those independently of each future grant, before any delivery.
    for key,data in grants.items():
        if key in workspace.CAST:workspace.enroll(json.loads(data)['binding'])
        elif key in applications:applications[key].enroll(json.loads(data)['binding'])
        else:enroll(key,binding(json.loads(data)),fixture=not corpus)
    if full:
        rss_case.enroll(publisher)
        grants[rss_case.KEY]=json.dumps(dict(binding=publisher,until=min(json.loads(g)['until'] for g in grants.values()))).encode()
    # The installed process has no previous OTP in memory. Never resubmit one.
    time.sleep(62 if backup.KEY in keys else 31)
    staging = RUN/'delivery'
    staging.mkdir(mode=0o700)
    for key,data in grants.items():
        with os.fdopen(os.open(staging/(key+'.json'),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o400),'wb') as stream:
            stream.write(data)
    # A slow full install can outlast the timer's first interval. A dedicated
    # two-boot rehearsal stages only short-lived synthetic grants, never the
    # mailbox, initial credential or an unconsumed login from an older run.
    if staging_request:
        transfer(staging,SITE/'.ca-timer-cut',site,int(time.time()),hourly=hourly,request=request)
    else:
        staging.rename(GRANTS)
    return 0
