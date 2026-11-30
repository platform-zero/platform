"""Hub-only v2 cold/UI join. Internal record != appliance verdict. Never enroll or spawn.

Notebook-readback consumes predecessor() with pins from the selected v2 Case,
NOT pins read from a fixture next to the record. Returns only commitments.
"""
from pathlib import Path
import os
import re
import runpy
import stat

cold = runpy.run_path(str(Path(__file__).with_name('guest_jupyterhub_cold.py')))
need,pack,sha,decode = (cold[k] for k in ('need','pack','sha','decode'))
PHASES,ROLES = cold['PHASES'],cold['ROLES']
CASE = 'jupyterhub--workflow--web--browser'

def pin(v): return isinstance(v,str) and re.fullmatch(cold['HEX'],v)


def private(path):
    need(path.is_absolute() and path.parent.resolve(strict=True)==path.parent)
    st=path.parent.stat(); need(st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as f:
        s=os.fstat(f.fileno()); need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=65536)
        b=f.read(65537); need(len(b)==s.st_size); return b


def save(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def people(sitepin,site):
    need(pin(sitepin) and sitepin==sha(pack(site)) and set(site['subjects'])==set(ROLES))
    subs=[site['subjects'][r] for r in ROLES]; need(len(set(subs))==3 and all(re.fullmatch(cold['UID'],s) for s in subs))
    return sha(pack([sitepin,*subs]))


def actions(phase):
    need(phase in PHASES)
    return {'begin','start-alice','stop-alice',*('login-'+r for r in ROLES)} | (
        {'start-bob','retire-bob','quota-outsider','create','rename','execute','save',*(k+'-'+r for r in ROLES for k in ('change','enroll','redeem'))} if phase=='install' else set())


def check_intents(root,phase,binding):
    expected={'hub-'+phase+'-'+action+'.intent' for action in actions(phase)}
    need(set(p.name for p in root.glob('hub-'+phase+'-*.intent'))==expected and all(private(root/k)==(binding+'\n').encode() for k in expected))


def recovery(root,phase,sitepin,disk,fs_uuid,previous,check_site):
    """Before releasing *any* recovery login, observe this still-cold target itself."""
    need(phase in PHASES[1:] and pin(previous)); site=decode(private(root.parent/'site-custody.json'))
    who=people(sitepin,site); prior_phase=PHASES[PHASES.index(phase)-1]
    raw=private(root/(prior_phase+'.sealed')); need(sha(raw)==previous); s=decode(raw)
    need(s['schema']=='p0-hub-ui-cold-1' and s['phase']==prior_phase and s['site']==sitepin and s['fs']==fs_uuid and s['original']['people']==who)
    observed=cold['disk_state'](disk,fs_uuid,site,s['original'],check_site)
    need(observed=={'dbSha256':s['db'],'rawSha256':s['original']['hash'],'users':s['users'],'inodes':s['inodes'],'originalFiles':s['originalFiles']})
    return s['original']


def seal(root,phase,sitepin,disk,fs_uuid,case_intent,previous,check_site):
    # Called by cycle with its actual post-shutdown disk. Recovery compares every
    # immutable field, not the SQLite page hash (Hub can update last_activity).
    need(phase in PHASES and pin(case_intent) and (previous is None)==(phase=='install'))
    site=decode(private(root.parent/'site-custody.json')); binding=people(sitepin,site)
    check_intents(root,phase,binding); ui=decode(private(root/(phase+'.ui')))
    need(set(ui)=={'name','id','count','people'} and ui['people']==binding)
    target=cold['disk_state'](disk,fs_uuid,site,ui,check_site)
    original={**ui,'hash':target['rawSha256']}; users=target['users']; inodes=target['inodes']
    record={'schema':'p0-hub-ui-cold-1','phase':phase,'site':sitepin,'intent':case_intent,'original':original,
            'users':users,'inodes':inodes,'originalFiles':target['originalFiles'],'db':target['dbSha256'],'fs':fs_uuid,'previous':previous}
    if previous is not None:
        pred=private(root/(PHASES[PHASES.index(phase)-1]+'.sealed'));need(pin(previous) and sha(pred)==previous)
        last=decode(pred);need(all(last[k]==record[k] for k in ('schema','site','fs','original','users','inodes','originalFiles')))
    raw=pack(record);save(root/(phase+'.sealed'),raw);return sha(raw)


def predecessor(root, *, phase, case_result_sha256, install_result_sha256, expected_site_sha256):
    """Read a controller-admitted Hub predecessor; never take paths/URLs from its JSON.
    root is the selected absolute v2 case directory; hashes come from the caller's
    admitted case, including the original install result even on recovery.
    """
    need(phase in PHASES and all(pin(p) for p in (case_result_sha256,install_result_sha256,expected_site_sha256)))
    top=decode(private(root/'case-intent.json'));need(top['case']==CASE and top['origin']=='https://notebooks.p0.home.arpa/' and top['mode']=='scoped-appliance-browser')
    hr=root/'vm'/'jupyterhub';site=decode(private(root/'vm'/'site-custody.json'));who=people(expected_site_sha256,site)
    prev=first=None
    for p in PHASES[:PHASES.index(phase)+1]:
        f='reboot-check.json' if p=='reboot' else p+'-result.json';raw=private(root/f);h=sha(raw);r=decode(raw)
        if p==phase: need(h==case_result_sha256)
        if p=='install': need(h==install_result_sha256)
        intent=private(root/(('first-use' if p=='install' else p)+'-intent.json')); ip=decode(intent)
        need(ip['phase']==('first-use' if p=='install' else p) and ip['caseIntentSha256']==sha(private(root/'case-intent.json')) and
             ip['invocationId']==top['invocationId']==r['invocationId'] and r['phaseIntentSha256']==sha(intent) and
             r['case']==CASE and r['phase']==('reboot' if p=='reboot' else p.upper()) and r['siteOracleSha256']==expected_site_sha256)
        if p!='install':need(ip['installResultSha256']==install_result_sha256)
        if p=='restore':need(r['sourceInstallSha256']==install_result_sha256 and pin(r['stoppedSourceSha256']))
        sealed=private(hr/(p+'.sealed'));key=sha(sealed);s=decode(sealed)
        need(key==r['strictUiWitnessSha256'] and s['schema']=='p0-hub-ui-cold-1' and s['phase']==p and s['previous']==prev and
             s['site']==expected_site_sha256 and s['intent']==sha(intent) and s['original']['people']==who and pin(s['db']))
        check_intents(hr,p,who)
        if first is None: first=s
        need(all(first[k]==s[k] for k in ('original','users','inodes','originalFiles','fs')));prev=key
    return {'service':'jupyterhub','siteSha256':expected_site_sha256,'phase':phase,'installResultSha256':install_result_sha256,
            'caseResultSha256':case_result_sha256,'recordSha256':sha(pack(first['original'])),'notebookSha256':first['original']['hash']}
