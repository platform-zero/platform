#!/usr/bin/python3
"""Original synthetic CrowdSec detector + decision expiry/revocation, no host firewall."""
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
from pathlib import Path
import re
import time
spec = importlib.util.spec_from_file_location('a12_private',Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

SOURCE_IP='198.51.100.18'; EXPIRING_IP='198.51.100.19'; REVOCABLE_IP='198.51.100.20'
SCENARIO='p0v3/private-http-abuse'

def execute(request):
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'crowdsec' and invocation['surface'] == 'HEADLESS' and
        invocation['variant'] == 'NATIVE' and request['artifactDirectory'] == '/case',
        'Foreign CrowdSec native detector case')
    if phase == 'RESTORE': a.startup(request,['crowdsec-guard-init'])
    else: a.require(phase == 'INSTALL' and request['sourceOracle'] is None,
        'Original detector already initialized; no synthetic log replay')
    claim = a.os.environ.get('P0V3_NATIVE_CASE_CLAIM_SHA256','')
    a.require(re.fullmatch(r'[a-f0-9]{64}',claim) and
        context['crowdsecNativeMemberName'].startswith(invocation['binding']['generationId']+'-') and
        re.fullmatch(r'[a-f0-9]{64}',context['crowdsecNativeFingerprint']),
        'Native guarded detector not bound to protected case claim')
    steps = {'APPEND_SYNTHETIC_LOG','READ_ALERTS','ADD_EXPIRING_DECISION',
        'READ_DECISIONS','ADD_REVOCABLE_DECISION','REVOKE_DECISION','DENY_BOUNCER',
        'READ_ORIGINAL_HISTORY'}
    def action(name,tag,alert_id=None,decision_id=None):
        a.require(name in steps and re.fullmatch(r'[a-z][a-z0-9-]{1,63}',tag) and
            (phase == 'INSTALL' or name in ('READ_ORIGINAL_HISTORY','DENY_BOUNCER')),
            'No restored detector append or decision mutation')
        operation = 'cnq-'+a.sha((invocation['invocationId']+'\n'+name+'\n'+tag).encode())[:12]
        native=context['crowdsecNative']
        binding={'generationId':invocation['binding']['generationId'],
            'invocationId':invocation['invocationId'],'caseDirectory':context['hostCaseDirectory'],
            'caseIntentSha256':a.sha(a.protected('/case/intent.json')),
            'caseClaimSha256':claim,'serviceId':'crowdsec','phase':phase,
            'targetMemberName':context['crowdsecNativeMemberName'],
            'targetFingerprint':context['crowdsecNativeFingerprint']}
        intent={'operation':operation,'generationId':binding['generationId'],
            'memberName':binding['targetMemberName'],'invocationId':binding['invocationId'],
            'phase':phase,'action':name,'originalAlertId':alert_id,
            'originalDecisionId':decision_id,
            'sourceOracleSha256':context['sourceOracleFileSha256'] if phase == 'RESTORE' else None}
        wire={'intent':intent,'binding':binding,
            'targetIsolationProofSha256':context['targetIsolationProofSha256'],
            'ca':{'path':native['caFile'],'sha256':native['caSha256']},
            'serverLeafSha256':native['serverLeafSha256'],
            'sourceStopped':{'path':context['sourceStoppedResultFile'],
                'sha256':context['sourceStoppedResultSha256']} if phase == 'RESTORE' else None,
            'sourceStoppedProofSha256':context['sourceStoppedProofSha256'] if phase == 'RESTORE' else None,
            'responseFile':context['generationRoot'].rstrip('/')+
                '/native-qualification/'+invocation['invocationId']+'/'+operation+'.response'}
        a.case_bytes('/case',operation+'-request.json',
            (a.json.dumps(wire,separators=(',',':'),ensure_ascii=True)+'\n').encode())
        result = a.wait_broker(request,operation,'crowdsec')
        a.require(result['action'] == name and result['targetFingerprint'] ==
            context['crowdsecNativeFingerprint'] and result['targetPid'] > 1 and
            result['targetNetnsInode'] > 1 and result['nativeProcessId'] == 'guard' and
            re.fullmatch(r'[a-f0-9]{64}',result['privateBouncerResponseSha256']) and
            result['nativeSourceIp'] == SOURCE_IP,
            'No actual isolated local guard, fixed event or sealed bouncer TLS GET')
        return result
    initial_denial = action('DENY_BOUNCER','unauthorized-bouncer')
    a.require(initial_denial['unauthorizedStatus'] in (401,403) and
        initial_denial['noPrivateDecisionBody'] is True,
        'Uncredentialed native bouncer read original local decisions')
    if phase == 'INSTALL':
        append = action('APPEND_SYNTHETIC_LOG','original-log')
        a.require(re.fullmatch(r'[a-f0-9]{64}',append['sourceLogSha256']),
            'Three original synthetic 401 lines were not durably appended')
        source_alert = None
        for attempt in range(30):
            alert = action('READ_ALERTS','original-alert-'+str(attempt))
            if alert.get('alertId') and alert.get('scenario') == SCENARIO:
                source_alert=alert; break
            time.sleep(1)
        a.require(source_alert is not None and source_alert['alertId'] > 0 and
            source_alert['eventsCount'] >= 3 and source_alert['ip'] == SOURCE_IP,
            'Original three-event parser/scenario never produced a real alert')
        expiring=action('ADD_EXPIRING_DECISION','expiration-source',source_alert['alertId'])
        a.require(expiring['privateBouncerDecisionIp'] == EXPIRING_IP and
            expiring['privateBouncerActive'] is True and expiring['decisionId'] > 0,
            'Eight-second decision was not observed by an authenticated native bouncer')
        # Real monotonic elapsed time, never a changed host clock or expiry override.
        deadline=time.monotonic()+20
        expired=None
        for attempt in range(15):
            observation=action('READ_DECISIONS','expired-'+str(attempt),source_alert['alertId'],expiring['decisionId'])
            if (observation['privateBouncerDecisionIp'] == EXPIRING_IP and
                    observation['privateBouncerActive'] is False):
                expired=observation; break
            if time.monotonic() >= deadline: break
            time.sleep(1)
        a.require(expired is not None and expired['decisionId'] == expiring['decisionId'] and
            expired['realExpiryEpochSeconds'] > 1000000000,
            'Original bouncer decision did not actually expire on a real clock')
        revocable=action('ADD_REVOCABLE_DECISION','revocable-source',source_alert['alertId'])
        a.require(revocable['privateBouncerDecisionIp'] == REVOCABLE_IP and
            revocable['privateBouncerActive'] is True and revocable['decisionId'] > 0,
            'Original bouncer revocable decision never became active')
        revoked=action('REVOKE_DECISION','revocation-source',source_alert['alertId'],revocable['decisionId'])
        a.require(revoked['decisionId'] == revocable['decisionId'] and
            revoked['privateBouncerDecisionIp'] == REVOCABLE_IP and
            revoked['privateBouncerActive'] is False and revoked['revoked'] is True,
            'Original decision was not revoked by exact native ID')
        oracle={'originalAlertId':source_alert['alertId'],
            'originalLogSha256':append['sourceLogSha256'],'originalScenario':SCENARIO,
            'originalSourceIp':SOURCE_IP,'expiredDecisionId':expiring['decisionId'],
            'revokedDecisionId':revocable['decisionId']}
    else:
        oracle=request['sourceOracle']
        a.require(oracle['originalScenario'] == SCENARIO and oracle['originalSourceIp'] == SOURCE_IP,
            'Original native scenario/source oracle changed')
        restored=action('READ_ORIGINAL_HISTORY','original-history',oracle['originalAlertId'])
        a.require(restored['alertId'] == oracle['originalAlertId'] and
            restored['scenario'] == SCENARIO and restored['ip'] == SOURCE_IP and
            restored['sourceLogSha256'] == oracle['originalLogSha256'] and
            restored['expiredDecisionId'] == oracle['expiredDecisionId'] and
            restored['revokedDecisionId'] == oracle['revokedDecisionId'] and
            restored['noNewSyntheticLog'] is True and restored['noNewDecisions'] is True,
            'Original detector alert, log or decision retirement was replayed')
    return a.complete(request,oracle, {'originalAlertId':oracle['originalAlertId'],
        'originalSourceIp':SOURCE_IP,'scenario':SCENARIO,
        'realExpiredDecisionId':oracle['expiredDecisionId'],
        'realRevokedDecisionId':oracle['revokedDecisionId']},'crowdsec-native')

if __name__=='__main__': a.cli(execute)
