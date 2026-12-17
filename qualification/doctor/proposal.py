"""Evidence-bound runbook rehearsal. Never execute remediation or grant approval."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import doctor
from doctor import require, digest, pin


def propose(incident,baseline,run,cut):
    """Only the known, controlled Grafana path interruption has a rollback recipe."""
    require(pin(run) and pin(cut))
    doctor.compare(baseline,incident)
    before=baseline['observed']
    symptoms=incident['observed']
    require(doctor.explain(baseline,before['utc'])['finding']=='native-ready')
    require(doctor.explain(incident,symptoms['utc'])['finding']=='dependency-path-failed')
    require(symptoms['http']=='http-5xx')
    body=dict(schema=1,run=run,release=incident['release'],baseline=baseline['id'],
              incident=incident['id'],recoveryPoint=cut,scope='disposable-only',
              runbook='restore-grafana-test-network-v1',
              preconditions=['fresh-fixture','same-boot','original-namespace-pinned',
                             'exact-injected-rule-owned','baseline-connected'],
              alternatives=['database-listener','private-routing','name-resolution'],
              change='Withdraw only the transient rule created by this fixture.',
              compatibility='No application, database, credential or image changes.',
              expected='Consumer TCP path restored; native recovery may lag.',
              verification=['postgres-tcp','native-health','independent-editor-access'],
              abort='Discard the disposable fixture on identity mismatch. Never repeat setup.',
              productionAuthorized=False)
    return dict(body,id=digest(body))


def evaluate(proposal,receipt,records):
    """Use only a separately checked, completed disposable controller run."""
    require(receipt['clean'] is True and receipt['telemetry'] is True and receipt['releaseCredit'] is False)
    require(receipt['release']==proposal['release'] and receipt['run']==proposal['run'])
    require(receipt['observations']=={name:doctor.validate(r)['id'] for name,r in records.items()})
    require(digest(proposal)==digest(propose(records['outage'],records['baseline'],receipt['run'],records['baseline']['id'])))
    # The recovery point here is the pre-injection observation of a temporary
    # network path. It is not a backup or evidence of write-preserving rollback.
    last=records['outage']
    for name in ('restored','afterpressure','signin','final'):
        row=records[name]
        doctor.compare(last,row)
        require(row['observed']['postgres_tcp']=='connected')
        last=row
    require(records['signin']['witness']=='issuer-navigation-failed')
    require(last['witness']=='editor-verified' and
            doctor.explain(last,last['observed']['utc'])['finding']=='native-ready')
    return dict(proposal=proposal['id'],scope='disposable-only',path=records['restored']['id'],
                nativeAndRole=last['id'],productionAuthorized=False)
