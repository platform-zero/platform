"""Join time-bounded, independently signed evidence. No live or release admission."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from attest import verify
from inventory import fingerprint, require, checked, PIN
import history


def contract(coverage, source):
    if source=='workplace':
        return coverage['native']
    if source=='browser' or source=='android':
        return {key:row for key,row in coverage['journeys'].items()
                if (row['client']=='stock-android')==(source=='android')}
    raise ValueError('unsupported source')


def validate_client(coverage,source,payload):
    cases=contract(coverage,source)
    require(set(payload)=={'run','checks'})
    checked(PIN,payload['run'])
    rows=payload['checks']
    require(type(rows) is dict and rows.keys()<=cases.keys())
    for key,row in rows.items():
        require(type(row) is dict and set(row)=={'outcome','witnesses'})
        require(row['outcome'] in ('observed','failed','blocked','unavailable','uncertain'))
        witnesses=cases[key]['witnesses'] if source!='workplace' else cases[key]['requires']
        # A bare exit code is never an application success. Do not synthesize
        # witnesses from earlier summary-only qualification receipts.
        require(type(row['witnesses']) is list and len(row['witnesses'])==len(set(row['witnesses']))
                and set(row['witnesses'])<=set(witnesses))
        if row['outcome']=='observed':
            require(witnesses and set(row['witnesses'])==set(witnesses))


def join(inv,coverage,services_binding,sample,client_binding,observations,now):
    source=client_binding.source
    require(services_binding.source=='services' and services_binding.ttl<=120)
    require(services_binding.site==client_binding.site and services_binding.release==client_binding.release)
    require(services_binding.inventory==client_binding.inventory==coverage['inventory']==fingerprint(inv))
    require(services_binding.policy==client_binding.policy==fingerprint(coverage))
    require(services_binding.public_key!=client_binding.public_key)
    server=verify(services_binding,sample,now,lambda data:history.validate(inv,data))
    data=server['payload']
    require(data['utc']==server['utc'])
    observed={}
    if observations is not None:
        client=verify(client_binding,observations,now,lambda p:validate_client(coverage,source,p))
        require(abs(client['utc']-server['utc'])<=120)
        observed=client['payload']['checks']
    return report(inv,coverage,data,source,observed)


def report(inv,coverage,data,source,observed):
    """Pure interpretation, also used for synthetic negative controls."""
    history.validate(inv,data)
    products=coverage['products']
    faults=history.findings(data)
    impact={}
    for name,product in products.items():
        local=set(product['units'])
        dependencies={u for p in product['providers'] for u in products[p]['units']}
        dependencies.update(u for n in local for u in inv['units'][n]['requires'])
        impact[name]=(local & faults.keys(),(dependencies-local) & faults.keys())
    checks={}
    for key,spec in contract(coverage,source).items():
        outcome=observed.get(key,{}).get('outcome','missing')
        local,affected=impact[spec['service']]
        shared={unit:sorted(p for p,(_,deps) in impact.items() if unit in deps) for unit in affected}
        if outcome in ('missing','unavailable','blocked'):
            check='establish-client-coverage'
        elif outcome=='uncertain':
            check='reconcile-without-replay'
        elif local or affected:
            check='compare-independent-service-witnesses'
        elif outcome=='failed':
            check='check-client-route-and-authentication'
        else:
            check='none'
        checks[key]=dict(behavior=outcome,localFindings=sorted(local),dependencyConsumers=shared,
                         nextCheck=check,cause='undetermined')
    return dict(schema=1,sample=fingerprint(data),source=source,checks=checks,
                providerRuntimeFindings={p:sorted(impact[p][0]) for p in coverage['providers']},
                qualificationCredit=False)
