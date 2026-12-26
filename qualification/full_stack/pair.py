"""Execute required journeys serially. Only the site context owns VM lifecycle."""
import hashlib
import json
import os
import re
import uuid
from pathlib import Path

from catalog import required_cases
from failure_steps import known_step, known_handoff_step


class FixtureConflict(Exception):
    """The case cannot use this site's fixtures without changing its contract."""


class CaseFailure(Exception):
    """Host-side boundary where an attempt failed; carries no subprocess output."""

    def diagnostic(self, case):
        if len(self.args) not in (1, 2) or any(type(v) is not str for v in self.args):
            return {}
        phase = self.args[0]
        if phase not in FAILURE_PHASES:
            return {}
        if len(self.args) == 1:
            return dict(phase=phase)
        step = self.args[1]
        if ((phase in ('client-exit', 'client-timeout') and known_step(case, step)) or
                (phase in ('fixture-handoff', 'handoff-close') and known_handoff_step(case, step, phase))):
            return dict(phase=phase, step=step)
        return {}


FAILURE_PHASES = ('fixture-handoff', 'client-start', 'client-exit', 'client-timeout', 'handoff-close')


def sha256(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


# Fixed acceptance policy, not a CLI override. Keep the existing pair entry
# points so there is no alternate, shorter qualification path.
QUALIFICATION_SITES = 10
# Resource contract is part of the reviewed Services plan, never a CLI override.
SERVICES_CPUS = 10
COMMISSION_SECONDS = 8100


def services_events(*, missing_phones=False):
    """Canonical redacted stream for both live observation and offline review."""
    from journey_registry import behavior, binding
    template = False
    for case in required_cases(True):
        key = behavior(case, False, binding(case, 'sso', integrated=True))['id']
        phone = case[1]=='stock-android'
        if phone and missing_phones:
            yield f'P0_CA_CASE {key} unavailable'
            continue
        yield f'P0_CA_CASE {key} running'
        if phone:
            if not template:
                yield 'CA Android template ready'
                template = True
            yield 'CA Android clone retired'
        if key in ('prometheus.query-window','node-exporter.scrape-exporter'):
            yield 'P0_CA_CASE provider.keycloak-auth-gateway passed'
        yield f'P0_CA_CASE {key} passed'


def services_record(identity, runner):
    return [*services_events(), f'P0_CA_PAIRED {identity} {runner}']


def pair_binding(cases, public_domain, pin, android_pin=None):
    from plan import digest, runner_digest
    runner = runner_digest()
    profile = 'integrated-domain' if public_domain else 'integrated-sso'
    inputs = ['fresh-series', QUALIFICATION_SITES, profile, cases, runner, pin]
    fields = {}
    if not public_domain:
        if not isinstance(android_pin,str) or not re.fullmatch('[a-f0-9]{64}',android_pin):
            raise ValueError('private series requires pinned Android media')
        fields = dict(executor='services', androidSha256=android_pin, vcpus=SERVICES_CPUS,
                      commissioningSeconds=COMMISSION_SECONDS, siteStorage='nonrotational')
        inputs.append(fields)
    elif android_pin is not None:
        raise ValueError('unexpected Services media for domain transport')
    return dict(runnerSha256=runner, requiredSites=QUALIFICATION_SITES, **fields, pairPlanSha256=digest(inputs))


def run_pair(image, output, fresh_site, run_case, *, expected_sha256=None, android_pin=None, expected_plan=None, public_domain=False):
    """fresh_site yields a site with a guest-observed UUID and raises on dirty teardown.

    A case returns only after its client AND its independent observers have exited
    successfully. Never serialize exception text, process output, or a handoff.
    """
    image = Path(image).resolve(strict=True)
    output = Path(output)
    cases = required_cases(True)
    pin = sha256(image)
    if expected_sha256 is not None and pin != expected_sha256:
        raise ValueError('image does not match the required SHA-256')
    def current_binding():
        return pair_binding(cases, public_domain, pin, android_pin)
    binding = current_binding()
    if not public_domain and expected_plan != binding['pairPlanSha256']:
        raise ValueError('private qualification plan not approved')
    output.mkdir(mode=0o700, exist_ok=False)
    result = dict(schema=3 if public_domain else 4, **binding, tier='datamancy-sso-same-link' if public_domain else 'full-stack',
                  authMode='sso', imageSha256=pin, status='incomplete', sites=[])
    if public_domain:
        from domain_mux import PUBLIC, LOCAL, witnessed_hosts
        result['offLan'] = False
    def save():
        tmp = output / '.result.tmp'
        with tmp.open('w') as f:
            json.dump(result, f, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
        tmp.replace(output / 'result.json')
    save()
    seen = set()
    for number in range(1, QUALIFICATION_SITES + 1):
        rows = [dict(journey=j, client=c, status='not-run') for j,c in cases]
        record = dict(number=number, siteId=None, lifecycle='starting', cases=rows)
        result['sites'].append(record); save()
        try:
            if sha256(image) != pin or current_binding() != binding:
                raise ValueError('qualification inputs changed')
            with fresh_site(image, number) as site:
                identity = uuid.UUID(site.site_id)
                site_id = str(identity)
                if identity.version != 4 or site_id != site.site_id or site_id in seen:
                    raise ValueError('site is not fresh')
                if not public_domain:
                    # Persist actual allowlisted observations, never a synthesized success trace.
                    events = [*site.events, site.completion]
                    if events != services_record(site_id, binding['runnerSha256']):
                        raise ValueError('invalid Services evidence')
                    record['events'] = events
                seen.add(site_id)
                record.update(siteId=site_id, lifecycle='ready'); save()
                for row, case in zip(rows, cases, strict=True):
                    row['status'] = 'running'; save()
                    before=site.domain_snapshot() if public_domain else {}
                    try:
                        run_case(site, case)
                        if public_domain and case!=('qbittorrent','web'):
                            after=site.domain_snapshot()
                            used=witnessed_hosts(case,before,after)
                            if used is None:
                                raise CaseFailure('client-exit')
                            row['publicTlsHosts']=sorted(used&PUBLIC)
                            row['privateTlsHosts']=sorted(used&LOCAL)
                        elif public_domain:
                            row['terminalPrivate']=True
                    except FixtureConflict as err:
                        # Reasons are fixed identifiers, never messages from the guest.
                        code = err.args[0] if len(err.args) == 1 else None
                        if code not in {'incompatible-profile','shared-first-use','missing-fixture','private-transport','site-owner'}:
                            raise ValueError('unclassified fixture conflict') from None
                        row.update(status='blocked', reason=code)
                    except CaseFailure as err:
                        row.update(status='failed')
                        # Serialize only a known constant, never exception text or subprocess arguments.
                        row.update(err.diagnostic(case))
                    except Exception:
                        row.update(status='failed')
                    else:
                        row.update(status='failed' if getattr(site,'usable',True) is False else 'observed')
                    if public_domain and row['status']!='observed':
                        after=site.domain_snapshot()
                        row['attemptedTlsHosts']=sorted(name for name in PUBLIC|LOCAL if after.get(name,0)>before.get(name,0))
                    save()
                    # A lost observer cannot re-offer committed actors or dispatch
                    # the remaining cases. Even clean ACPI exit is not a pass.
                    if getattr(site,'usable',True) is False:
                        record['reason'] = 'observer-wire-unavailable'
                        raise RuntimeError('case wire lost; remaining clients not run')
                record['lifecycle'] = 'stopping'; save()
            record['lifecycle'] = 'clean'
        except Exception:
            record['lifecycle'] = 'failed'
            save()
            # Do not start another VM when teardown or freshness is uncertain.
            break
        save()
        if any(row['status']!='observed' for row in rows):
            # Finish the site's diagnostics, but never skip a failed site and
            # start another installation in the same qualification attempt.
            break
    complete = (current_binding() == binding and
                len(seen) == len(result['sites']) == QUALIFICATION_SITES and sha256(image) == pin and
                all(s['lifecycle'] == 'clean' and all(r['status'] == 'observed' for r in s['cases'])
                    for s in result['sites']))
    result['status'] = 'passed' if complete else 'incomplete'
    save()
    return complete
