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


FAILURE_PHASES = ('fixture-handoff', 'client-start', 'client-exit', 'client-timeout', 'handoff-close')


def sha256(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run_pair(image, output, fresh_site, run_case, *, expected_sha256=None, terminal=False):
    """fresh_site yields a site with a guest-observed UUID and raises on dirty teardown.

    A case returns only after its client AND its independent observers have exited
    successfully. Never serialize exception text, process output, or a handoff.
    """
    image = Path(image).resolve(strict=True)
    output = Path(output)
    cases = required_cases(terminal)
    pin = sha256(image)
    if expected_sha256 is not None and pin != expected_sha256:
        raise ValueError('image does not match the required SHA-256')
    output.mkdir(mode=0o700, exist_ok=False)
    result = dict(schema=1, tier='full-stack', authMode='sso', imageSha256=pin,
                  status='incomplete', sites=[])
    def save():
        tmp = output / '.result.tmp'
        with tmp.open('w') as f:
            json.dump(result, f, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
        tmp.replace(output / 'result.json')
    save()
    seen = set()
    for number in (1, 2):
        rows = [dict(journey=j, client=c, status='not-run') for j,c in cases]
        record = dict(number=number, siteId=None, lifecycle='starting', cases=rows)
        result['sites'].append(record); save()
        try:
            if sha256(image) != pin:
                raise ValueError('image changed')
            with fresh_site(image, number) as site:
                site_id = str(uuid.UUID(site.site_id))
                if site_id in seen or site_id == str(uuid.UUID(int=0)):
                    raise ValueError('site is not fresh')
                seen.add(site_id)
                record.update(siteId=site_id, lifecycle='ready'); save()
                for row, case in zip(rows, cases, strict=True):
                    row['status'] = 'running'; save()
                    try:
                        run_case(site, case)
                    except FixtureConflict as err:
                        # Reasons are fixed identifiers, never messages from the guest.
                        code = err.args[0] if len(err.args) == 1 else None
                        if code not in {'incompatible-profile','shared-first-use','missing-fixture','private-transport','site-owner'}:
                            raise ValueError('unclassified fixture conflict') from None
                        row.update(status='blocked', reason=code)
                    except CaseFailure as err:
                        row.update(status='failed')
                        # Serialize only a known constant, never exception text or subprocess arguments.
                        if len(err.args) == 2 and err.args[0] == 'client-exit' and known_step(case, err.args[1]):
                            row.update(phase='client-exit', step=err.args[1])
                        elif len(err.args) == 2 and err.args[0] == 'fixture-handoff' and known_handoff_step(case, err.args[1]):
                            row.update(phase='fixture-handoff', step=err.args[1])
                        else:
                            for phase in FAILURE_PHASES:
                                if err.args == (phase,):
                                    row['phase'] = phase
                                    break
                    except Exception:
                        row.update(status='failed')
                    else:
                        row.update(status='observed')
                    save()
                record['lifecycle'] = 'stopping'; save()
            record['lifecycle'] = 'clean'
        except Exception:
            record['lifecycle'] = 'failed'
            save()
            # Do not start another VM when teardown or freshness is uncertain.
            break
        save()
    complete = (len(seen) == 2 and len(result['sites']) == 2 and sha256(image) == pin and
                all(s['lifecycle'] == 'clean' and all(r['status'] == 'observed' for r in s['cases'])
                    for s in result['sites']))
    result['status'] = 'passed' if complete else 'incomplete'
    save()
    return complete
