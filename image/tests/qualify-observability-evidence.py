"""Host-side schema/readback hook for a private disposable witness (no I/O)."""
from dataclasses import dataclass
import re

PREFIX = 'P0-OBSERVABILITY '
ROW = re.compile(PREFIX + r'prometheus-historical-samples partial '
                 r'(fresh|reboot|restored) ([1-9][0-9]{9}-([a-f0-9]{32})-[a-f0-9]{64}) ([a-f0-9]{32})')


@dataclass(frozen=True)
class Evidence:
    phase: str
    oracle: str
    boot_id: str


def project(text):
    """Exact projection after the caller's normal serial prefix removal."""
    return text if ROW.fullmatch(text) else None


def readback(rows, phase, *, fresh=None, reboot=None):
    """Require the expected stage under externally held fresh/reboot custody.

    Caller must also verify readiness, clean shutdown and independent cold recovery;
    neither the guest row nor this parser attests to those properties.
    """
    candidates = [row for row in rows if row.startswith(PREFIX)]
    match = ROW.fullmatch(candidates[0]) if len(candidates) == 1 else None
    if match is None or match[1] != phase:
        raise ValueError('Missing, duplicated or foreign observability evidence')
    observed = Evidence(phase, match[2], match[4])
    if phase == 'fresh':
        valid = fresh is None and reboot is None and match[3] == observed.boot_id
    else:
        valid = (isinstance(fresh, Evidence) and fresh.phase == 'fresh' and fresh.oracle == observed.oracle
                 and match[3] == fresh.boot_id and fresh.boot_id != observed.boot_id)
        if phase == 'reboot':
            valid = valid and reboot is None
        else:
            valid = (valid and isinstance(reboot, Evidence) and reboot.phase == 'reboot'
                     and reboot.oracle == fresh.oracle
                     and reboot.boot_id not in (fresh.boot_id, observed.boot_id))
    if not valid:
        raise ValueError('Original observability evidence or distinct boot is not bound')
    return observed
