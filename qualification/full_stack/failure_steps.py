"""Decode only fixed, case-specific failing client stages; never decode client output."""
import json
import re
from pathlib import Path

_BASE = 40
HA_HANDOFF = ('ha-auth-plan','ha-commissioning','ha-image','ha-native-providers','ha-subject-store')
LIVEKIT_PHONE = ('media-inputs','issuer-enrollment','emulator-media-start','phone-signin','room-invite',
                 'call-lobby','bidirectional-media','remote-hangup','client-close')
_rows = json.loads(Path(__file__).with_name("failure-steps.json").read_bytes())
_steps = {(name, "web"): tuple(label for _,label in rows) for name,rows in _rows.items()}
if set(_steps) != {('seafile','web'), ('sogo','web'), ('planka','web')} or not all(
        0 < len(steps) <= 24 and len(set(steps)) == len(steps) and
        all(re.fullmatch("[a-z][a-z-]{0,39}", s) for s in steps) for steps in _steps.values()):
    raise ValueError("invalid client step catalog")


_steps[('livekit','stock-android')] = LIVEKIT_PHONE


def step_case(case):
    return case in _steps


def step_exit(case, label):
    return _BASE + _steps[case].index(label) if known_step(case, label) else 1


def client_step(case, returncode):
    steps = _steps.get(case, ())
    if type(returncode) is int and _BASE <= returncode < _BASE + len(steps):
        return steps[returncode - _BASE]
    return None


def known_step(case, label):
    return type(label) is str and label in _steps.get(case, ())


def known_handoff_step(case, label):
    return case in {('homeassistant','web'), ('homeassistant','stock-android')} and type(label) is str and label in HA_HANDOFF
