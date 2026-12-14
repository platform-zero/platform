"""Decode only fixed, case-specific failing client stages; never decode client output."""
import json
import re
from pathlib import Path

_BASE = 40
HA_HANDOFF = ('ha-auth-plan','ha-commissioning','ha-image','ha-native-providers','ha-subject-store',
              'ha-prerequisites','ha-private-endpoint','ha-actor-offer','ha-export-custody','ha-wire',
              'ha-image-inventory','ha-image-inspect','ha-image-format','ha-image-mismatch',
              'ha-service-inactive','ha-container-missing','ha-inspect-access','ha-inspect-resource',
              'ha-service-oom','ha-service-signal','ha-service-exit','ha-service-timeout',
              'ha-service-dependency','ha-service-clean-exit','ha-container-runtime','ha-container-entrypoint',
              'ha-service-disk','ha-service-db','ha-service-permission','ha-service-tls','ha-service-memory','ha-service-config')
TAB = ('tab-transport','tab-authority','tab-issuer','tab-consent')
RETURN_VIEWS = ('return-verification','return-offline','return-error','return-onboarding','return-chats',
                'return-app','return-browser','return-launcher','return-permission','return-other','return-no-tree')
LIVEKIT_PHONE = ('media-inputs','issuer-enrollment','emulator-media-start','phone-signin','room-invite',
                 'call-lobby','bidirectional-media','remote-hangup','client-close',
                 'phone-homeserver-entry','phone-secure-custom-tab','phone-issuer-return','phone-device-recovery',
                 *('phone-'+stage for stage in TAB+RETURN_VIEWS))
_rows = json.loads(Path(__file__).with_name("failure-steps.json").read_bytes())
_steps = {(name, "web"): tuple(label for _,label in rows) for name,rows in _rows.items()}
if set(_steps) != {('seafile','web'), ('sogo','web'), ('planka','web'), ('donetick','web'), ('keycloak','web'), ('jupyter-notebook','web')} or not all(
        0 < len(steps) <= 32 and len(set(steps)) == len(steps) and
        all(re.fullmatch("[a-z][a-z-]{0,39}", s) for s in steps) for steps in _steps.values()):
    raise ValueError("invalid client step catalog")


_steps[('grafana','web')] = ('start','editor-signin','dashboard-import','viewer-signin','saved-dashboard',
    'rendered-series','viewer-readback','viewer-denial','editor-readback','warm-and-excluded')
_steps[('homeassistant','web')] = ('setup','resident-signin','initial-dashboard','trigger','observer-signin',
    'live-transition','recorder-readback','native-denial','reader-account','warm-readback','excluded-account',
    'excluded-callback','separate-signouts','issuer-signout','native-session-retention','open-native-signout',
    'confirm-native-signout','native-session-ended','fresh-issuer-prompt',
    'reopen-dashboard','check-signed-out-dashboard','choose-site-account')
_steps[('homeassistant','stock-android')] = ('paired-browser','emulator-start','welcome','discovery','address',
    'connect','authorize','device-confirmation','registration','member-profile','phone-trigger','browser-readback',
    'welcome-launch','welcome-no-tree','welcome-other-activity','welcome-no-button',
    'welcome-keyguard','welcome-launcher','welcome-permission','welcome-system-ui','welcome-foreground-relaunch',
    'profile-navigation','profile-no-tree','profile-not-foreground','profile-dashboard-retained',
    'profile-unconfirmed-member','profile-no-signout','profile-other-view','profile-connection-error','profile-webview',
    'dashboard-navigation','dashboard-sidebar','dashboard-controls')
_steps[('livekit','stock-android')] = LIVEKIT_PHONE
_steps[('seafile','stock-android')] = ('apk-admission','emulator-start','paired-browser','share-fixture',
    'outsider-login','outsider-denial','reader-login','phone-download','uncached-revocation',
    'owner-login','phone-upload','browser-digest','browser-close',
    *(role+'-'+phase for role in ('outsider','reader','owner')
      for phase in ('reset','open','address','chrome','issuer','resume')))
_steps[('element','stock-android')] = ('issuer-enrollment','emulator-start','homeserver-entry',
    'secure-custom-tab','issuer-return','device-recovery','encrypted-room-invite',
    'message-decryption','reply-and-denial',*TAB,*RETURN_VIEWS)
_steps[('jellyfin','web')] = ('setup','member-signin','member-playback','resume-signin','resume-playback',
    'visitor-denial','issuer-denial','warm-and-signouts','excluded-account','excluded-device-challenge','excluded-callback','excluded-native-denial',
    'excluded-open','excluded-close')
_steps[('jellyfin','stock-android')] = ('media-inputs','paired-browser','emulator-start','phone-connect',
    'quick-connect','issuer-approval','phone-library','decoded-playback','player-pause','player-seek',
    'player-stop','web-resume','web-resume-identity','web-resume-control','web-resume-clock',
    'web-resume-decode','web-resume-denial','phone-server-field','phone-server-submit',
    'phone-server-signin','phone-server-unreachable','phone-server-address',
    'phone-server-still-entry','phone-server-no-signin-controls')


def step_case(case):
    return case in _steps


def step_exit(case, label):
    steps = _steps.get(case, ())
    return _BASE + steps.index(label) if type(label) is str and label in steps else 1


def client_step(case, returncode):
    steps = _steps.get(case, ())
    if type(returncode) is int and _BASE <= returncode < _BASE + len(steps):
        return steps[returncode - _BASE]
    return None


def known_step(case, label):
    return type(label) is str and (label in _steps.get(case, ()) or
        (case==('planka','web') and label in tuple('setup-'+s for s in BOARD_SETUP)))


QBT_GUEST = ('qbt-policy','qbt-guest-nic','qbt-custody','qbt-guest-edge','qbt-guest-mail','qbt-wire')
QBT_HOST = ('qbt-detach', 'qbt-old-forward', 'qbt-host-edge', 'qbt-host-mail')
BOARD_SETUP = ('callback-authority','callback-cookie','callback-state','callback-transaction',
               'callback-code','issuer','binding','account','session','notice')


def known_handoff_step(case, label, phase='fixture-handoff'):
    if type(label) is not str:
        return False
    if phase=='handoff-close' and case[0] in {'element','forgejo','kopia'} and label=='missing-guest-witness':
        return True
    if case == ('qbittorrent','web'):
        return label in (QBT_GUEST+QBT_HOST if phase=='fixture-handoff' else QBT_GUEST)
    return phase=='fixture-handoff' and case in {('homeassistant','web'), ('homeassistant','stock-android')} and label in HA_HANDOFF
