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
_tabs = json.loads((Path(__file__).resolve().parents[1]/'journey_core/tab-stages.json').read_bytes())
TAB = tuple(_tabs['common'][:4])
RETURN_VIEWS = ('return-verification','return-offline','return-error','return-onboarding','return-chats',
                'return-app','return-browser','return-launcher','return-permission','return-other','return-no-tree')
LIVEKIT_PHONE = ('media-inputs','issuer-enrollment','emulator-media-start','phone-signin','room-invite',
                 'call-lobby','bidirectional-media','remote-hangup','client-close',
                 'phone-homeserver-entry','phone-secure-custom-tab','phone-issuer-return','phone-device-recovery',
                 # The call client has 32 slots. Use the generic issuer-return
                 # stage for chats, an unknown foreground, or no UI tree.
                 *('phone-'+stage for stage in TAB),
                 'phone-return-verification','phone-return-offline','phone-return-error','phone-return-onboarding',
                 'call-permissions','phone-return-app','phone-return-browser','phone-return-launcher',
                 'phone-return-permission','call-join','call-connected',
                 'phone-invitation','phone-accept','peer-lobby','peer-admission')
_rows = json.loads(Path(__file__).with_name("failure-steps.json").read_bytes())
_steps = {(name, "web"): tuple(label for _,label in rows) for name,rows in _rows.items()}
if set(_steps) != {(app, 'web') for app in ('seafile', 'sogo', 'planka', 'donetick', 'keycloak',
                                            'jupyter-notebook', 'firefly-iii', 'onlyoffice', 'forgejo', 'erpnext')} or not all(
        0 < len(steps) <= 32 and len(set(steps)) == len(steps) and
        all(re.fullmatch("[a-z][a-z-]{0,39}", s) for s in steps) for steps in _steps.values()):
    raise ValueError("invalid client step catalog")


# Installed-only labels are phase files, never exit codes from another client.
_installed={('firefly-iii','web'):('starter-list','starter-row'),
            ('wikijs','web'):('member-a','member-b','nonmember','publish','search','edit','authors','denial','logout')}
_gateway = tuple(json.loads((Path(__file__).resolve().parents[1]/'journey_core/gateway-steps.json').read_bytes()))
if not (0<len(_gateway)<=32 and len(set(_gateway))==len(_gateway) and
        all(re.fullmatch('[a-z][a-z-]{0,39}',s) for s in _gateway)):
    raise ValueError('invalid gateway step catalog')
_steps[('prometheus','web')] = _steps[('node-exporter','web')] = _steps[('searxng','web')] = _gateway
_installed[('mailserver','web')] = ('owner-signin','reader-signin','outsider-signin','nonmember-signin',
    'compose','send','sent-reopen','inbox','mime','outsider','exclusion')
_installed[('element','web')] = ('chat-start','chat-issuer','chat-mas','chat-consent','chat-home','chat-key',
    'chat-account','chat-warm','chat-reader','chat-outsider','chat-create','chat-invite','chat-accept','chat-send',
    'chat-reply','chat-denial','chat-finish','chat-receipt')
_installed[('mastodon','web')] = ('start','owner-oidc','reader-oidc','outsider-oidc','nonmember-oidc',
    'compose','publish','recipient-open','recipient-reply','reply-submit','reply-request','reply-status','reply-finish','reply-server-error','reply-client-error','reply-unexpected','reply-json','reply-response','reply-feed','reply-render','reply-reopen',
    'nonrecipient','account-return','excluded','logout')
_installed[('firefly-iii','web-importer')] = ('start','owner-signin','owner-first-use','peer-signin','peer-first-use',
    'starter-list','starter-row','submit-wallet','opening-balance','member-login','other-login','member-consent',
    'upload','independent-consent','job-denial','configure','column-roles','conversion','submission','duplicate',
    'logout','ledger-read','peer-denial')
_steps[('grafana','web')] = ('start','editor-signin','dashboard-import','viewer-signin','saved-dashboard',
    'rendered-series','viewer-readback','viewer-denial','editor-readback','warm-and-excluded',
    'excluded-signin','original-dashboard','title-update','separate-signouts')
_steps[('homeassistant','web')] = ('setup','resident-signin','initial-dashboard','trigger','observer-signin',
    'live-transition','recorder-readback','native-denial','reader-account','warm-readback','excluded-account',
    'excluded-callback','separate-signouts','issuer-signout','native-session-retention','open-native-signout',
    'confirm-native-signout','native-session-ended','fresh-issuer-prompt',
    'reopen-dashboard','check-signed-out-dashboard','choose-site-account','warm-dashboard','warm-state','warm-timestamp','excluded-document','excluded-api','excluded-providers')
_steps[('homeassistant','stock-android')] = ('paired-browser','emulator-start','welcome','discovery','address',
    'connect','authorize','device-confirmation','registration','phone-trigger','phone-transition','phone-resume',
    'phone-recorded','browser-readback',
    'welcome-launch','welcome-no-tree','welcome-other-activity','welcome-no-button',
    'welcome-keyguard','welcome-launcher','welcome-permission','welcome-system-ui','welcome-foreground-relaunch',
    'profile-no-tree','profile-not-foreground','profile-dashboard-retained',
    'profile-unconfirmed-member','profile-no-signout','profile-other-view','profile-connection-error',
    'dashboard-navigation','dashboard-controls')
_steps[('livekit','stock-android')] = LIVEKIT_PHONE
_steps[('livekit','web')] = ('media-inputs','launch','caller-signin','caller-identity','caller-device',
    'callee-signin','visitor-signin','room-create','room-invite','room-accept','room-denial','observe',
    'caller-lobby','caller-admission','callee-lobby','callee-admission','bidirectional-media','checkpoint',
    'sfu-denial','remote-mute','remote-unmute','remote-leave','browser-close',
    'caller-menu','caller-choice','caller-widget','callee-open','callee-widget',
    'visitor-issuer','visitor-mas','visitor-consent','visitor-home')
_steps[('seafile','stock-android')] = ('apk-admission','emulator-start','paired-browser','share-fixture',
    'chrome-setup','outsider-denial','chrome-trust','phone-download','uncached-revocation',
    'chrome-native','phone-upload','browser-digest','outsider-listing',
    *(role+'-'+phase for role in ('outsider','reader','owner')
      for phase in ('open','address','chrome','issuer','resume')),'chrome-no-tree','chrome-reset','seadroid-reset','revoke-grant')
_steps[('element','stock-android')] = ('issuer-enrollment','emulator-start','emulator-adb','emulator-boot',
    'emulator-exited','emulator-settings','emulator-install','homeserver-entry',
    'secure-custom-tab','issuer-return','device-recovery','encrypted-room-invite',
    'message-decryption','reply-and-denial','reply-checkpoint','reply-duplicate','reply-missing',*TAB,
    *(s for s in RETURN_VIEWS if s not in ('return-chats','return-other','return-no-tree','return-permission')),
    'reply-proposal','reply-preview','reply-draft','proposal-ambiguous')
_steps[('jellyfin','web')] = ('setup','member-signin','member-playback','resume-signin','resume-playback',
    'visitor-denial','issuer-denial','warm-and-signouts','excluded-account','excluded-device-challenge','excluded-callback','excluded-native-denial',
    'excluded-open','excluded-close','original-position','saved-position','reset-position','member-signout')
_steps[('jellyfin','stock-android')] = ('media-inputs','paired-browser','emulator-start','phone-connect',
    'quick-connect','issuer-approval','phone-library','decoded-playback','player-pause','player-seek',
    'player-stop','web-resume','web-resume-identity','web-resume-control','web-resume-clock',
    'web-resume-decode','web-resume-denial','phone-server-field','phone-server-submit',
    'phone-server-signin','phone-server-unreachable','phone-server-address',
    'phone-server-still-entry','phone-server-no-signin-controls',
    'phone-server-dns','phone-server-tls','phone-server-timeout',
    'emulator-adb','emulator-boot','emulator-browser','emulator-settings','emulator-install')


if any(not 0 < len(row) <= 32 or len(set(row)) != len(row) for row in _steps.values()):
    raise ValueError('invalid client exit codes')


# A separate range keeps the original per-journey exit codes stable, even
# when a journey has filled all 32 slots. Never decode these for web clients.
_steps[('mastodon','stock-android')] = ('issuer-enrollment','emulator-start','phone-signin','phone-post','web-readback',
    'server-chooser','server-address','server-lookup','server-next','browser-prompt','browser-issuer','native-return',
    'native-permission','native-chooser','native-confirm','native-browser','native-app','native-other')
DEVICE_STAGES = ('apk-admission','emulator-adb','emulator-boot','emulator-exited','emulator-browser',
           'browser-signature','browser-install','browser-role','browser-resolution',
           'emulator-settings','emulator-trust','emulator-install','trust-security','trust-credentials',
           'trust-install','trust-ca','trust-confirm','trust-pin','trust-field','trust-focus','trust-documents','trust-file','trust-return',
           'trust-settings','trust-systemui','trust-picker','trust-other',
           'trust-source','trust-storage','trust-copy','trust-index','template-lock','template-stop','template-clean',
           'template-start','template-env','template-setup','template-seal','template-entry','template-runtime','template-trust','template-readback',
           'chrome-native','chrome-setup','chrome-trust','chrome-no-tree','chrome-security',
           'chrome-terms','chrome-welcome','chrome-first-run','chrome-unrecognized','chrome-system',
           'chrome-launcher','chrome-search','chrome-decline')
MEDIA_STAGES = ('call-no-tree','call-dialog','call-waiting','call-request','call-requester',
                'call-lobby-controls','call-mic-only','call-camera-only','call-after-grants',
                'call-end-peer','call-end-overlay','call-end-unusable','call-end-ambiguous')


def phone_stages(app):
    yield from DEVICE_STAGES
    if app=='livekit':yield from MEDIA_STAGES
    if app=='jellyfin':
        yield from ('phone-paired','phone-user-menu','phone-sign-out','phone-signed-out','phone-collection',
                    'phone-detail','library-no-app','library-not-signed-in','library-webview','library-native',
                    'server-geometry','server-focus','server-type','library-ambiguous','library-geometry',
                    'permission-denial','app-welcome','ambiguous-item','ambiguous-folder','ambiguous-play','folder-captions','folder-links','folder-no-link',
                    'logout-still-menu','logout-login','logout-selector','logout-other','logout-no-app')
    if app=='element':
        yield from json.loads((Path(__file__).resolve().parents[1]/'journeys/element/reply-stages.json').read_bytes())
    if app=='seafile':yield 'chrome-after-clear'
    if app in ('element','livekit','seafile','mastodon'):
        yield from _tabs['tls']
        client='element' if app=='livekit' else app
        for label in _tabs['common']+_tabs[client]:
            yield 'phone-'+label if app=='livekit' else label
    if app in ('element','livekit'):
        yield from ('chat-paired','chat-account','chat-sessions','chat-session-row','chat-revoke','chat-retired')
    if app=='mastodon':
        yield from ('social-paired','social-account','social-applications','social-revoke','social-retired',
                    'social-submit','social-reopen','social-denial')
    if app=='seafile':
        yield from ('share-owner','share-download-library','share-upload-library','share-upload-files',
                    'share-reader','share-outsider','share-handoff')
        for label in _steps[('seafile','web')]:
            if label.startswith('grant-'):yield 'share-'+label
        yield 'revoked-request'
        yield from ('files-paired','share-withdraw-upload','files-authority','files-counts','files-binding','files-age',
                    'files-logout','files-body','files-unauthorized','files-denied','files-route','files-server','files-status')
    # Keep new milestones at the end so existing exit assignments stay fixed.
    if app=='homeassistant':
        yield from ('address-focus','address-confirm','device-code','device-issuer','device-callback','device-submit')
    if app in ('element','livekit'):
        yield from ('enroll-issuer','enroll-mas','enroll-consent','enroll-home','enroll-subject','enroll-device-key')
    if app=='mastodon':yield from ('enroll-start','enroll-issuer','enroll-callback','enroll-subject')
    if app=='seafile':yield from ('withdraw-before','withdraw-row','withdraw-submit','withdraw-receipt','withdraw-readback')


def codec(case,labels):
    # Keep the original per-case codes. Shared labels are allocated once on
    # both sides of the pinned runner; only names are persisted or reported.
    # Never reuse confinement refusal (119), runtime errors or signal exits.
    codes={label:_BASE+i for i,label in enumerate(labels)}
    if case[1]=='stock-android':
        extra=dict.fromkeys(label for label in phone_stages(case[0]) if label not in codes)
        slots=(*range(_BASE+32,119),*range(3,_BASE))
        # Keep old codes stable. Further labels travel only in the bounded
        # client-phase file with generic failure, never in runtime exit slots.
        codes.update(dict.fromkeys(extra,1))
        codes.update(zip(extra,slots))
    if not all(re.fullmatch('[a-z][a-z-]{0,39}',label) for label in codes):
        raise ValueError('invalid diagnostic label')
    return codes,{code:label for label,code in codes.items() if code!=1}


_codecs={case:codec(case,labels) for case,labels in _steps.items()}


def step_case(case):
    return case in _steps


def step_exit(case, label):
    if type(label) is not str or case not in _codecs:return 1
    return _codecs[case][0].get(label,1)


def client_step(case, returncode):
    if type(returncode) is not int or case not in _codecs:return None
    return _codecs[case][1].get(returncode)


def issuer_failure(label):
    return isinstance(label,str) and re.fullmatch(
        r'(entry|login|otp|rotate|manual|enroll|verify|continue|profile) (timeout|duplicate|clock|error)',label) is not None


def known_step(case, label):
    return type(label) is str and (label in _installed.get(case,()) or
        (case in _codecs and label in _codecs[case][0]) or
        (case==('planka','web') and label in tuple('setup-'+s for s in BOARD_SETUP)))


QBT_GUEST = ('qbt-policy','qbt-guest-nic','qbt-custody','qbt-guest-edge','qbt-guest-mail','qbt-wire')
QBT_HOST = ('qbt-detach', 'qbt-old-forward', 'qbt-host-edge', 'qbt-host-mail')
BOARD_SETUP = ('callback-authority','callback-cookie','callback-state','callback-transaction',
               'callback-code','issuer','binding','account','session','notice')


DRAFT_FAILURES=('draft-profile','draft-endpoint','draft-tls','draft-login','draft-examine',
                'draft-search','draft-flags','draft-close')


def known_handoff_step(case, label, phase='fixture-handoff'):
    if type(label) is not str:
        return False
    if phase=='handoff-close' and case==('sogo','web'):
        return label in ('missing-guest-witness', 'draft-uid-mismatch', *DRAFT_FAILURES)
    if phase=='handoff-close' and case[0] in {'element','forgejo','kopia'} and label=='missing-guest-witness':
        return True
    if case == ('qbittorrent','web'):
        return label in (QBT_GUEST+QBT_HOST if phase=='fixture-handoff' else QBT_GUEST)
    return phase=='fixture-handoff' and case in {('homeassistant','web'), ('homeassistant','stock-android')} and label in HA_HANDOFF
