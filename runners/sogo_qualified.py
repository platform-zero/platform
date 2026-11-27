"""Fixed protected SOGo browser child: original DAV/mail draft/attachment, no callback Boolean."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports/effects')
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess

HELPER_SHA256 = '1cd9ab4c56c178dbed68f7d50540f860e774c59651f28cc1e376d414f0354561'
PROBE_SHA256 = '88bd07b21ef77ee94ac8247efa3b739dd5513fa0b3aebd2ae584f5f71b224cee'
helper = Path(__file__).with_name('mail_social_qualified.py')
if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest() != HELPER_SHA256:
    raise SystemExit('SOGo original browser dependency changed')
import mail_social_qualified as common


def observe(context, identity, phase, root, nonce, day, original_draft=None):
    common.need(phase in ('INSTALL', 'RESTORE') and re.fullmatch(r'[0-9a-f]{12}', nonce) and
                re.fullmatch(r'[0-9]{8}', day))
    credential = json.loads(common.private(context['sogoUsersFile']))
    common.need(set(credential) == {'alice', 'bob', 'outsider'} and
                re.fullmatch(r'[a-f0-9]{64}', credential['alice']))
    attachment = Path(context['originalMailAttachmentFile'])
    original_bytes = common.private(attachment)
    media_sha = common.digest(original_bytes)
    common.need(media_sha == context['originalMailAttachmentSha256'])
    tls = context['hostTls']
    common.need(identity['sourceDeployment'] == json.loads(common.private(context['manifest']['path']))['name'] and
                identity['sourceRecipeSha256'] == common.digest(common.private(context['manifest']['path'])) and
                identity['originalServedLeafReceiptSha256'] == context['selectedServedLeafReceiptSha256'] and
                identity['originalLeafSha256'] == tls['leafSha256'] and
                context['sourceLeafSha256'] == tls['leafSha256'] and
                common.digest(common.private(tls['caFile'])) == context['caSha256'],
                'Selected SOGo browser must use original current-CID graph issuer')
    intent = None
    if phase == 'INSTALL':
        intent = root / 'sogo-original-draft.intent.json'
        # BEFORE Java's first compose POST, retained on interruption/lost ACK.
        common.save(intent, {'sourceGenerationId': identity['sourceGenerationId'],
            'sourceDeployment': identity['sourceDeployment'], 'nonce': nonce,
            'originalAttachmentSha256': media_sha})
    else:
        common.need(original_draft is not None and
                    re.fullmatch(r'[A-Za-z0-9_-]{1,128}', original_draft))
    q = {'mode': 'canonical', 'phase': phase, 'directory': str(root),
         'browser': context['tools']['chromium']['path'],
         'address': identity['caddyIp'], 'caPem': common.private(tls['caFile']).decode(),
         'leafSha256': tls['leafSha256'], 'spki': tls['spkiSha256Base64'],
         'nonce': nonce, 'day': day, 'password': credential['alice'],
         'outsiderPassword': credential['outsider'],
         'originalAttachmentFile': str(attachment), 'originalAttachmentSha256': media_sha}
    if phase == 'INSTALL':
        q['intentSha256'] = common.digest(common.private(intent))
    else:
        q['originalDraftId'] = original_draft
    # Browser and Python are already inside the selected QClient netns.  The
    # shared HOST_NATIVE nsenter helper is intentionally not usable here.
    tools = context['tools']
    java, chromium, probe = (common.tool(tools[k]) for k in ('java', 'chromium', 'probe'))
    jars = [common.tool(item) for item in tools['jars']]
    common.need(tools['probe']['sha256'] == PROBE_SHA256 and len(jars) == 4 and
                len(set(jars)) == 4 and chromium == q['browser'] and
                identity['clientPid'] == __import__('os').getpid())
    result = subprocess.run([java, '-Djava.io.tmpdir=' + str(root), '--class-path', ':'.join(jars), probe],
                            input=json.dumps(q, separators=(',', ':')).encode(), capture_output=True, timeout=360,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                                 'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD': '1'})
    common.need(result.returncode == 0 and 0 < len(result.stdout) <= 8192,
                'Original pinned QClient browser uncertain; never replay draft write')
    proof = json.loads(result.stdout)
    common.need(proof['nonce'] == nonce and proof['phase'] == phase and
                proof['calendarVisible'] is True and proof['contactVisible'] is True and
                proof['keyboardCompose'] is True and proof['draftReadback'] is True and
                proof['foreignDavDenied'] is True and
                proof['originalAttachmentSha256'] == media_sha and
                proof['draftIdSha256'] == common.digest(proof['draftId'].encode()) and
                (phase != 'RESTORE' or proof['draftId'] == original_draft))
    artifacts = {}
    for name in ('sogo-original-calendar.png', 'sogo-original-contact.png',
                 'sogo-original-draft.png', 'sogo-original-outsider-denial.png',
                 'sogo-original-attachment.bin'):
        data = common.private(root / name, 8 * 1024 * 1024)
        common.need(data.startswith(b'\x89PNG\r\n\x1a\n') if name.endswith('.png') else
                    common.digest(data) == media_sha)
        artifacts[name] = common.digest(data)
    if intent is not None:
        artifacts[intent.name] = common.digest(common.private(intent))
    return proof, artifacts
