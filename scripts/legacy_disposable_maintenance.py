"""Fixed normal 5/7 runner bridge; clearance requires controller receipt custody."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from disposable_test_run import CleanupBlocked, MaintenanceState, _read

_REASON = re.compile(r'[a-z][a-z0-9._-]{0,119}\Z')
_SHA = re.compile(r'[a-f0-9]{64}\Z')


class LegacyMaintenanceClient:
    def __init__(self, controller):
        self._controller = Path(controller)
        if not self._controller.is_absolute():
            raise CleanupBlocked('legacy-maintenance-controller-must-be-absolute')

    def _request(self, workspace, operation, *, generation=None, enrollment_sha256=None, cause=None,
                 expected_request_sha256=None):
        workspace = Path(workspace)
        if not workspace.is_absolute() or workspace.resolve(strict=True) != workspace:
            raise CleanupBlocked('invalid-legacy-maintenance-workspace')
        cmd = [str(self._controller), 'release', 'legacy-disposable-maintenance', operation, str(workspace)]
        if operation == 'reconcile':
            cmd += [generation, enrollment_sha256, cause]
        # A read-only check has a short watchdog. Reconciliation holds the workspace
        # lock until the controller exits; the controller owns per-command bounds and
        # original waits. An earlier outer timeout could kill it mid-isolation/removal.
        deadline = {'timeout': 20} if operation == 'check' else {}
        try:
            result = subprocess.run(cmd, check=False, capture_output=True, **deadline,
                                    env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
                                         'JAVA_HOME': '/usr/lib/jvm/java-21-openjdk-amd64'})
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CleanupBlocked('legacy-maintenance-controller-unavailable') from error
        if result.returncode != 0 or not 0 < len(result.stdout) <= 8192:
            reason = ('legacy-maintenance-dispatch-refused' if operation == 'check'
                      else 'legacy-maintenance-reconcile-result-unconfirmed')
            raise CleanupBlocked(reason)
        try:
            def unique_object(pairs):
                result = dict(pairs)
                if len(result) != len(pairs):
                    raise ValueError('duplicate key')
                return result
            reply = json.loads(result.stdout, object_pairs_hook=unique_object)
        except (ValueError, UnicodeError) as error:
            raise CleanupBlocked('invalid-legacy-maintenance-response') from error
        base = {'schemaVersion', 'status', 'workspace', 'generation', 'enrollmentSha256', 'requestSha256'}
        statuses = {'BLOCKED', 'ADMITTED'} if operation == 'check' else {'BLOCKED', 'CLEARED'}
        if (not isinstance(reply, dict) or not isinstance(reply.get('status'), str) or reply['status'] not in statuses or
                set(reply) != base | ({'clearanceSha256'} if reply['status'] == 'CLEARED' else {'reason'}) or
                type(reply['schemaVersion']) is not int or reply['schemaVersion'] != 1 or
                reply['workspace'] != str(workspace) or reply['generation'] != generation or
                reply['enrollmentSha256'] != enrollment_sha256):
            raise CleanupBlocked('invalid-legacy-maintenance-response')
        if reply['status'] != 'CLEARED' and (not isinstance(reply['reason'], str) or not _REASON.fullmatch(reply['reason'])):
            raise CleanupBlocked('invalid-legacy-maintenance-response')
        request_sha256 = reply['requestSha256']
        if cause in ('PASS', 'FAIL', 'CANCEL'):
            if (not isinstance(request_sha256, str) or not _SHA.fullmatch(request_sha256)
                    or request_sha256 != expected_request_sha256):
                raise CleanupBlocked('unbound-legacy-retirement-request')
        elif request_sha256 is not None:
            raise CleanupBlocked('unexpected-legacy-retirement-request')
        return reply

    def preflight(self, root):
        reply = self._request(root, 'check')
        if reply['status'] != 'ADMITTED':
            raise CleanupBlocked(reply['reason'])

    def reconcile(self, enrollment, cause):
        expected_sha = _read(enrollment.retirement_request)[1] if cause in ('PASS', 'FAIL', 'CANCEL') else None
        reply = self._request(enrollment.directory.parent, 'reconcile', generation=enrollment.generation,
                              enrollment_sha256=enrollment.sha256, cause=cause, expected_request_sha256=expected_sha)
        if reply['status'] == 'BLOCKED':
            return MaintenanceState(enrollment.sha256, blocker=reply['reason'])
        digest = reply['clearanceSha256']
        if not isinstance(digest, str) or not _SHA.fullmatch(digest):
            raise CleanupBlocked('unbound-legacy-cleanup-clearance')
        try:
            path = enrollment.directory / 'legacy-cleanup-clearance.json'
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
                st = os.fstat(stream.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
                    raise CleanupBlocked('untrusted-legacy-cleanup-clearance')
                raw = stream.read(2_000_001)
            if not 0 < len(raw) == st.st_size <= 2_000_000 or hashlib.sha256(raw).hexdigest() != digest:
                raise CleanupBlocked('changed-legacy-cleanup-clearance')
            record = json.loads(raw)
            if (not isinstance(record, dict) or set(record) != {'schemaVersion', 'generation', 'enrollmentSha256',
                                                                   'planSha256', 'batches', 'disposableAbsent'} or
                    type(record['schemaVersion']) is not int or record['schemaVersion'] != 1 or
                    record['generation'] != enrollment.generation or record['enrollmentSha256'] != enrollment.sha256 or
                    not isinstance(record['planSha256'], str) or not _SHA.fullmatch(record['planSha256']) or
                    not isinstance(record['batches'], list) or any(not isinstance(x, str) or not _SHA.fullmatch(x)
                                                                  for x in record['batches']) or
                    not isinstance(record['disposableAbsent'], list)):
                raise CleanupBlocked('foreign-legacy-cleanup-clearance')
        except (OSError, ValueError) as error:
            raise CleanupBlocked('legacy-cleanup-clearance-unavailable') from error
        return MaintenanceState(enrollment.sha256, clearance_sha256=digest)
