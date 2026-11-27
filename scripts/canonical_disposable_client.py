"""Fixed, scope-bound CANONICAL_V2 controller client for the lifecycle smoke.

The client does not issue Podman commands or remove anything. The Platform owner
creates, verifies reuse and retires only the resources in its own journal.
"""
import json
from pathlib import Path
import re
import subprocess

from disposable_test_run import CleanupBlocked, MaintenanceState


_HASH = re.compile(r'[a-f0-9]{64}\Z')
_IMAGE = re.compile(r'sha256:[a-f0-9]{64}\Z')
_REASON = re.compile(r'[a-z][a-z0-9._-]{0,119}\Z')
_ALLOCATOR_GATE = re.compile(rb'Rejected: (canonical-allocator-[a-z][a-z0-9-]{0,31})\r?\n?\Z')
_FIXED_REJECTIONS = {
    b'Rejected: Invalid canonical disposable test scope': 'invalid-canonical-test-scope',
    b'Rejected: Expected fixed canonical test operation and generation': 'invalid-canonical-test-operation',
}
_FIELDS = {'status', 'generation', 'enrollmentSha256', 'clearanceSha256', 'blocker',
           'networkId', 'containerId', 'reused', 'outcome'}


def image_id(value):
    return isinstance(value, str) and _IMAGE.fullmatch(value) is not None


def _hash(value):
    return isinstance(value, str) and _HASH.fullmatch(value) is not None


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate response member')
    return result


class CanonicalDisposableClient:
    def __init__(self, controller):
        self.controller = Path(controller)
        self.last_reclaim = None
        if not self.controller.is_absolute():
            raise CleanupBlocked('canonical-test-controller-must-be-absolute')

    def _request(self, operation, generation, enrolled=None, image=None):
        if image is not None and not image_id(image):
            raise CleanupBlocked('invalid-borrowed-image-id')
        cmd = [str(self.controller), 'release', 'canonical-disposable-test', operation, generation]
        if enrolled is not None:
            cmd.append(enrolled)
        if image is not None:
            cmd.append(image)
        try:
            result = subprocess.run(cmd, check=False, capture_output=True, timeout=600,
                                    env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
                                         'JAVA_HOME': '/usr/lib/jvm/java-21-openjdk-amd64'})
        except (OSError, subprocess.TimeoutExpired):
            raise CleanupBlocked('canonical-test-controller-outcome-unavailable') from None
        if result.returncode:
            status = str(result.returncode) if -64 <= result.returncode <= 255 else 'unknown'
            reason = None
            # Accept one whole diagnostic line in the canonical gate namespace, never
            # arbitrary stderr, stdout, a prefixed log, or a multi-line traceback.
            if result.returncode == 1 and len(result.stderr) <= 128:
                gate = _ALLOCATOR_GATE.fullmatch(result.stderr)
                reason = gate[1].decode('ascii') if gate else _FIXED_REJECTIONS.get(result.stderr.rstrip(b'\r\n'))
            suffix = f': {reason}' if reason else ''
            raise CleanupBlocked(f'canonical-test-dispatch-refused (exit {status}){suffix}')
        if not 0 < len(result.stdout) <= 8192:
            raise CleanupBlocked('invalid-canonical-test-report (exit 0)')
        try:
            report = json.loads(result.stdout, object_pairs_hook=_unique)
        except (ValueError, UnicodeError) as error:
            raise CleanupBlocked('invalid-canonical-test-report') from error
        expected_generation = None if operation == 'check' else generation
        if (not isinstance(report, dict) or set(report) != _FIELDS or report['generation'] != expected_generation or
                report['enrollmentSha256'] != enrolled or report['status'] not in ('READY', 'OPEN', 'CLEARED', 'BLOCKED') or
                type(report['reused']) is not bool):
            raise CleanupBlocked('unbound-canonical-test-report')
        if report['status'] == 'BLOCKED':
            reason = report['blocker']
            if not isinstance(reason, str) or not _REASON.fullmatch(reason) or report['clearanceSha256'] is not None:
                raise CleanupBlocked('invalid-canonical-test-blocker')
        elif report['blocker'] is not None:
            raise CleanupBlocked('unexpected-canonical-test-blocker')
        return report

    def preflight(self, root):
        if Path(root).name != 'private-generation-canonical-test-workspace':
            raise CleanupBlocked('foreign-canonical-test-workspace')
        report = self._request('check', '-')
        if report['status'] == 'BLOCKED':
            raise CleanupBlocked(report['blocker'])
        if report['status'] != 'READY' or any(report[key] is not None for key in (
                'clearanceSha256', 'networkId', 'containerId', 'outcome')) or report['reused']:
            raise CleanupBlocked('invalid-canonical-preflight')

    def _opened(self, operation, enrollment, image=None):
        report = self._request(operation, enrollment.generation, enrollment.sha256, image)
        if report['status'] == 'BLOCKED':
            raise CleanupBlocked(report['blocker'])
        if (report['status'] != 'OPEN' or report['clearanceSha256'] is not None or not _hash(report['networkId']) or
                report['outcome'] is not None or report['reused'] != (operation == 'reuse') or
                (report['containerId'] is not None and not _hash(report['containerId']))):
            raise CleanupBlocked('incomplete-canonical-open-proof')
        return report

    def open(self, enrollment, image=None):
        report = self._opened('open', enrollment, image)
        if (image is None) != (report['containerId'] is None):
            raise CleanupBlocked('unexpected-canonical-consumer-identity')
        return report

    def reuse(self, enrollment, original):
        report = self._opened('reuse', enrollment)
        if (report['networkId'], report['containerId']) != (original['networkId'], original['containerId']):
            raise CleanupBlocked('canonical-reuse-identity-changed')
        return report

    def reconcile(self, enrollment, cause):
        if cause not in ('PASS', 'FAIL', 'CANCEL', 'ABANDONED'):
            raise CleanupBlocked('invalid-canonical-retirement-cause')
        report = self._request('reconcile', enrollment.generation, enrollment.sha256)
        if report['status'] == 'BLOCKED':
            return MaintenanceState(enrollment.sha256, blocker=report['blocker'])
        if (report['status'] != 'CLEARED' or not _hash(report['clearanceSha256']) or
                report['outcome'] not in ('PASS', 'FAIL', 'CANCEL', 'ABANDONED') or
                (cause != 'ABANDONED' and report['outcome'] != cause) or
                (cause == 'PASS' and (not report['reused'] or not _hash(report['networkId']))) or
                any(report[k] is not None and not _hash(report[k]) for k in ('networkId', 'containerId'))):
            raise CleanupBlocked('missing-canonical-cleanup-proof')
        self.last_reclaim = report
        return MaintenanceState(enrollment.sha256, clearance_sha256=report['clearanceSha256'])
