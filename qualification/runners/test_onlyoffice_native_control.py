"""Synthetic OFFICE_CALLBACK request/collector regression; no real callback or receipt."""
import importlib.util
from pathlib import Path
import unittest

MODULE = Path(__file__).with_name('onlyoffice-native.py')
SPEC = importlib.util.spec_from_file_location('onlyoffice_native_control_unit', MODULE)
office = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(office)

GENERATION = 'q-0123456789ab'
KEY = 'office-callback-v2:' + '1' * 64
PENDING = 'office-callback-v2:' + '2' * 64


def context():
    return {'targetGeneration': GENERATION, 'callbackDeploymentName': GENERATION + '-office',
            'callbackRuntimeFingerprint': 'a' * 64, 'backendImageId': 'b' * 64}


def record(scope, key, state=None):
    name = scope['callbackDeploymentName']
    return {'schemaVersion': 1, 'generation': scope['targetGeneration'],
            'deploymentName': name, 'runtimeFingerprint': scope['callbackRuntimeFingerprint'],
            'backendContainerId': 'c' * 64, 'backendImageId': scope['backendImageId'],
            'stateVolume': 'p0v3-live-' + name + '-volume-seafile-state',
            'operationKey': key, 'completedCount': 2, 'callbackState': state,
            'replayAdmission': 'new-only' if state is None else 'deny',
            'nativeCollectorSha256': 'd' * 64}


class OfficeReadOnlyNativeControlTest(unittest.TestCase):
    class Control:
        def __init__(self, scope):
            self.scope, self.calls, self.sequence = scope, [], 1
        def call(self, family, request):
            self.calls.append((self.sequence, family, request.copy()))
            self.sequence += 1
            return record(self.scope, request['operationKey'],
                          'pending' if request['operationKey'] == PENDING else None)

    def test_one_case_control_monotonic_read_only_requests_and_pending_original(self):
        scope = context()
        control = self.Control(scope)
        first = office.ledger(scope, KEY, control)
        pending = office.ledger(scope, PENDING, control)
        again = office.ledger(scope, PENDING, control)  # Readback, NOT callback resend.
        self.assertEqual(first, (2, None, 'c' * 64))
        self.assertEqual(pending, again)
        self.assertEqual(pending, (2, 'pending', 'c' * 64))
        self.assertEqual(control.calls, [
            (1, 'OFFICE_CALLBACK', {'action': 'READ_LEDGER', 'operationKey': KEY}),
            (2, 'OFFICE_CALLBACK', {'action': 'READ_LEDGER', 'operationKey': PENDING}),
            (3, 'OFFICE_CALLBACK', {'action': 'READ_LEDGER', 'operationKey': PENDING})])

    def test_wrong_generation_member_fingerprint_image_or_operation_key_refuses(self):
        scope = context()
        for changed in ({'generation': 'q-ffffffffffff'}, {'deploymentName': GENERATION + '-other'},
                        {'runtimeFingerprint': 'f' * 64}, {'backendImageId': 'e' * 64},
                        {'operationKey': PENDING}, {'backendContainerId': 'wrong'},
                        {'stateVolume': '/foreign'}, {'replayAdmission': 'new-only'}):
            with self.subTest(changed=changed):
                control = self.Control(scope)
                control.call = lambda family, request, changed=changed: record(scope, KEY, 'pending') | changed
                with self.assertRaises(ValueError): office.ledger(scope, KEY, control)
        for altered in ({'targetGeneration': 'q-ffffffffffff'},
                        {'callbackDeploymentName': 'q-ffffffffffff-office'},
                        {'callbackRuntimeFingerprint': 'wrong'}, {'backendImageId': 'wrong'},
                        {'callbackCollectorExecutable': '/foreign/collector'},
                        {'callbackCollectorSha256': 'f' * 64}, {'callbackLedgerReadOnlyFile': '/foreign/ledger'}):
            with self.subTest(context=altered):
                class NoCall:
                    def call(self, *_): raise AssertionError('foreign input reached native owner')
                with self.assertRaises(ValueError): office.ledger(scope | altered, KEY, NoCall())
        with self.assertRaises(ValueError): office.ledger(scope, 'office-callback-v2:foreign', self.Control(scope))

    def test_lost_ack_has_no_cli_fallback_or_second_call(self):
        scope = context()
        class Lost:
            calls = 0
            def call(self, family, request):
                self.calls += 1
                raise TimeoutError('original native ACK missing')
        lost = Lost()
        with self.assertRaises(TimeoutError): office.ledger(scope, PENDING, lost)
        self.assertEqual(lost.calls, 1)
        self.assertFalse(hasattr(office, 'subprocess'))  # No direct collector executable remains.

    def test_real_execute_constructs_one_case_control_from_artifact_and_invocation(self):
        scope = context()
        invocation_id = 'case-01234567-89ab-cdef-0123-456789abcdef'
        request = {'schemaVersion': 1, 'invocation': {'serviceId': 'onlyoffice',
            'surface': 'HEADLESS', 'variant': 'NATIVE', 'invocationId': invocation_id,
            'binding': {'phase': 'INSTALL', 'generationId': GENERATION},
            'requiredAssertions': ['authorization-denial', 'callback-authentication',
                                   'callback-replay-denial', 'two-user-editing']},
            'artifactDirectory': '/case/synthetic-unit', 'context': scope, 'sourceOracle': None}
        made = []
        class StopAtControl(Exception): pass
        def factory(root, invocation):
            made.append((root, invocation))
            raise StopAtControl()  # Do not touch live Office/Seafile APIs in a source fixture.
        with self.assertRaises(StopAtControl):
            office.execute(request, client_factory=lambda *_: self.fail('unexpected API'), control_factory=factory)
        self.assertEqual(made, [(Path('/case/synthetic-unit'), invocation_id)])


if __name__ == '__main__': unittest.main()
