"""Offline regression checks for the checked-in examples; no ACL/JWT simulator."""

import json
from pathlib import Path
import re
import unittest
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "openbao" / "principals-v2"
MOUNT = "keykeeper-team-example"
HUMAN_CLIENT = "keykeeper-bao-human"
MACHINE_CLIENT = "keykeeper-bao-automation-example"


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate key: {key}")
        result[key] = value
    return result


def payload(name):
    return json.loads((EXAMPLES / f"{name}.json").read_text(), object_pairs_hook=unique_keys)


def policy(name):
    # Require the small path/capabilities-only syntax used by these examples.
    # Reject unmatched content rather than silently skipping new HCL constructs.
    text = (EXAMPLES / f"{name}.hcl").read_text()
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    rule = re.compile(r'path\s+"([^"\s]+)"\s*\{\s*capabilities\s*=\s*(\[[^\]]*\])\s*\}')
    rules = rule.findall(text)
    if rule.sub("", text).strip():
        raise ValueError("Unexpected example policy syntax")
    return unique_keys((path, json.loads(caps)) for path, caps in rules)


class ReferenceContractTest(unittest.TestCase):
    def test_auth_configs_pin_one_https_issuer_and_do_not_embed_secrets(self):
        human, machine = payload("human-auth"), payload("machine-auth")
        issuer = "https://id.private.invalid/realms/private-example"
        common = {
            "oidc_discovery_url": issuer,
            "bound_issuer": issuer,
            "jwt_supported_algs": ["RS256"],
        }
        self.assertEqual(machine, common)
        self.assertEqual(human, common | {
            "oidc_client_id": HUMAN_CLIENT,
            "oidc_response_types": ["code"],
            "oidc_response_mode": "query",
        })

    def test_oidc_authenticates_without_keycloak_membership_and_only_exact_callbacks(self):
        role = payload("human-role")
        callbacks = role.pop("allowed_redirect_uris")
        self.assertEqual(callbacks, [
            "https://bao.private.invalid/ui/vault/auth/keykeeper-oidc/oidc/callback",
            "http://127.0.0.1:8250/oidc/callback",
        ])
        self.assertEqual(urlsplit(callbacks[1]).hostname, "127.0.0.1")
        self.assertEqual(role, {
            "role_type": "oidc",
            "user_claim": "sub",
            "bound_audiences": [HUMAN_CLIENT],
            "bound_claims_type": "string",
            "bound_claims": {"azp": HUMAN_CLIENT},
            "token_policies": ["keykeeper-session"],
            "token_no_default_policy": True,
            "token_type": "service",
            "token_ttl": 300,
            "token_explicit_max_ttl": 300,
        })

    def test_machine_role_has_no_redirect_or_human_audience_and_requires_subject(self):
        self.assertNotEqual(HUMAN_CLIENT, MACHINE_CLIENT)
        self.assertEqual(payload("machine-role"), {
            "role_type": "jwt",
            "user_claim": "sub",
            "bound_subject": "<issuer-assigned-service-account-sub>",
            "bound_audiences": [MACHINE_CLIENT],
            "bound_claims_type": "string",
            "bound_claims": {"azp": MACHINE_CLIENT, "typ": "Bearer"},
            "clock_skew_leeway": -1,
            "expiration_leeway": -1,
            "not_before_leeway": -1,
            "token_policies": ["keykeeper-session"],
            "token_no_default_policy": True,
            "token_type": "service",
            "token_ttl": 300,
            "token_explicit_max_ttl": 300,
        })

    def test_both_login_methods_have_identical_session_constraints_and_no_app_access(self):
        def ceiling(role):
            return {k: v for k, v in role.items() if k.startswith('token_')}
        self.assertEqual(ceiling(payload('human-role')), ceiling(payload('machine-role')))
        self.assertEqual(policy('session'), {
            'sys/capabilities-self': ['update'],
            'auth/token/lookup-self': ['read'],
            'auth/token/revoke-self': ['update'],
        })

    def test_one_role_policy_for_explicit_bao_membership_is_not_a_login_policy(self):
        self.assertEqual(policy('application-role'), {
            f'{MOUNT}/data/*': ['create', 'read', 'update'],
            f'{MOUNT}/metadata': ['list'],
            f'{MOUNT}/metadata/*': ['list', 'read'],
        })
        for method in ('human', 'machine'):
            self.assertEqual(payload(f'{method}-role')['token_policies'], ['keykeeper-session'])

    def test_examples_contain_only_the_native_v2_policy_and_login_inputs(self):
        self.assertEqual({p.name for p in EXAMPLES.iterdir()}, {
            'application-role.hcl', 'session.hcl', 'human-auth.json', 'human-role.json',
            'machine-auth.json', 'machine-role.json',
        })


if __name__ == "__main__":
    unittest.main()
