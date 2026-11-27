#!/usr/bin/env python3
"""Native Keycloak admin/onboarding/retirement + scoped OIDC token readback.

All writes use the platform's single-operation journal. RESTORE never creates users,
changes passwords, resets MFA or replays a source session: it reads original subjects.
"""
if not __debug__:
    raise SystemExit('Optimized Python is prohibited before imports/effects')
import argparse
import hashlib
import importlib.util
import json
import os
import secrets
import uuid
from pathlib import Path
import re
import stat
import sys

# Updated alongside the exact source by the A05 owner; importing an unpinned implementation is refused.
SECRETS_SHA256 = 'cc17e11b41b8e7321e566d15834b503f225b46af560faf3a2d61e6293d436675'


def need(value, reason='Keycloak native identity refused'):
    if not value:
        raise RuntimeError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def private(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and (info.st_mode & 0o777) == 0o600 and
             info.st_uid == os.getuid() and info.st_nlink == 1 and 0 < info.st_size <= 1024 * 1024)
        raw = os.read(fd, 1024 * 1024 + 1)
        need(len(raw) == info.st_size)
        return raw
    finally:
        os.close(fd)


def save(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        need(os.write(fd, raw) == len(raw))
        os.fsync(fd)
    finally:
        os.close(fd)
    return sha(raw)


def secrets_module(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path and not path.is_symlink() and
         sha(path.read_bytes()) == SECRETS_SHA256)
    spec = importlib.util.spec_from_file_location('identity_secrets', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def issue_retirement_subject(module, journal, api, authority_api, operator, authority, generation, custody_dir):
    """One original, scoped Keycloak service-account actor; no user/password grant.

    Admin authorization is the actual original owner S256 token, independently
    checked before the client POST. Its new service principal has NO realm-management
    role or inherited GROUP membership and is never used for other products.
    """
    directory = Path(custody_dir)
    need(directory.is_absolute() and directory.resolve() == directory and
         directory.is_dir() and directory.stat().st_uid == os.getuid() and
         stat.S_IMODE(directory.stat().st_mode) == 0o700 and
         re.fullmatch(r'q-[a-f0-9]{12}', generation),
         'Original retirement actor requires a sealed case-only custody directory')
    actor = authority.authorize(operator, 'identity:manage')
    client_name = 'p0v3-qual-retire-' + generation[2:]
    client_id = str(uuid.uuid4())
    secret = secrets.token_hex(32)
    client_path = directory / 'identity-retirement-client.json'
    bearer_path = directory / 'identity-retirement-access.token'
    def effect():
        # CREATE_NEW and directory fsync precede the only admin create effect.
        module.private_create(client_path, module.canonical({
            'generation': generation, 'clientId': client_id,
            'clientName': client_name, 'secret': secret}))
        api.request('POST', '/admin/realms/p0v3/clients', operator, {
            'id': client_id, 'clientId': client_name, 'secret': secret,
            'name': 'Isolated original qualification retirement actor',
            'enabled': True, 'protocol': 'openid-connect', 'publicClient': False,
            'serviceAccountsEnabled': True, 'standardFlowEnabled': False,
            'directAccessGrantsEnabled': False, 'fullScopeAllowed': False,
            'defaultClientScopes': [], 'optionalClientScopes': []}, expected=(201,))
        observed = api.request('GET', '/admin/realms/p0v3/clients/' + client_id, operator)
        need(observed.get('id') == client_id and observed.get('clientId') == client_name and
             observed.get('enabled') is True and observed.get('serviceAccountsEnabled') is True and
             observed.get('directAccessGrantsEnabled') is False and
             observed.get('fullScopeAllowed') is False,
             'Original retirement client issuer state differs')
        user = api.request('GET', '/admin/realms/p0v3/clients/' + client_id + '/service-account-user', operator)
        subject = user.get('id')
        need(isinstance(subject, str) and str(uuid.UUID(subject)) == subject and
             user.get('username') == 'service-account-' + client_name and user.get('enabled') is True and
             subject != actor, 'Original retirement user is not a distinct issuer-created subject')
        # Genuine grant from the selected public issuer; raw bearer never goes to
        # the oracle/result/journal and never aliases the original owner token.
        response = authority_api.request('POST', '/realms/p0v3/protocol/openid-connect/token',
            form={'grant_type': 'client_credentials', 'client_id': client_name, 'client_secret': secret})
        token = response.get('access_token')
        need(response.get('token_type') == 'Bearer' and isinstance(token, str) and
             24 <= len(token) <= 65536 and token != operator and
             type(response.get('expires_in')) is int and response['expires_in'] in range(1, 301),
             'Original retirement subject did not receive a real bounded issuer grant')
        module.private_create(bearer_path, token.encode())
        return {'subject': subject, 'clientId': client_id,
                'clientName': client_name, 'clientCustodySha256': sha(module.private_read(client_path)),
                'bearerSha256': sha(token.encode())}
    receipt = journal.execute('retire-source-' + generation[2:],
        {'action': 'original-retirement-issuer', 'scope': api.origin + '/admin/realms/p0v3/retirement',
         'generation': generation, 'actor': actor, 'clientId': client_id}, effect)
    return receipt, bearer_path


def execute(request, lifecycle=None, restore_check=None):
    invocation, context = request['invocation'], request['context']
    target, phase = invocation['serviceId'], invocation['binding']['phase']
    need(target in {'keycloak', 'identity-onboarding'} and phase in {'INSTALL', 'RESTORE'} and
         invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE' and
         invocation['journey'] == 'workflow')
    assertions = ({'authorization-denial', 'onboarding', 'session-revocation', 'totp-pkce'} if target == 'keycloak'
                  else {'authorization-denial', 'closed-enrollment', 'required-actions', 'retirement'})
    if phase == 'RESTORE':
        assertions |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    need(set(invocation['requiredAssertions']) == assertions)
    module = secrets_module(context['identitySecretsModule'])
    config = context['identity']
    need(config['realm'] == 'p0v3' and config['origin'] == 'https://keycloak:8443' and
         config['authorityOrigin'] == 'https://auth.datamancy.net')
    api = module.Https(config['origin'], config['caFile'], config['leafSha256'])
    authority_api = module.Https(config['authorityOrigin'], config['authorityCaFile'],
                                 config['authorityLeafSha256'])
    operator = module.read_token(config['bearerFile'])
    authority = module.IdentityAuthority(authority_api, config['realm'], config['introspectionClient'],
                                         private(config['introspectionSecretFile']).decode().strip(),
                                         config['audience'], config['allowedSubjects'],
                                         invocation['binding']['generationId'], api)
    journal = module.Journal(context['journalDirectory'])
    lifecycle = lifecycle or module.IdentityLifecycle(api, config['realm'], operator, authority, journal)
    origin = '/admin/realms/p0v3'
    realm = api.request('GET', origin, operator)
    need(realm.get('registrationAllowed') is False and realm.get('enabled') is True and
         realm.get('sslRequired') == 'all', 'Registration closed or realm changed')
    api.request('POST', origin + '/users', token=None, body={'username': 'unauthorized'}, expected=(401, 403))
    source = request.get('sourceOracle')
    if phase == 'INSTALL':
        need(source is None)
        raw = private(context['sourceBundleFile'])
        need(sha(raw) == context['sourceBundleSha256'] and json.loads(raw)['request']['id'] == invocation['binding']['generationId'])
        if target == 'keycloak':
            # Browser-first original owner required actions already completed.
            # Never demand an MFA token for a native-created future subject.
            browser = json.loads(private(context['browserSourceOracleFile']))
            need(browser['generationId'] == invocation['binding']['generationId'] and
                 browser['sourceBundleSha256'] == sha(raw) and browser['username'] == 'owner' and
                 browser['subject'] == context['originalOwnerSubjectUuid'] and
                 authority.authorize(operator, 'identity:manage') == browser['subject'] and
                 context['mfaSubject'] == browser['subject'],
                 'Native controller token is not the completed original first-login owner')
            custody_dir = Path(context['retirementCustodyDirectory'])
            need(custody_dir == Path(request['artifactDirectory']) / 'owner-proofs' and
                 custody_dir.is_absolute() and custody_dir.resolve() == custody_dir,
                 'Retirement client may exist only under this original owner case')
            retirement, retired_bearer = issue_retirement_subject(module,journal,api,authority_api,
                operator,authority,invocation['binding']['generationId'],custody_dir)
            retirement_subject = retirement['subject']
            need(retirement_subject != browser['subject'])
            existing = api.request('GET', origin + '/users/' + retirement_subject, operator)
            need(existing.get('id') == retirement_subject and existing.get('enabled') is True)
            bearer = module.read_token(retired_bearer)
            need(sha(bearer.encode()) == retirement['bearerSha256'])
            prior = authority_api.request('POST', '/realms/p0v3/protocol/openid-connect/token/introspect',
                                form={'token': bearer, 'client_id': config['introspectionClient'],
                                      'client_secret': private(config['introspectionSecretFile']).decode().strip()})
            need(prior.get('active') is True and prior.get('sub') == retirement_subject and
                 prior.get('azp') == retirement['clientName'] and
                 prior.get('iss') == config['authorityOrigin'] + '/realms/p0v3',
                 'Retirement subject did not receive the original issuer token')
            lifecycle.retire(context['retirementOperation'], retirement_subject)
            after = authority_api.request('POST', '/realms/p0v3/protocol/openid-connect/token/introspect',
                                form={'token': bearer, 'client_id': config['introspectionClient'],
                                      'client_secret': private(config['introspectionSecretFile']).decode().strip()})
            need(after.get('active') is False, 'Disabled user still has an active session')
            oracle = {'schemaVersion': 1, 'generationId': invocation['binding']['generationId'],
                      'sourceBundleSha256': sha(raw), 'subject': browser['subject'], 'username': 'owner',
                      'retiredSubject': retirement_subject,
                      'retirementClientId': retirement['clientId'],
                      'retirementClientName': retirement['clientName'],
                      'retirementClientCustodySha256': retirement['clientCustodySha256'],
                      'retirementBearerSha256': retirement['bearerSha256']}
        else:
            # Exactly the prior Keycloak browser-registered original owner, now
            # independently witnessed by onboarding WEB; no second effect.
            oracle = json.loads(private(context['keycloakNativeOracleFile']))
            browser = json.loads(private(context['browserSourceOracleFile']))
            need(set(oracle) == {'schemaVersion','generationId','sourceBundleSha256',
                                 'subject','username','retiredSubject',
                                 'retirementClientId','retirementClientName','retirementClientCustodySha256',
                                 'retirementBearerSha256'} and
                 oracle['generationId'] == invocation['binding']['generationId'] and
                 oracle['sourceBundleSha256'] == sha(raw) and
                 browser['subject'] == oracle['subject'] and browser['username'] == oracle['username'] and
                 browser['generationId'] == oracle['generationId'] and
                 browser['sourceBundleSha256'] == sha(raw),
                 'Original onboarding browser did not read the Keycloak first-use owner')
    else:
        need(isinstance(source, dict) and set(source) == {
                 'schemaVersion','generationId','sourceBundleSha256','subject','username',
                 'retiredSubject','retirementClientId','retirementClientName',
                 'retirementClientCustodySha256','retirementBearerSha256'} and
             source.get('schemaVersion') == 1 and
             source.get('generationId') != invocation['binding']['generationId'] and
             source.get('sourceBundleSha256') == context['originalSourceBundleSha256'] and
             re.fullmatch(r'[a-f0-9-]{36}', source.get('subject', '')) and
             re.fullmatch(r'[a-f0-9-]{36}', source.get('retiredSubject', '')) and
             source.get('retirementClientName') == 'p0v3-qual-retire-' + source['generationId'][2:] and
             re.fullmatch(r'[a-f0-9-]{36}', source.get('retirementClientId', '')) and
             re.fullmatch(r'[a-f0-9]{64}', source.get('retirementBearerSha256', '')) and
             re.fullmatch(r'[a-f0-9]{64}', source.get('retirementClientCustodySha256', '')) and
             source.get('username') == 'owner')
        need(restore_check is not None and restore_check(context, invocation, source) ==
             {'restore-isolation': True, 'bootstrap-not-replayed': True})
        oracle = source
    need(context['mfaSubject'] == oracle['subject'] and
         authority.authorize(operator, 'identity:manage') == oracle['subject'],
         'Original owner authorization differs from native subject on current issuer')
    original = api.request('GET', origin + '/users/' + oracle['subject'], operator)
    retired = api.request('GET', origin + '/users/' + oracle['retiredSubject'], operator)
    need(original['id'] == oracle['subject'] and original['username'] == oracle['username'] and
         original['enabled'] is True and retired['id'] == oracle['retiredSubject'] and
         retired['enabled'] is False and oracle['subject'] != oracle['retiredSubject'],
         'Original Keycloak identities were not recovered')
    retired_client = api.request('GET', origin + '/clients/' + oracle['retirementClientId'], operator)
    service_actor = api.request('GET', origin + '/clients/' + oracle['retirementClientId'] +
                                '/service-account-user', operator)
    need(retired_client.get('id') == oracle['retirementClientId'] and
         retired_client.get('clientId') == oracle['retirementClientName'] and
         retired_client.get('serviceAccountsEnabled') is True and
         retired_client.get('fullScopeAllowed') is False and
         retired_client.get('directAccessGrantsEnabled') is False and
         service_actor.get('id') == oracle['retiredSubject'] and
         service_actor.get('enabled') is False,
         'Retired original qualification service actor or client changed in imported issuer')
    credential_path = (Path(context['retirementCustodyDirectory']) / 'identity-retirement-client.json'
                       if phase == 'INSTALL' and target == 'keycloak'
                       else Path(context['sourceRetirementClientCustodyFile']))
    custody_bytes = private(credential_path)
    need(sha(custody_bytes) == oracle['retirementClientCustodySha256'],
         'Inherited original retirement client secret changed before target denial')
    client_custody = json.loads(custody_bytes)
    need(set(client_custody) == {'generation','clientId','clientName','secret'} and
         client_custody['generation'] == oracle['generationId'] and
         client_custody['clientId'] == oracle['retirementClientId'] and
         client_custody['clientName'] == oracle['retirementClientName'] and
         re.fullmatch(r'[a-f0-9]{64}', client_custody['secret']),
         'Original retirement issuer custody must be inherited unchanged')
    denied = authority_api.request('POST', '/realms/p0v3/protocol/openid-connect/token',
        form={'grant_type': 'client_credentials', 'client_id': client_custody['clientName'],
              'client_secret': client_custody['secret']}, expected=(400,401,403))
    need(denied.get('error') in {'invalid_grant','unauthorized_client','invalid_client'} and
         not denied.get('access_token'), 'Disabled original retirement principal can still obtain a token')
    need('UPDATE_PASSWORD' not in original.get('requiredActions', []) and
         'CONFIGURE_TOTP' not in original.get('requiredActions', []),
         'Original onboarding completion missing on current target')
    credentials = api.request('GET', origin + '/users/' + oracle['subject'] + '/credentials', operator, array=True)
    need(any(item['type'] == 'otp' for item in credentials), 'Original MFA credential was not recovered')
    # Both phases exercise a fresh code+MFA login from an explicitly native PKCE-only
    # confidential/public client; an arbitrary active bearer is not PKCE evidence.
    client = api.request('GET', origin + '/clients/' + context['mfaClientNativeId'], operator)
    need(client.get('id') == context['mfaClientNativeId'] and client.get('clientId') == context['mfaClientId'] and
         client.get('standardFlowEnabled') is True and client.get('directAccessGrantsEnabled') is False and
         client.get('serviceAccountsEnabled') is False and
         client.get('attributes', {}).get('pkce.code.challenge.method') == 'S256',
         'Active token must come from a registered PKCE-only human client')
    credentials = api.request('GET', origin + '/users/' + context['mfaSubject'] + '/credentials', operator, array=True)
    need(any(item.get('type') == 'otp' for item in credentials), 'Native MFA readback missing')
    active = module.read_token(context['mfaAccessTokenFile'])
    introspected = authority_api.request('POST', '/realms/p0v3/protocol/openid-connect/token/introspect',
                               form={'token': active, 'client_id': config['introspectionClient'],
                                     'client_secret': private(config['introspectionSecretFile']).decode().strip()})
    need(introspected.get('active') is True and introspected.get('sub') == context['mfaSubject'] and
         introspected.get('iss') == config['authorityOrigin'] + '/realms/p0v3' and
         introspected.get('azp') == context['mfaClientId'] and
         introspected.get('auth_time') is not None, 'No native code/MFA subject readback')
    return {key: True for key in assertions}, oracle


def main(target):
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = json.loads(private(args.request))
        need(request['invocation']['serviceId'] == target)
        root = Path(request['artifactDirectory'])
        need(root.is_absolute() and root.resolve() == root and root.stat().st_uid == os.getuid() and
             (root.stat().st_mode & 0o777) == 0o700 and Path(args.result).parent == root and not Path(args.result).exists())
        save(root / 'identity-native-intent.json', {'invocationId': request['invocation']['invocationId'],
                                                    'requestSha256': sha(private(args.request))})
        restore_check = None
        if request['invocation']['binding']['phase'] == 'RESTORE':
            from d05_identity_common import restore_admission
            restore_check = restore_admission
        assertions, oracle = execute(request, restore_check=restore_check)
        proof = root / 'identity-native-readback.json'
        save(proof, {'target': target, 'subject': oracle['subject'], 'retiredSubject': oracle['retiredSubject']})
        save(args.result, {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'],
                           'assertions': assertions, 'oracle': oracle,
                           'artifacts': {'identity-native-intent.json': sha(private(root / 'identity-native-intent.json')),
                                         proof.name: sha(private(proof))}})
    except (Exception, KeyboardInterrupt):
        print('Keycloak native journey failed; retain identity intent and never replay uncertain writes', file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == '__main__':
    main('keycloak')
