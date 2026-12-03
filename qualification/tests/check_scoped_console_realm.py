"""Check a compiled (unrendered) observability roster; never open a site or user database."""
import argparse
import json
from pathlib import Path


def check(bundle, service):
    def realm(directory):
        return json.loads((bundle / directory / 'identity-realm.json').read_bytes())

    baseline = realm('site-mail-templates')
    scoped = realm(f'site-{service}-templates')
    owner, *people = scoped['users']
    assert [owner] == baseline['users'] and owner['groups'] == ['/operators', '/users']
    roles = ('subscriber', 'visitor') if service == 'ntfy' else ('excluded',)
    assert len(people) == len(roles)
    for person, role in zip(people, roles):
        assert person['username'] == '{{p0:policy:' + service + '-' + role + '}}'
        assert person['groups'] == (['/ntfyweb'] if service == 'ntfy' else [])
        assert not {'clientRoles', 'realmRoles'}.intersection(person)
    assert scoped['verifyEmail'] is True and all(p['emailVerified'] is False for p in scoped['users'])
    console, = [c for c in scoped['clients'] if c['clientId'] == 'account-console']
    verified = [m for m in console['protocolMappers'] if m['config'].get('claim.name') == 'email_verified']
    assert len(verified) == 1, f'{service}: expected one account-console email_verified mapper; found {len(verified)}'
    mapper, = verified
    assert mapper['protocol'] == 'openid-connect' and mapper['protocolMapper'] == 'oidc-usermodel-property-mapper'
    assert mapper['config'] == {'user.attribute': 'emailVerified', 'claim.name': 'email_verified',
                                'jsonType.label': 'boolean', 'userinfo.token.claim': 'true',
                                'access.token.claim': 'false', 'id.token.claim': 'false',
                                'access.tokenResponse.claim': 'false', 'introspection.token.claim': 'false'}
    # Undo only the expected principal and mapper; a role/scope/other client change cannot hide here.
    console['protocolMappers'].remove(mapper)
    del scoped['users'][1:]
    if service == 'ntfy':
        scoped['groups'].remove({'name': 'ntfyweb'})
    assert scoped == baseline, 'unexpected additional realm change'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('service', choices=('alertmanager', 'prometheus', 'ntfy'))
    args = parser.parse_args()
    check(args.bundle, args.service)
