# Embedded only in the guest Hub config (not in either single-user worker).
# No provisioning API: read the original site-rendered, controller-only settings.
import hmac
import re
from jupyterhub.auth import Authenticator


class RosterAuthenticator(Authenticator):
    async def authenticate(self, handler, data):
        if handler.request.method != 'POST' or handler.request.path != '/hub/login':
            return None
        user = data.get('username')
        entry = self.people.get(user) if isinstance(user, str) else None
        secret = data.get('password')
        subjects = handler.request.headers.get_list('X-Webservices-SSO-Subject')
        proof = handler.request.headers.get_list('X-Trusted-Proxy-Secret')
        if (entry and len(proof) == 1 and re.fullmatch('[a-f0-9]{64}', proof[0])
                and hmac.compare_digest(proof[0], self.edge_proof) and subjects == [entry['sub']] and handler.request.headers.get_list('Remote-Groups') == ['notebooks-web']
                and isinstance(secret, str)
                and re.fullmatch('[a-f0-9]{64}', secret)
                and hmac.compare_digest(entry['password'], secret)):
            return user
        return None


def configure_people(c, settings):
    if 'hubPeople' not in settings and 'edgeProof' not in settings:
        return  # ClosedAuthenticator remains installed.
    people, proof = settings.get('hubPeople'), settings.get('edgeProof')
    def matches(pattern, value):
        return isinstance(value, str) and re.fullmatch(pattern, value) is not None

    if (not matches('[a-f0-9]{64}', proof) or settings['passwords'] != {} or set(settings['servers']) != {'alice', 'bob'}
            or not isinstance(people, dict) or set(people) != {'alice', 'bob', 'outsider'}
            or not all(isinstance(v, dict) and set(v) == {'sub', 'password'} and matches('[a-f0-9]{64}', v['password'])
                       and matches('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', v['sub'])
                       for v in people.values())
            or any(len({v[k] for v in people.values()}) != 3 for k in ('sub', 'password'))
            or settings['edgeProof'] in {v['password'] for v in people.values()}):
        raise ValueError('Invalid commissioned Hub people or server assignments')
    RosterAuthenticator.edge_proof = settings['edgeProof']
    RosterAuthenticator.people = people
    c.JupyterHub.authenticator_class = RosterAuthenticator
    c.Authenticator.allowed_users = set(people)
    # CHP otherwise uses the browser's public Host as Node's TLS server name
    # on the private worker hop. Verify alice/bob against their own site leaves.
    c.ConfigurableHTTPProxy.command = ['configurable-http-proxy', '--change-origin']
    c.JupyterHub.redirect_to_server = False
    c.JupyterHub.default_url = '/hub/home'
    # Display the stock spawn form rather than launching a stopped slot on GET.
    c.Spawner.options_form = '<p>Start your assigned notebook server.</p>'
