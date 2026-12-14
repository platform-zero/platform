"""Offline tests. No access to a real zone, credential, ACME service or VM."""
import asyncio
from contextlib import nullcontext
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import appliance
import certificates
import cloud
import guest
import leaf_link
import serve
import verify
from policy import BINDING, DIRECT_HOST, EDGE, HOSTS, ISSUER, LINK, NETWORK, PRIVATE, ZONE, edge_config, manifest, verify as verify_bundle
from project import check_realm, gateway, origins
from serve import Relay, addresses, window
from shared_vm import observer


class Policy(unittest.TestCase):
    def test_leaf_lifetime_is_not_bound_to_the_entire_application_closure(self):
        unit=Path(guest.__file__).with_name('p0-domain-link.service').read_text().splitlines()
        requires={item for line in unit if line.startswith('Requires=') for item in line.split('=',1)[1].split()}
        after={item for line in unit if line.startswith('After=') for item in line.split('=',1)[1].split()}
        self.assertEqual(requires,{'p0-site-prepare.service','p0v3-vm-caddy.service'})
        self.assertIn('p0-appliance.service',after)
        self.assertIn('ConditionPathExists=/dev/virtio-ports/net.datamancy.leaf',unit)

    def test_restricted_nic_setup_is_idempotent_not_a_route_replacement(self):
        mac=SimpleNamespace(read_text=lambda:'52:54:00:70:00:01\n',parent=SimpleNamespace(name='reviewed'))
        for addresses,expected in [(b'', ['addr','link','addr']),
                                   (b'    inet 10.0.2.15/24 scope global reviewed', ['addr','link']),
                                   (b'    inet 10.0.2.99/24 scope global reviewed',None),
                                   (b'    inet 10.0.2.15/24\n    inet 10.0.2.16/24',None)]:
            with patch('guest.Path') as path, patch('guest.run',side_effect=[addresses,b'',b'']) as commands:
                path.return_value.glob.return_value=[mac]
                if expected is None:
                    with self.assertRaisesRegex(ValueError,'unexpected addresses'): guest.network()
                    commands.assert_called_once_with('busybox','ip','-4','addr','show','dev','reviewed')
                else:
                    guest.network()
                    self.assertEqual([c.args[3] if c.args[2]=='-4' else c.args[2] for c in commands.call_args_list],expected)

    def test_managed_leaf_refresh_only_reloads_a_changed_verified_leaf(self):
        old,new=b'a'*32,b'b'*32
        paired={}
        def provision(link,chain,key):
            self.assertIs(link,paired)
            self.assertEqual((chain,key),(b'new-chain',b'new-key'))
            paired['loaded']=new
        def check_edge(port,context,pin,profile):
            self.assertEqual((port,profile),(8443,'sso'))
            self.assertIsInstance(context,ssl.SSLContext)
            self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
            self.assertEqual(paired.get('loaded'),pin)
        with patch('serve.verified_leaf',return_value=(b'new-chain',b'new-key',new)), \
             patch('serve.provision',side_effect=provision) as sent, patch('serve.verify_edge',side_effect=check_edge) as checked:
            self.assertEqual(serve.refresh(paired,8443,old),new)
            self.assertEqual(serve.refresh(paired,8443,new),new)
        sent.assert_called_once()
        self.assertEqual(checked.call_count,2)

    def test_managed_leaf_refresh_does_not_accept_a_failed_edge_check(self):
        with patch('serve.verified_leaf',return_value=(b'chain',b'key',b'b'*32)), \
             patch('serve.provision') as sent, patch('serve.verify_edge',side_effect=RuntimeError('refused')):
            with self.assertRaisesRegex(RuntimeError,'refused'): serve.refresh(object(),8443,b'a'*32)
        sent.assert_called_once()

    def test_mail_is_not_a_web_origin(self):
        self.assertEqual(origins('https://auth.p0.home.arpa/realms/p0v3'), ISSUER)
        self.assertEqual(origins('u@p0.home.arpa mail.p0.home.arpa'), 'u@p0.home.arpa mail.p0.home.arpa')
        self.assertEqual(origins('groupware[.]p0[.]home[.]arpa$'), 'groupware[.]datamancy[.]net$')
        self.assertEqual(origins('matrix[.]p0[.]home[.]arpa$'), 'matrix[.]datamancy[.]net$')
        self.assertEqual(origins('https%3A%2F%2Ffirefly.p0.home.arpa'), 'https%3A%2F%2Ffirefly.datamancy.net')
        for bad in ('alien.p0.home.arpa', 'auth.p0.home.arpa.invalid', 'alien[.]p0[.]home[.]arpa'):
            with self.assertRaises(ValueError):
                origins(bad)

    def test_gateway_does_not_allow_arbitrary_return_hosts(self):
        env = gateway('OAUTH2_PROXY_COOKIE_DOMAINS=p0.home.arpa,.p0.home.arpa\n'
                      'OAUTH2_PROXY_WHITELIST_DOMAINS=p0.home.arpa,.p0.home.arpa\n')
        returns = env.splitlines()[1].split('=')[1].split(',')
        self.assertIn('erp.'+ZONE, returns)
        self.assertNotIn('.'+ZONE, returns)
        self.assertNotIn(ZONE, returns)
        with self.assertRaises(ValueError):
            gateway(env)

    def test_caddy_is_the_only_other_link_member(self):
        with tempfile.TemporaryDirectory() as scratch:
            bundle = Path(scratch)
            units = bundle/'units'
            units.mkdir()
            (units/(LINK+'.network')).write_text(NETWORK)
            (units/'p0v3-vm-caddy.container').write_text('[Container]\n'+BINDING+'\n')
            (bundle/'domain.json').write_text(json.dumps(manifest()))
            (bundle/'domain-edge.json').write_text(json.dumps(edge_config()))
            (bundle/'auth-plan.json').write_text(json.dumps({'mode': 'sso'}))
            verify_bundle(bundle)
            (units/'p0v3-vm-erp.container').write_text('[Container]\nNetwork='+LINK+'.network\n')
            with self.assertRaises(ValueError):
                verify_bundle(bundle)
            (units/'p0v3-vm-erp.container').unlink()
            (units/(LINK+'.network')).write_text(NETWORK.replace('true', 'false'))
            with self.assertRaises(ValueError):
                verify_bundle(bundle)
            (units/(LINK+'.network')).write_text(NETWORK)
            (bundle/'auth-plan.json').write_text(json.dumps({'mode': 'direct'}))
            with self.assertRaises(ValueError):
                verify_bundle(bundle)

    def test_guest_frontend(self):
        config = edge_config()
        server = config['apps']['http']['servers']['public']
        self.assertTrue(server['strict_sni_host'])
        self.assertTrue(server['automatic_https']['disable'])
        self.assertTrue(EDGE.isdisjoint(PRIVATE))
        self.assertEqual(server['routes'][-1]['handle'][0]['status_code'], 404)
        self.assertEqual([r['match'][0]['host'][0] for r in server['routes'][:-1]], list(HOSTS))
        self.assertIn('api.matrix.datamancy.net', HOSTS)
        for row in server['routes'][:-1]:
            name, = row['match'][0]['host']
            if name == 'auth.' + ZONE:
                self.assertEqual(row['match'][0]['path'], ['/realms/p0v3/*', '/resources/*'])
            proxy, = row['handle']
            self.assertEqual(proxy['upstreams'], [{'dial':'caddy:443'}])
            self.assertEqual(proxy['transport']['tls']['server_name'], name)
            self.assertTrue(proxy['transport']['tls']['ca']['pem_files'])
        self.assertNotIn('insecure_skip_verify', json.dumps(config))

    def test_direct_has_only_native_chore_route_and_no_issuer(self):
        config = edge_config('direct')['apps']['http']['servers']['public']
        route, fallback = config['routes']
        self.assertEqual(route['match'], [{'host': [DIRECT_HOST]}])
        self.assertEqual(config['tls_connection_policies'], [{'match': {'sni': [DIRECT_HOST]}}])
        self.assertEqual(fallback['handle'][0]['status_code'], 404)
        self.assertIsNone(manifest('direct')['issuer'])
        self.assertNotIn(DIRECT_HOST, HOSTS)
        with self.assertRaises(ValueError): edge_config('both')

    def test_discovery_is_bound_to_the_real_realm(self):
        doc = dict(issuer=ISSUER, code_challenge_methods_supported=['S256'])
        for key, path in [('authorization_endpoint','auth'), ('jwks_uri','certs'), ('token_endpoint','token'), ('end_session_endpoint','logout')]:
            doc[key] = ISSUER+'/protocol/openid-connect/'+path
        verify.check_issuer(doc)
        for field in doc:
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                verify.check_issuer({**doc, field: 'https://auth.p0.home.arpa/realms/p0v3'})

    def test_domain_transport_never_dispatches_cases_or_rtc(self):
        for kwargs in (dict(suites={'case': 'home'}, home=True), dict(suites={}, home=True, rtc=True),
                       dict(suites={}, home=False)):
            with self.assertRaisesRegex(ValueError, 'infrastructure-only domain link cannot dispatch journeys'):
                with appliance.fresh(None, 1, None, domain_link=object(), **kwargs):
                    self.fail('unexpected VM launch')

    def test_infrastructure_sso_selects_current_commissioning_without_cases(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root); image=path/'image'; image.write_bytes(b'offline pattern')
            site=SimpleNamespace(site_id='offline',web=4567)
            with patch('appliance.fresh',return_value=nullcontext(site)) as start, patch('appliance.exchange') as hello, \
                    patch('appliance.resource.setrlimit'):
                with appliance.boot(image,hashlib.sha256(image.read_bytes()).hexdigest(),path) as (port,_):
                    self.assertEqual(port,4567)
            self.assertEqual(start.call_args.args[-1],{})
            self.assertTrue(start.call_args.kwargs['media'])
            self.assertEqual(start.call_args.kwargs['elastic_base_gib'],8)
            self.assertFalse(start.call_args.kwargs.get('rtc',False))
            self.assertFalse(start.call_args.kwargs.get('terminal',False))
            self.assertEqual(hello.call_args.args[-1],b'DOMAIN1')

    def test_application_redirects_are_https_exact_and_confidential(self):
        names = [host for host in HOSTS if host != verify.AUTH][:17]
        clients = [dict(clientId=h, redirectUris=['https://'+h+'/return'], webOrigins=['https://'+h],
                        publicClient=False, directAccessGrantsEnabled=False) for h in names]
        realm = dict(realm='p0v3', sslRequired='all', clients=clients)
        check_realm(json.dumps(realm))
        for update in (dict(clientId=names[1]), dict(publicClient=True), dict(directAccessGrantsEnabled=True),
                       dict(redirectUris=['https://'+names[0]+'/*']), dict(redirectUris=['https://'+names[1]+'/return']),
                       dict(webOrigins=['http://'+names[0]]), dict(redirectUris=['https://auth.p0.home.arpa/return'])):
            with self.subTest(update=update), self.assertRaises(ValueError):
                check_realm(json.dumps({**realm, 'clients': [{**clients[0], **update}, *clients[1:]]}))

    def test_public_verifier_refuses_local_or_mixed_answers(self):
        answers = [(2, 1, 6, '', ('127.0.0.1', 443)), (2, 1, 6, '', ('1.1.1.1', 443))]
        with patch.object(socket, 'getaddrinfo', return_value=answers), patch.object(socket, 'create_connection') as call:
            with self.assertRaises(RuntimeError):
                verify.connect(443, verify.AUTH, None, None, '1.1.1.1')
            call.assert_not_called()

    def test_external_verifier_refuses_trust_overrides_and_tls_key_logging(self):
        ip = ipaddress.IPv4Address('1.1.1.1')
        for variable in ('SSL_CERT_FILE','SSL_CERT_DIR','SSLKEYLOGFILE'):
            with patch.dict(os.environ,{variable:'/test'}), patch.object(verify,'verify_edge') as connection:
                with self.assertRaisesRegex(RuntimeError,'ordinary system trust'):
                    verify.external_verification(ip,'f'*64,'sso')
                connection.assert_not_called()

    def test_external_receipt_requires_verifier_success_and_is_not_qualification(self):
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch)/'receipt.json'
            ip = ipaddress.IPv4Address('1.1.1.1')
            with patch.object(verify, 'verify_edge', side_effect=RuntimeError('TLS control refused')):
                with self.assertRaises(RuntimeError):
                    verify.external_verification(ip, 'f'*64, 'direct', out)
                self.assertFalse(out.exists())
            with patch.object(verify, 'verify_edge') as verified:
                verify.external_verification(ip, 'f'*64, 'direct', out)
                with self.assertRaises(FileExistsError):
                    verify.external_verification(ip, 'f'*64, 'sso', out)
                self.assertEqual(verified.call_args.kwargs, {'profile':'sso'})
            receipt = json.loads(out.read_text())
            self.assertEqual((receipt['hostCount'],receipt['authMode'],receipt['issuer'],receipt['journeys']),
                             (1,'direct',None,0))
            self.assertEqual(receipt['leafSha256'], 'f'*64)

    def test_direct_transport_refuses_sso_handoffs_and_rtc(self):
        for kwargs in (dict(domain_link=None), dict(domain_link=object(), rtc=True),
                       dict(domain_link=object(), home=True), dict(domain_link=object(), disjoint=True)):
            with self.assertRaisesRegex(ValueError, 'native-only'):
                with appliance.fresh(None, 1, None, {}, domain_direct=True, **kwargs):
                    self.fail('unexpected VM launch')
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch)/'observer'
            observer(path, {}, domain_direct=True)
            self.assertIn('grep -Fxq chore-native-roster', path.read_text())
            self.assertNotIn('full-stack-sso-roster', path.read_text())

    def test_only_fixed_status_crosses_the_link(self):
        for data in (b'LOADED\n', b'LEAF\n', b'unexpected data\n', b'LOADED'):
            local, remote = socket.socketpair()
            with local, remote:
                remote.sendall(data)
                remote.close()
                if data == b'LOADED\n':
                    leaf_link.exchange(local, b'LOADED')
                else:
                    with self.assertRaises(RuntimeError) as refused:
                        leaf_link.exchange(local, b'LOADED')
                    self.assertNotIn('unexpected data', str(refused.exception))

    def test_credential_frame_is_bounded(self):
        with self.assertRaises(EOFError):
            guest.read(io.BytesIO(b'abc'), 4)
        for chain, key in [(b'', b'x'), (b'x'*32769, b'y'), (b'x', b'y'*8193)]:
            with self.assertRaises(RuntimeError):
                leaf_link.provision(None, chain, key)


class Records:
    base = '/dns'

    def __init__(self):
        self.data = {name:dict(type='A', name=name, content='1.1.1.1', proxied=not name.startswith('mail.'))
                     for name in (ZONE, '*.'+ZONE, 'mail.'+ZONE)}
        self.lost = False

    def records(self, name=None):
        return [d.copy() for d in self.data.values() if name is None or d['name'] == name]

    def request(self, method, path, body=None):
        if method == 'POST':
            result = dict(body, id=hashlib.md5(body['name'].encode(), usedforsecurity=False).hexdigest())
            self.data[result['name']] = result
            if self.lost:
                raise TimeoutError
            return result
        if method == 'DELETE':
            name, = [n for n,r in self.data.items() if path == '/dns/'+str(r.get('id'))]
            return self.data.pop(name)
        raise AssertionError('unexpected method')


class DNS(unittest.TestCase):
    def setUp(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(cloud, 'STATE', state))
        self.api = Records()
        self.lease = cloud.Leases(self.api, state)
        self.before = self.api.records()

    def test_only_approved_a_records_and_cleanup_on_error(self):
        with self.assertRaisesRegex(ValueError, 'stop'):
            with self.lease.published('1.1.1.1'):
                self.assertEqual(set(self.api.data)-{r['name'] for r in self.before}, set(HOSTS))
                self.assertTrue(all(not self.api.data[name]['proxied'] for name in HOSTS))
                raise ValueError('stop')
        self.assertEqual(self.api.records(), self.before)

    def test_stop_during_publication_rolls_back_partial_dns(self):
        stopped = threading.Event()
        create = self.lease.create
        def first(*args):
            create(*args)
            stopped.set()
        with patch.object(self.lease, 'create', side_effect=first) as calls:
            with self.assertRaises(InterruptedError):
                with self.lease.published('1.1.1.1', stopped=stopped):
                    self.fail('unexpected activation')
            self.assertEqual(calls.call_count, 1)
        self.assertEqual(self.api.records(), self.before)

    def test_no_overwrite_and_no_foreign_removal(self):
        name = HOSTS[0]
        self.lease.create('A', name, '1.1.1.1')
        self.api.data[name]['id'] = 'f'*32
        with self.assertRaises(RuntimeError):
            self.lease.create('A', name, '1.1.1.1')
        with self.assertRaises(RuntimeError):
            self.lease.clean('A')
        self.assertIn(name, self.api.data)

    def test_cleanup_preserves_operator_edits(self):
        for name, update in zip(HOSTS, [dict(ttl=300), dict(tags=['do-not-delete']), dict(proxied=True),
                                        dict(comment='not ours'), dict(content='8.8.8.8')]):
            self.lease.create('A', name, '1.1.1.1')
            self.api.data[name].update(update)
            with self.assertRaises(RuntimeError):
                self.lease.remove('A', name, '1.1.1.1')
            self.assertIn(name, self.api.data)

    def test_publication_and_issuance_do_not_remove_each_others_records(self):
        name = '_acme-challenge.auth.'+ZONE
        with self.lease.published('1.1.1.1'):
            self.lease.create('TXT', name, 'a'*43)
            with self.assertRaises(BlockingIOError):
                with cloud.lock('publication'):
                    self.fail('overlapping publication')
        self.assertIn(name, self.api.data)
        self.lease.clean('TXT')
        self.assertEqual(self.api.records(), self.before)

    def test_lost_create_response(self):
        self.api.lost = True
        with self.assertRaises(TimeoutError):
            with self.lease.published('1.1.1.1'):
                self.fail('unexpected activation')
        self.assertEqual(self.api.records(), self.before)

    def test_validation_cleanup_only_matches_our_txt(self):
        name = '_acme-challenge.auth.'+ZONE
        self.lease.create('TXT', name, 'a'*43)
        self.assertEqual(self.api.data[name]['content'], '"'+'a'*43+'"')
        with self.assertRaises(RuntimeError):
            self.lease.remove('TXT', name, 'z'*43)
        self.lease.remove('TXT', name, 'a'*43)
        self.assertEqual(self.api.records(), self.before)

    def test_separate_direct_leases_cannot_change_sso_hosts(self):
        direct = cloud.Leases(self.api, cloud.STATE, profile='direct')
        with self.assertRaises(RuntimeError):
            self.lease.create('A', DIRECT_HOST, '1.1.1.1')
        with self.assertRaises(RuntimeError):
            direct.create('A', HOSTS[0], '1.1.1.1')
        with self.assertRaises(RuntimeError):
            direct.create('TXT', '_acme-challenge.'+HOSTS[0], 'b'*43)
        with direct.published('1.1.1.1'):
            self.lease.clean('A')
            self.assertEqual(set(self.api.data)-{r['name'] for r in self.before}, {DIRECT_HOST})
        self.assertEqual(self.api.records(), self.before)

    def test_no_wildcard_or_mail_changes(self):
        for name in (ZONE, '*.'+ZONE, 'mail.'+ZONE, 'qbittorrent.'+ZONE, 'fake.'+ZONE):
            with self.assertRaises(RuntimeError):
                self.lease.create('A', name, '1.1.1.1')
            with self.assertRaises(RuntimeError):
                self.lease.create('TXT', '_acme-challenge.'+name, 'b'*43)
        self.assertEqual(self.api.records(), self.before)

    def test_wrong_origin_address_blocks_all_writes(self):
        with self.assertRaises(RuntimeError):
            with self.lease.published('8.8.8.8'):
                self.fail('unexpected activation')
        self.assertEqual(self.api.records(), self.before)


class Certificate(unittest.TestCase):
    def test_agreement_is_explicit_and_not_reused_on_renew(self):
        with self.assertRaises(RuntimeError):
            certificates.command('certonly', False)
        issue = certificates.command('certonly', True)
        self.assertIn('--agree-tos', issue)
        self.assertIn(','.join(HOSTS), issue)
        self.assertIn('dns', issue)
        self.assertNotIn('--agree-tos', certificates.command('renew', False))
        self.assertNotIn(str(cloud.TOKEN), str(issue))

    def test_direct_lineage_and_hooks_are_separate(self):
        issue = certificates.command('certonly', True, profile='direct')
        self.assertEqual(issue[issue.index('--cert-name')+1], 'p0-datamancy-direct')
        self.assertEqual(issue[issue.index('--domains')+1], DIRECT_HOST)
        self.assertTrue(issue[issue.index('--manual-auth-hook')+1].endswith(' --profile direct auth'))
        with self.assertRaises(ValueError): certificates.command('certonly', True, profile='both')

    def test_exact_sans_private_key_and_trust(self):
        with tempfile.TemporaryDirectory() as work:
            d = Path(work)
            def openssl(*args):
                sp.run(['openssl', *args], check=True, capture_output=True, cwd=d)
            opts = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes']
            openssl('req', *opts, '-x509', '-days','5', '-subj','/CN=local', '-keyout','ca.key', '-out','ca.pem')
            openssl('req', *opts, '-subj','/CN=auth.datamancy.net', '-keyout','privkey.pem', '-out','leaf.csr')
            key = d/'privkey.pem'
            key.chmod(0o600)
            def sign(names):
                (d/'extensions').write_text('subjectAltName='+','.join('DNS:'+h for h in names)+'\n')
                openssl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-days', '3',
                        '-extfile', 'extensions', '-out', 'leaf.pem')
                (d/'fullchain.pem').write_bytes((d/'leaf.pem').read_bytes()+(d/'ca.pem').read_bytes())
            sign(['*.'+ZONE])
            with self.assertRaises(RuntimeError):
                certificates.verified_leaf(d, [d/'ca.pem'])
            sign([DIRECT_HOST])
            certificates.verified_leaf(d, [d/'ca.pem'], profile='direct')
            with self.assertRaises(RuntimeError): certificates.verified_leaf(d, [d/'ca.pem'])
            sign(HOSTS)
            certificates.verified_leaf(d, [d/'ca.pem'])
            with self.assertRaises(RuntimeError): certificates.verified_leaf(d, [d/'ca.pem'], profile='direct')
            with self.assertRaises(sp.CalledProcessError):
                certificates.verified_leaf(d)
            key.chmod(0o644)
            with self.assertRaises(RuntimeError):
                certificates.verified_leaf(d, [d/'ca.pem'])
            key.chmod(0o600)
            key.write_bytes((d/'ca.key').read_bytes())
            with self.assertRaises(ssl.SSLError):
                certificates.verified_leaf(d, [d/'ca.pem'])


class Forwarding(unittest.IsolatedAsyncioTestCase):
    def test_explicit_source_only(self):
        self.assertEqual(addresses('192.168.1.5', '1.1.1.1', ['8.8.8.8']), {'8.8.8.8'})
        for allow in ([], ['1.1.1.1'], ['0.0.0.0'], ['127.0.0.1'], ['8.8.8.0/24']):
            with self.assertRaises((ValueError, RuntimeError)):
                addresses('192.168.1.5', '1.1.1.1', allow)
        with self.assertRaises(RuntimeError):
            addresses('0.0.0.0', '1.1.1.1', ['8.8.8.8'])

    async def test_deadline_closes_the_listener_and_active_connections(self):
        connected = asyncio.Event()
        closed = asyncio.Event()
        async def upstream(reader, writer):
            connected.set()
            try:
                await reader.read()
            finally:
                writer.close()
                closed.set()
        async with await asyncio.start_server(upstream, '127.0.0.1', 0) as target:
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0))
                port = listener.getsockname()[1]
                with patch('builtins.print'):
                    task = asyncio.create_task(window(listener, {'127.0.0.1'}, target.sockets[0].getsockname()[1],
                                                      None, None, .3, threading.Event()))
                    async with asyncio.timeout(3):
                        while not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
                            await asyncio.sleep(.005)
                        reader, writer = await asyncio.open_connection('127.0.0.1', port)
                        try:
                            await connected.wait()
                            await task
                            self.assertEqual(await reader.read(1), b'')
                            await closed.wait()
                            with self.assertRaises(ConnectionRefusedError):
                                await asyncio.open_connection('127.0.0.1', port)
                        finally:
                            writer.close()
                            await writer.wait_closed()

    async def test_peer_not_forwarded_header(self):
        reached = []
        async def echo(reader, writer):
            reached.append(True)
            writer.write(await reader.read(1024))
            await writer.drain()
            writer.close()
        async with await asyncio.start_server(echo, '127.0.0.1', 0) as target:
            relay = Relay({'127.0.0.2'}, target.sockets[0].getsockname()[1])
            async with await asyncio.start_server(relay.client, '127.0.0.1', 0) as proxy:
                for source, admitted in [('127.0.0.1', False), ('127.0.0.2', True)]:
                    data = b'X-Forwarded-For: 127.0.0.2\r\n'
                    reader, writer = await asyncio.open_connection('127.0.0.1', proxy.sockets[0].getsockname()[1],
                                                                   local_addr=(source, 0))
                    try:
                        writer.write(data)
                        try:
                            reply = await asyncio.wait_for(reader.read(1024), 2)
                        except ConnectionResetError:
                            reply = b''
                        self.assertEqual(reply, data if admitted else b'')
                        self.assertEqual(bool(reached), admitted)
                    finally:
                        writer.close()
                await relay.close()
