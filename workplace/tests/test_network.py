import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'guest'))
from network import DEFAULT, render


class Egress(unittest.TestCase):
    def test_default_peer_only(self):
        rules,args=render(DEFAULT)
        self.assertEqual(args.splitlines(),['--add-host='+label+'.p0.home.arpa:10.77.0.1'
                                            for label in ('auth','websearch','planka')])
        self.assertNotIn('oifname',rules)
        self.assertIn('10.77.0.1 tcp dport 443 accept',rules)
        self.assertIn('ip daddr 10.77.0.2 drop',rules)
        self.assertTrue(rules.endswith('meta skuid 10000-19999 drop\n }\n}\n'))

    def test_explicit_mail(self):
        self.assertNotIn('2993',render(DEFAULT)[0])
        rules,args=render(dict(DEFAULT,services=['auth','mail','donetick-native']))
        self.assertIn('10.77.0.1 tcp dport { 2465, 2993 } accept',rules)
        self.assertIn('--add-host=mail:10.77.0.1',args.splitlines())
        self.assertNotIn('mail.p0.',args)
        self.assertNotIn(' 25 ',rules)

    def test_portable_allowlist(self):
        wan=dict(resolver='9.9.9.9',infrastructure=['93.184.216.34/32'])
        rules,args=render(dict(domain='journey.test',services=['auth','wiki'],internet=wan))
        self.assertEqual(args.splitlines(),['--add-host=auth.journey.test:10.77.0.1',
                                          '--add-host=wiki.journey.test:10.77.0.1','--dns=9.9.9.9'])
        for network in ('93.184.216.34/32','10.0.0.0/8','169.254.0.0/16','100.64.0.0/10','127.0.0.0/8',
                        '172.16.0.0/12','192.168.0.0/16','224.0.0.0/3'):
            self.assertLess(rules.index(network+' drop'),rules.index('oifname "wp-out"'))
        for resolver in ('93.184.216.34','127.0.0.1','::1','192.168.0.11','10.0.2.2','224.0.0.1'):
            with self.assertRaises(ValueError): render(dict(DEFAULT,internet=dict(wan,resolver=resolver)))
        with self.assertRaises(ValueError): render(dict(DEFAULT,internet=dict(wan,infrastructure=[])))

    def test_no_argument_or_firewall_injection(self):
        for override in (dict(domain='site.test\n--privileged'),dict(services=['auth','postgres']),
                         dict(services=['auth','auth']),dict(services=['auth','wiki:127.0.0.1']),
                         dict(domain='1.1.1.1'),dict(routes=[]),
                         dict(internet=dict(resolver='9.9.9.9',infrastructure=['1.1.1.1 accept']))):
            with self.assertRaises(ValueError): render(dict(DEFAULT,**override))


if __name__=='__main__':
    # Optional local syntax check, confined to a brand new loopback-only namespace.
    if sys.argv[1:]==['--check-nft']:
        if os.getuid()==0: raise SystemExit('unprivileged invocation required')
        for wan in (None,dict(resolver='9.9.9.9',infrastructure=['93.184.216.34/32'])):
            rules,_=render(dict(DEFAULT,internet=wan))
            subprocess.run(['unshare','--user','--map-root-user','--net','--','/usr/sbin/nft','-c','-f','-'],
                           input=rules,text=True,check=True)
    else: unittest.main()
