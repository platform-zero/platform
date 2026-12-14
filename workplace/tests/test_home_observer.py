"""Run the shipped HA issuer/role witness on synthetic scoped and domain inputs."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from uuid import uuid4


class HomeObserver(unittest.TestCase):
    def test_image_selects_one_issuer(self):
        source=(Path(__file__).resolve().parents[2]/'qualification/journeys/seafile/guest.sh').read_text()
        code=source.split('> "$dir/home-ids" <<\'PY\' || ha_ids_failed\n',1)[1].split('\nPY\n',1)[0]
        code=code.replace("pathlib.Path('/usr/share/p0/domain.json')","s/'domain.json'")
        scoped='https://auth.p0.home.arpa/realms/p0v3';domain='https://auth.datamancy.net/realms/p0v3'
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'inputs').mkdir()
            storage=root/'volumes/homeassistant-config/.storage';storage.mkdir(parents=True)
            people=[dict(username=name,id=str(uuid4())) for name in ('labowner','homeresident','homeexcluded')]
            (root/'inputs/identity-realm.json').write_text(json.dumps(dict(users=people)))
            def auth(issuer):
                users=[];creds=[]
                for i,(title,group) in enumerate([('House owner','system-admin'),('House resident','system-users')]):
                    uid=uuid4().hex;key=sha256((issuer+'.'+people[i]['id']).encode('ascii')).hexdigest()
                    users.append(dict(name=title,id=uid,group_ids=[group],is_owner=i==0,is_active=True,system_generated=False))
                    creds.append(dict(user_id=uid,auth_provider_type='auth_oidc',auth_provider_id='default',data=dict(sub=key)))
                (storage/'auth').write_text(json.dumps(dict(data=dict(users=users,credentials=creds))))
                return subprocess.run([sys.executable,'-IB','-c',code,tmp,'original'],capture_output=True).returncode
            self.assertEqual(auth(scoped),0);self.assertNotEqual(auth(domain),0)
            (root/'domain.json').write_text(json.dumps(dict(profile='datamancy-sso-v1',issuer=domain)))
            self.assertEqual(auth(domain),0);self.assertNotEqual(auth(scoped),0)
            (root/'domain.json').write_text(json.dumps(dict(profile='datamancy-sso-v1',issuer=scoped)))
            self.assertNotEqual(auth(scoped),0)


if __name__=='__main__': unittest.main()
