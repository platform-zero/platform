"""Exercise only synthetic receipt layouts; no site, key, disk or archive is opened."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest

R = runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/index-owner-appliance-receipts.py'))
IMAGE = '1'*64
SITE = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'


class ReceiptIndex(unittest.TestCase):
    def fixture(self, search=False):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        root=Path(temp.name).resolve()
        def put(name,doc):
            file=root/name;file.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            data=json.dumps(doc,separators=(',',':')).encode()
            file.write_bytes(data);file.chmod(0o600)
            return R['sha'](data)
        service='searxng' if search else 'keycloak';key=service+'--workflow--web--browser'
        row = dict(serviceId=service, journey='workflow', surface='WEB', variant='BROWSER',
                  assertions=['original'], restoreAssertions=['restored-original'])
        manifest = json.dumps({'cases': [row]}).encode()
        manifest_file = root/'synthetic-manifest.json'
        manifest_file.write_bytes(manifest)
        self.index = lambda case, image: R['index'](case, image, manifest_file)
        case=put('case-intent.json',dict(case=key,mode='scoped-appliance-browser',imageSha256=IMAGE,
            recoveryKeyProvisioning='first-start-v1',manifestSha256=R['sha'](manifest),sourceClosureSha256='2'*64,
            invocationId=SITE,policySha256='3'*64))
        recipient='age1'+'a'*58
        binding=dict(schemaVersion=1,siteUuid=SITE,recipient=recipient,recipientSha256=R['sha'](recipient.encode()))
        put('vm/recovery-binding.json',binding)
        public=put('recovery-binding.json',dict(binding,caseIntentSha256=case))
        site=put('vm/site-custody.json',dict(policySha256='3'*64))
        search_source=put('vm/searxng/source-oracle.json',{'source':'model'}) if search else None
        mail=put('vm/keycloak/owner-mail.result.json',{'delivery':'model'}) if search else None
        install=None
        for i,(phase,short,file) in enumerate(R['PHASES']):
            intent=put(phase+'-intent.json',dict(invocationId=SITE,phase=phase,caseIntentSha256=case,recoveryBindingSha256=public,
                 **({'installResultSha256':install} if i else {})))
            witness=put(f'vm/keycloak/{phase}.result.json',{'witness':phase})
            note=dict(phase=phase,policyInjected=not i,identityMatched=True,namedBrowserWitness=True,
                      keycloakAccountUiWitness=True,nativeInitializersSettled=True,cleanShutdown=True,offlineFsck=True)
            result=dict(invocationId=SITE,case=key,phaseIntentSha256=intent,siteOracleSha256=site,strictUiWitnessSha256=witness,
                        phase=short.upper() if short!='reboot' else short)
            if search:
                note['searxngGroupRouteWitness']=True
                result.update(searchUiWitnessSha256=put(f'vm/searxng/{short}.result.json',{'search':short}),
                              originalSearchOracleSha256=search_source,originalPrivateDeliverySha256=mail)
            if not i:result['assertions']=dict.fromkeys(row['assertions'],True)
            if i==2:
                result.update(sourceInstallSha256=install,stoppedSourceSha256='4'*64,
                              assertions=dict.fromkeys(row['restoreAssertions'],True))
                note.update(independentAuthenticatedByteExactRestore=True,sourceAndRootUnchanged=True)
            pin=put(file,result);put(f'vm/{phase}/verified.json',note)
            if not i:install=pin
        return root,put

    def test_both_browser_scopes_produce_only_an_index(self):
        for search in (False,True):
            root,_=self.fixture(search)
            out=self.index(root,IMAGE)
            self.assertEqual(out['kind'],'receipt-index-only')
            self.assertTrue(out['independentDiskAndImageReviewRequired'])
            self.assertEqual(set(out['phases']),{'install','reboot','restore'})
            self.assertNotIn('age1',json.dumps(out))
            with self.assertRaises(ValueError):self.index(root,'9'*64)

    def test_wrong_recovery_notes_and_stopped_case_are_refused(self):
        root,put=self.fixture()
        file='vm/restore/verified.json'; note=json.loads((root/file).read_bytes())
        put(file,dict(note,policyInjected=True))
        with self.assertRaisesRegex(ValueError,'missing phase checks'):self.index(root,IMAGE)
        put(file,note);put('stopped.json',{'stop':'model'})
        with self.assertRaisesRegex(ValueError,'owner-only case'):self.index(root,IMAGE)

    def test_changed_witness_or_symlink_cannot_count(self):
        root,put=self.fixture(True)
        witness='vm/searxng/reboot.result.json'
        put(witness,{'replacement':'model'})
        with self.assertRaisesRegex(ValueError,'differs'):self.index(root,IMAGE)
        (root/witness).unlink()
        (root/witness).symlink_to(root/'vm/searxng/install.result.json')
        with self.assertRaisesRegex(ValueError,'noncanonical'):self.index(root,IMAGE)


if __name__ == '__main__':
    unittest.main()
