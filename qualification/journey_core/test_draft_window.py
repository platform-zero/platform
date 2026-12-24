import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import draft_case as draft


class Folder:
    capabilities=('UIDPLUS','UNSELECT')

    def __init__(self):
        self.tags={};self.deleted=set();self.epoch=b'79';self.writes=[];self.examine=True

    def add(self,n):
        g=dict(uid=n*2,deleted=[n*2-1],tag=f'{n:012x}')
        self.tags[n*2]=self.tags[n*2-1]=g['tag'];self.deleted.add(n*2-1)
        return g

    def select(self,name,readonly):
        assert name=='Drafts';self.examine=readonly
        return 'OK',[str(len(self.tags)).encode()]

    def unselect(self):self.examine=True;return 'OK',[]
    def response(self,key):return key,[self.epoch]

    def uid(self,action,*args):
        if action=='SEARCH':
            assert args[0] is None
            ids=set(self.tags)
            if args[1]=='UNDELETED':ids-=self.deleted
            elif args[1]=='DELETED':ids=self.deleted
            elif args[1]=='HEADER':
                assert args[2]=='Subject'
                ids={i for i,t in self.tags.items() if args[3]=='"Field note '+t+'"'}
            else:assert args[1]=='UNSEEN'
            return 'OK',[' '.join(map(str,sorted(ids,reverse=True))).encode()]
        if action=='FETCH':
            uid=int(args[0]);assert uid in self.deleted and args[1]=='(UID BODYSTRUCTURE)'
            tag=getattr(self,'upload_tag',self.tags[uid])
            line=f'1 (UID {uid} BODYSTRUCTURE (("APPLICATION" "OCTET-STREAM" NIL NIL NIL "BASE64" 202 NIL ("attachment" ("filename" "field-{tag}.bin"))) "MIXED"))'
            return 'OK',[getattr(self,'metadata',line.encode())]
        assert not self.examine
        self.writes.append((action,args[0]))
        if action=='STORE':
            assert args[1:]==('+FLAGS.SILENT',r'(\Deleted)');self.deleted.add(int(args[0]))
        else:
            assert action=='EXPUNGE'
            for uid in map(int,args[0].split(',')):
                self.deleted.remove(uid);del self.tags[uid]
        return 'OK',[]


class DraftWindow(unittest.TestCase):
    def test_bounded_uid_only_retirement(self):
        box=Folder();epoch,groups=draft.inspect_folder(box,[])
        for i in range(1,8):
            item=box.add(i)
            _,groups=draft.inspect_folder(box,groups,validity=epoch,new=(item['tag'],i*2,i*2-1))
            if i>3:
                groups=draft.retire(box,epoch,groups)
                oldest=(i-3)*2
                self.assertEqual(box.writes[-2:],[('STORE',str(oldest)),('EXPUNGE',f'{oldest-1},{oldest}')])
            self.assertEqual(len(box.tags),2*min(i,3));self.assertTrue(box.examine)

    def test_refuse_contamination_before_mutation(self):
        for problem in ('changed','foreign','unseen','stale','moved','without-uidplus','invalid'):
            with self.subTest(problem=problem):
                box=Folder();groups=[box.add(i) for i in range(1,5)]
                if problem=='changed':box.epoch=b'80'
                if problem=='foreign':box.tags[5]='ordinary'
                if problem=='unseen':box.deleted.add(6)
                if problem=='stale':groups[0]['uid']=8
                if problem=='moved':box.tags[12]=box.tags.pop(8)
                if problem=='without-uidplus':box.capabilities=()
                if problem=='invalid':groups[0]['uid']=True
                with self.assertRaises(PermissionError):draft.retire(box,79,groups)
                self.assertFalse(box.writes)

    def test_save_uid_must_be_new_and_canonical(self):
        box=Folder();g=box.add(1);new=box.add(2)
        for uid in (1,2,3,5,2**32,True):
            with self.assertRaises(PermissionError):draft.inspect_folder(box,[g],validity=79,new=(new['tag'],uid,3))
        box.tags[3]='no-subject-yet'
        with self.assertRaises(PermissionError):draft.inspect_folder(box,[g],validity=79,new=(new['tag'],4,3))
        box.upload_tag=new['tag']
        for bad in (b'1 (UID 1 BODYSTRUCTURE ("filename" "field-000000000002.bin"))',
                    b'1 (UID 3 BODYSTRUCTURE ("filename" "field-000000000002.bin" "filename" "other"))',
                    b'1 (UID 3 BODYSTRUCTURE ("description" "filename field-000000000002.bin"))',None):
            box.metadata=bad
            with self.assertRaises(PermissionError):draft.inspect_folder(box,[g],validity=79,new=(new['tag'],4,3))
        del box.metadata
        for prior in (None,True,1,2,4,5):
            with self.assertRaises(PermissionError):draft.inspect_folder(box,[g],validity=79,new=(new['tag'],4,prior))
        self.assertEqual(draft.inspect_folder(box,[g],validity=79,new=(new['tag'],4,3))[1],[g,new])
        box.tags[3]=g['tag']
        with self.assertRaises(PermissionError):draft.inspect_folder(box,[g],validity=79,new=(new['tag'],4,3))
        for raw in (b'',b'0',b'01',b'-1',b'4294967296',b'23\n'):
            with self.assertRaises(PermissionError):draft.number(raw)
        self.assertFalse(box.writes)
