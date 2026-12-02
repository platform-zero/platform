"""Synthetic control for the public-image reviewer. Does not read a product or site."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

REVIEW = runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/review-sogo-image.py'))['review']


class Review(unittest.TestCase):
    def test_foreign_or_writable_input_never_reaches_an_image_tool(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); image=root/'image';image.write_bytes(b'not a release'); image.chmod(0o400)
            with patch.dict(REVIEW.__globals__,run=self.fail):
                with self.assertRaises(ValueError): REVIEW(image,root)
                image.chmod(0o600)
                with self.assertRaises(ValueError): REVIEW(image,root)

    def test_each_file_must_come_from_matching_read_only_media(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); image=root/'image'; image.write_bytes(b'model release'); image.chmod(0o400)
            values={p:b'public model: '+p.encode() for p in REVIEW.__globals__['PINS']}
            values['site-policy.list']=b'owner-email\nowner-login\n'
            sha=lambda raw:hashlib.sha256(raw).hexdigest()
            pins={p:sha(b) for p,b in values.items()}
            info={'format':'qcow2','format-specific':{'data':{}},'virtual-size':4096}
            table={'partitiontable':{'label':'gpt','sectorsize':512,'partitions':[{'start':2048,'type':'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'}]}}
            def tool(args,*,capture=False):
                if args[:2]==['qemu-img','info']:return json.dumps(info).encode()
                if args[:2]==['qemu-img','convert'] or args[0]=='mcopy':return None
                if args[0]=='/usr/sbin/sfdisk':return json.dumps(table).encode()
                self.assertEqual(args[:4],['unsquashfs','-processors','1','-cat']);self.assertTrue(capture)
                name=args[-1].removeprefix('usr/share/p0/');observed.append(name)
                return b'changed' if name==changed else values[name]
            with patch.dict(REVIEW.__globals__,IMAGE=sha(image.read_bytes()),PINS=pins,run=tool):
                for changed in (None,*values):
                    observed=[]
                    if changed is None:
                        result=REVIEW(image,root);self.assertEqual(result['kind'],'public-image-review-only');self.assertEqual(observed,list(values))
                    else:
                        with self.assertRaises(ValueError):REVIEW(image,root)
                        self.assertEqual(observed[-1],changed)
                    self.assertEqual(list(root.iterdir()),[image])

if __name__=='__main__':unittest.main()
