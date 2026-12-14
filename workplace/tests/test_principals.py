import sqlite3
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from principals import initialize,lookup,provision


class Accounts(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.directory=Path(temp.name)
        self.actor={'issuer':'https://auth.journey.test/realms/lab','sub':'first'}
        self.args=(self.directory,'planka','https://board.journey.test')
        initialize(self.directory)

    def test_stable_read_not_provisioning(self):
        with self.assertRaises(FileExistsError): initialize(self.directory)
        with self.assertRaises(PermissionError): lookup(*self.args,self.actor)
        create=Mock(return_value='123')
        self.assertEqual(provision(*self.args,self.actor,create),'123')
        self.assertEqual(lookup(*self.args,self.actor),'123')
        for change in ({'issuer':'https://other.journey.test'},{'sub':'second'},{'email':'not-an-identity'}):
            with self.assertRaises(PermissionError): lookup(*self.args,dict(self.actor,**change))
        with self.assertRaises(sqlite3.IntegrityError): provision(*self.args,self.actor,create)
        create.assert_called_once_with()
        with self.assertRaises(sqlite3.IntegrityError): provision(*self.args,dict(self.actor,sub='second'),lambda:'123')
        with self.assertRaises(PermissionError): lookup(*self.args,dict(self.actor,sub='second'))
        with self.assertRaises(PermissionError): lookup(self.directory,'planka','https://other.journey.test',self.actor)

    def test_lost_response_is_never_replayed(self):
        create=Mock(side_effect=TimeoutError)
        with self.assertRaises(TimeoutError): provision(*self.args,self.actor,create)
        with self.assertRaises(sqlite3.IntegrityError): provision(*self.args,self.actor,create)
        with self.assertRaises(PermissionError): lookup(*self.args,self.actor)
        create.assert_called_once_with()

    def test_missing_registry_and_unsafe_origin(self):
        for origin in ('http://site','https://name@site','https://site/path','https://site:443'):
            with self.assertRaises(PermissionError): lookup(self.directory,'planka',origin,self.actor)
        (self.directory/'principals.sqlite').unlink()
        with self.assertRaises(FileNotFoundError): lookup(*self.args,self.actor)
        self.assertFalse(list(self.directory.iterdir()))


if __name__=='__main__': unittest.main()
