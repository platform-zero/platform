"""Host-only tests of the release script's RPC contract, not native evidence."""
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SOURCE = Path(__file__).resolve().parents[5] / "compiler/src/main/resources/runtime/seafile-commission-owner.py"
SPEC = importlib.util.spec_from_file_location("seafile_commission_owner", SOURCE)
SCRIPT = importlib.util.module_from_spec(SPEC)
with patch.dict(sys.modules, {"seaserv": SimpleNamespace(ccnet_api=None)}):
    SPEC.loader.exec_module(SCRIPT)


class CommissionOwnerTest(unittest.TestCase):
    def setUp(self):
        self.owner = {"email": "local-owner@example.invalid", "password": "ab" * 32}
        self.api = Mock()
        self.api.add_emailuser.return_value = 0
        self.api.validate_emailuser.return_value = 0
        self.native = SimpleNamespace(id=7, email=self.owner["email"], is_staff=0, is_active=1)
        self.api.get_emailuser.side_effect = [None, self.native]

    def test_creates_and_authenticates_only_the_commissioned_library_owner(self):
        SCRIPT.initialize(self.api, self.owner)
        self.api.add_emailuser.assert_called_once_with(self.owner["email"], self.owner["password"], 0, 1)
        self.api.validate_emailuser.assert_called_once_with(self.owner["email"], self.owner["password"])
        self.assertEqual(self.api.get_emailuser.call_count, 2)

    def test_never_reuses_or_replaces_existing_identity(self):
        self.api.get_emailuser.side_effect = [self.native]
        with self.assertRaisesRegex(SystemExit, "Existing Seafile user retained"):
            SCRIPT.initialize(self.api, self.owner)
        self.api.add_emailuser.assert_not_called()
        self.api.validate_emailuser.assert_not_called()

    def test_rejects_staff_or_unusable_password_even_after_native_creation_succeeds(self):
        self.api.validate_emailuser.return_value = -1
        with self.assertRaisesRegex(SystemExit, "Native Seafile owner readback failed"):
            SCRIPT.initialize(self.api, self.owner)
        self.native.is_staff = 1
        self.api.reset_mock()
        self.api.get_emailuser.side_effect = [None, self.native]
        self.api.validate_emailuser.return_value = 0
        with self.assertRaisesRegex(SystemExit, "Native Seafile owner readback failed"):
            SCRIPT.initialize(self.api, self.owner)
        self.api.validate_emailuser.assert_not_called()

    def test_rejects_old_fixture_map_and_unrendered_credentials(self):
        for bad in ({"owner": self.owner["password"], "reader": "ef" * 32},
                    {**self.owner, "password": "{{p0:hex:seafile-owner-password}}"}):
            with self.assertRaises(SystemExit):
                SCRIPT.initialize(self.api, bad)
        self.api.get_emailuser.assert_not_called()
        self.api.add_emailuser.assert_not_called()


if __name__ == "__main__":
    unittest.main()
