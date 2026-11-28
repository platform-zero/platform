"""Initialize one commissioned local library owner through Seafile's native RPC."""
import json
import re

from seaserv import ccnet_api


def initialize(api, owner):
    if not isinstance(owner, dict) or set(owner) != {"email", "password"}:
        raise SystemExit("Invalid Seafile owner input")
    email, password = owner["email"], owner["password"]
    if (not isinstance(email, str) or len(email) > 128
            or not re.fullmatch(r"[a-z0-9][a-z0-9._%+-]*@[a-z0-9]+(?:[.-][a-z0-9]+)+", email)
            or not isinstance(password, str) or not re.fullmatch(r"[a-f0-9]{64}", password)):
        raise SystemExit("Invalid Seafile owner credentials")
    if api.get_emailuser(email) is not None:
        raise SystemExit("Existing Seafile user retained; refusing initialization")
    # An ordinary active account can own libraries. It need not administer
    # Seafile, create system users, or change site configuration.
    if api.add_emailuser(email, password, 0, 1) != 0:
        raise SystemExit("Native Seafile user creation failed")
    native = api.get_emailuser(email)
    if (native is None or native.email != email or native.id <= 0 or native.is_staff != 0
            or native.is_active != 1 or api.validate_emailuser(email, password) != 0):
        raise SystemExit("Native Seafile owner readback failed")


if __name__ == "__main__":
    try:
        with open("/run/secrets/users.json", encoding="utf-8") as config:
            initialize(ccnet_api, json.load(config))
    except Exception:
        # RPC/decoder details are not a safe place to log credentials.
        raise SystemExit("Seafile owner initialization failed") from None
