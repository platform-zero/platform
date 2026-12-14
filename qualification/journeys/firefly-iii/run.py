#!/usr/bin/env python3
"""Exercise a synthetic household ledger through the private Firefly browser route."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import auth_mode, run_web

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--sso', action='store_true', help='require generated SSO with two ordinary members and an issuer-only user')
    modes.add_argument('--direct', action='store_true', help='require the issuer-free native finance image and member roster')
    p.add_argument('--importer', action='store_true', help='exercise manual CSV consent, mapping and ledger readback')
    p.add_argument('image', type=Path)
    p.add_argument('scratch', type=Path)
    args = p.parse_args()
    run_web(HERE,args,auth_mode(args),historical='firefly',
            old_settings={'PW_FINANCE_CONTROLS':'0','PW_FINANCE_MODE':'sso'})
