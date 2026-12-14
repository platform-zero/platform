#!/usr/bin/env python3
"""Run the Customer creation and refusal journey on a fresh ERPNext site."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import auth_mode, run_web

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path); p.add_argument('scratch', type=Path)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--direct', action='store_true', help='require the generated issuer-free Desk image')
    mode.add_argument('--sso', action='store_true', help='require the generated subject-bound Desk image')
    args = p.parse_args()
    run_web(HERE,args,auth_mode(args),historical='erpnext',old_settings={'ERP_SUITE':'erpnext'})
