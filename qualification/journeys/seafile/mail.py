"""Compatibility entry point for the disposable verification inbox."""
from pathlib import Path
import runpy
import sys

if __name__ == '__main__':
    core = Path(__file__).resolve().parents[2]/'journey_core'
    sys.path.insert(0, str(core))
    runpy.run_path(str(core/'mail.py'), run_name='__main__')
