"""Compatibility import for the shared stock Android UI adapter."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'journey_core'))
from android_ui import Device

__all__ = ['Device']
