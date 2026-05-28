"""
SYNTHFORGE — Synthetic Data Generator
NEATLABS™ | Security 360, LLC | Service-Disabled Veteran-Owned Small Business

Public API surface for library / programmatic use:

    from synthforge import generate_records, generate_scenario, do_export

    records = generate_records("Sysmon Events", 100)
    output  = do_export(records, "Sysmon Events", "JSON")
"""
import sys as _sys
import os as _os

# Ensure the project root is on sys.path regardless of how the app was launched
_PKG_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _PKG_ROOT not in _sys.path:
    _sys.path.insert(0, _PKG_ROOT)

from synthforge.config import generate_records, CATEGORIES, DISPATCH, apply_theme
from synthforge.scenario import generate_scenario, SCENARIOS
from synthforge.export import do_export, EXPORT_FORMATS

__version__ = "1.0.4"
__author__  = "Randy Bator — NEATLABS™ / Security 360, LLC"
__license__ = "MIT"

__all__ = [
    "generate_records",
    "generate_scenario",
    "do_export",
    "CATEGORIES",
    "DISPATCH",
    "SCENARIOS",
    "EXPORT_FORMATS",
    "apply_theme",
]
