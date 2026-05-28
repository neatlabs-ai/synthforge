#!/usr/bin/env python3
"""
SYNTHFORGE — double-click launcher (or: python run.py)
No pip install required. Just run this file.
"""
import sys
import os

# Add this folder to sys.path so Python can find the synthforge package
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if "--cli" in sys.argv or "--headless" in sys.argv:
    from synthforge.cli import cli_main
    cli_main()
else:
    try:
        from synthforge.ui.app import SynthForgeApp
        SynthForgeApp().run()
    except Exception as exc:
        print(f"\n[SYNTHFORGE] Could not start: {exc}\n")
        print("Troubleshooting:")
        print("  1. Make sure Python 3.9+ is installed")
        print("  2. For a better UI: pip install customtkinter")
        print("  3. CLI mode:  python run.py --cli --list-types")
        input("\nPress Enter to exit...")
        sys.exit(1)
