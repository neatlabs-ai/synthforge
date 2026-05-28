"""
SYNTHFORGE — run as a module from the project root.
Adds the project root to sys.path so no pip install is needed.
"""
import sys
import os

# Ensure the folder containing the 'synthforge' package is on the path
_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

def main():
    if "--cli" in sys.argv or "--headless" in sys.argv:
        from synthforge.cli import cli_main
        cli_main()
    else:
        try:
            from synthforge.ui.app import SynthForgeApp
            SynthForgeApp().run()
        except Exception as exc:
            print(f"[SYNTHFORGE] GUI failed to start: {exc}")
            print("Tip: Run with --cli for headless mode.")
            sys.exit(1)

if __name__ == "__main__":
    main()
