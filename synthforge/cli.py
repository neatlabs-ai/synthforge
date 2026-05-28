"""
synthforge/cli.py
Headless CLI for pipeline/scripting use.

Usage examples:
  python -m synthforge --cli --type "Sysmon Events" --count 100 --format json
  python -m synthforge --cli --type "Sysmon Events" --count 500 --format csv --output sysmon.csv
  python -m synthforge --cli --scenario "APT Intrusion Campaign" --count 50
  python -m synthforge --cli --list-types
  python -m synthforge --cli --list-scenarios
  python -m synthforge --cli --type "AWS CloudTrail Events" --count 25 --seed 42 --format ndjson
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import argparse
from pathlib import Path


def cli_main():
    parser = argparse.ArgumentParser(
        prog="synthforge",
        description="SYNTHFORGE — Synthetic Data Generator (NEATLABS™)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--cli", "--headless", action="store_true",
                        help="Run in headless/CLI mode (required flag)")
    parser.add_argument("--type", "-t", metavar="SUBCAT",
                        help="Data type to generate (use --list-types to see all)")
    parser.add_argument("--count", "-n", type=int, default=50,
                        help="Number of records (default: 50)")
    parser.add_argument("--format", "-f", metavar="FMT",
                        default="json",
                        choices=["json","csv","ndjson","sql","xml","raw","html"],
                        help="Output format: json|csv|ndjson|sql|xml|raw|html (default: json)")
    parser.add_argument("--output", "-o", metavar="FILE",
                        help="Output file path (default: stdout)")
    parser.add_argument("--scenario", "-s", metavar="SCENARIO",
                        help="Generate a coherent attack scenario (use --list-scenarios)")
    parser.add_argument("--seed", type=int, default=None,
                        help="Random seed for reproducible output")
    parser.add_argument("--list-types", action="store_true",
                        help="List all available data types and exit")
    parser.add_argument("--list-scenarios", action="store_true",
                        help="List available scenarios and exit")
    parser.add_argument("--version", action="store_true",
                        help="Print version and exit")

    args = parser.parse_args()

    from synthforge import (
        generate_records, generate_scenario, do_export,
        CATEGORIES, DISPATCH, SCENARIOS,
    )
    from synthforge.export import EXPORT_EXTENSIONS

    if args.version:
        from synthforge import __version__
        print(f"SYNTHFORGE v{__version__}  |  NEATLABS™  |  Security 360, LLC")
        sys.exit(0)

    if args.list_types:
        print("\nSYNTHFORGE — Available Data Types\n")
        for cat_id, label, icon, subs in CATEGORIES:
            print(f"  {icon}  {label}")
            for s in subs:
                marker = "✓" if s in DISPATCH else "~"
                print(f"       [{marker}] {s}")
        print(f"\n  Total: {len(DISPATCH)} registered generators\n")
        sys.exit(0)

    if args.list_scenarios:
        print("\nSYNTHFORGE — Available Scenarios\n")
        for s in SCENARIOS:
            print(f"  • {s}")
        print()
        sys.exit(0)

    if args.seed is not None:
        import random
        random.seed(args.seed)

    fmt_map = {
        "json":  "JSON",
        "csv":   "CSV",
        "ndjson":"NDJSON",
        "sql":   "SQL INSERT",
        "xml":   "XML",
        "raw":   "Raw Log Format",
        "html":  "HTML Report",
    }
    fmt = fmt_map[args.format.lower()]

    if args.scenario:
        matching = [s for s in SCENARIOS if args.scenario.lower() in s.lower()]
        if not matching:
            print(f"[ERROR] No scenario matching '{args.scenario}'", file=sys.stderr)
            print(f"        Run --list-scenarios for available options.", file=sys.stderr)
            sys.exit(1)
        scenario = matching[0]
        records  = generate_scenario(scenario, args.count)
        subcat   = scenario
    elif args.type:
        matching = [k for k in DISPATCH if args.type.lower() in k.lower()]
        if not matching:
            print(f"[ERROR] No data type matching '{args.type}'", file=sys.stderr)
            print(f"        Run --list-types for available options.", file=sys.stderr)
            sys.exit(1)
        subcat  = matching[0]
        records = generate_records(subcat, args.count)
    else:
        parser.print_help()
        sys.exit(0)

    output = do_export(records, subcat, fmt)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"[SYNTHFORGE] {len(records):,} records → {args.output}", file=sys.stderr)
    else:
        print(output)


if __name__ == "__main__":
    cli_main()
