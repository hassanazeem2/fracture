from __future__ import annotations

import argparse

from . import __version__
from .engine import SensorProfile, scan_profile
from .tui import FractureTui
from .animations import scan_sequence


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="fracture",
        description="Find the holes in your security logging before hackers do.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("tui", help="Launch the log-source gap auditor")
    sub.add_parser("check", help="Run a quick gap audit on the default stack")

    args = parser.parse_args()
    if args.command in {None, "tui"}:
        FractureTui().run()
        return

    if args.command == "check":
        scan_sequence()
        result = scan_profile(SensorProfile())
        print(f"Default stack log coverage: {result.coverage_percent}%")
        print(f"Gaps: {len(result.blind_spots)} log sources")
        return

    parser.print_help()
