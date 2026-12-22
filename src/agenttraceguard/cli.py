from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .adapters import AGENT_CHOICES, KNOWN, discover_sessions, get_adapter


def human_size(num: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024 or unit == "GB":
            return f"{num:.0f} {unit}" if unit == "B" else f"{num:.1f} {unit}"
        num /= 1024
    return f"{num} B"


def tilde(path: Path) -> str:
    home = str(Path.home())
    text = str(path)
    return "~" + text[len(home):] if text.startswith(home) else text


def cmd_discover(args: argparse.Namespace) -> int:
    rows = []
    for name in KNOWN:
        adapter = get_adapter(name)
        sessions = discover_sessions([name])
        rows.append(
            {
                "agent": name,
                "roots": [tilde(r) for r in adapter.default_roots()],
                "found": bool(sessions),
                "sessions": len(sessions),
                "files": sum(len(s.files) for s in sessions),
                "bytes": sum(s.size for s in sessions),
                "newest": datetime.fromtimestamp(sessions[0].mtime).isoformat(timespec="seconds") if sessions else None,
            }
        )
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print(f"{'agent':<8} {'sessions':>8} {'files':>6} {'size':>10}  newest              location")
    for row in rows:
        print(
            f"{row['agent']:<8} {row['sessions']:>8} {row['files']:>6} {human_size(row['bytes']):>10}  "
            f"{row['newest'] or '-':<19} {', '.join(row['roots'])}"
        )
    print("\nHermes keeps sessions in a database; export one with `hermes sessions export` and scan it with --path.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agenttraceguard",
        description="Scan and redact AI coding-agent session logs locally.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    discover = sub.add_parser("discover", help="list installed agents and their session logs")
    discover.add_argument("--json", action="store_true", help="machine-readable output")
    discover.set_defaults(func=cmd_discover)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
