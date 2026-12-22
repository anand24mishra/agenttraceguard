from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from fnmatch import fnmatch

from .adapters import AGENT_CHOICES, KNOWN, discover_sessions, get_adapter
from .audit import scan_sessions
from .detectors import trufflehog
from .detectors.engine import Scanner
from .redaction import Redactor, UnsafeOutput, redact_sessions
from .reporting import build_json, build_markdown
from .results import Registry
from .verify import verify_path
from .storage import read_json, state_dir, write_json, write_private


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


def select_sessions(args: argparse.Namespace):
    sessions = discover_sessions(
        [args.agent] if args.agent else None,
        [Path(p) for p in args.path] if args.path else None,
        last=None,
    )
    sessions = [s for s in sessions if not any(fnmatch(str(s.path), pat) for pat in args.exclude)]
    return sessions[: args.last] if args.last else sessions


def print_summary(result: dict) -> None:
    totals, findings = result["totals"], result["findings"]
    print(f"sessions scanned     {totals['sessions']}  ({totals['files']} files, {human_size(totals['bytes'])})")
    print(f"scan time            {totals['seconds']}s")
    print(f"unique findings      {findings['unique']}")
    print(f"total occurrences    {findings['occurrences']}")
    for severity, count in findings["unique_by_severity"].items():
        print(f"  {severity:<9}          {count} unique")
    ignored = result["ignored"]
    print(f"placeholders ignored {ignored['placeholder']['occurrences']}")
    print(f"false positives      {ignored['false_positive']['occurrences']}")
    th = result.get("trufflehog", {})
    if th.get("ran"):
        print(f"trufflehog           {th['unique']} unique ({th['also_found_by_native']} also found natively, "
              f"{th['only_trufflehog']} only trufflehog, {th['not_located_in_scanned_strings']} not located)")


def make_scanner(args: argparse.Namespace) -> Scanner:
    keep = frozenset(c.upper() for c in getattr(args, "keep", []) or [])
    return Scanner(strict=args.strict, keep=keep)


def run_trufflehog(args, sessions, registry, scanner):
    if args.no_trufflehog:
        return None
    binary = trufflehog.find_binary()
    if not binary:
        print("trufflehog not found on PATH; continuing with built-in detectors only", file=sys.stderr)
        return None
    files = [f for s in sessions for f in s.files]
    print(f"running trufflehog (verification off) over {len(files)} files...", file=sys.stderr)
    external = trufflehog.run(binary, files, registry.fingerprint)
    if external.error:
        print(f"warning: {external.error}", file=sys.stderr)
    scanner.add_literals(external.literals)
    return external


def cmd_redact(args: argparse.Namespace) -> int:
    args.path = args.input
    sessions = select_sessions(args)
    if not sessions:
        print("no sessions found to redact", file=sys.stderr)
        return 1
    registry, redactor = Registry(), Redactor()
    scanner = make_scanner(args)
    run_trufflehog(args, sessions, registry, scanner)
    try:
        result = redact_sessions(sessions, Path(args.output).expanduser(), scanner, registry, redactor)
    except UnsafeOutput as exc:
        print(f"refusing to write: {exc}", file=sys.stderr)
        return 1
    target = state_dir(args.state_dir) / "redact.json"
    write_json(target, result)
    info = result["redaction"]
    print(f"sessions redacted    {result['totals']['sessions']}  ({len(info['output_files'])} files)")
    print(f"replacements made    {info['replacements']}")
    for category, count in sorted(info["unique_placeholders_by_category"].items()):
        print(f"  {category:<18} {count} distinct placeholders")
    print(f"originals unchanged  {info['originals_unchanged']}")
    attachments = result.get("attachments", {})
    if attachments.get("unique") and not args.strict:
        print(f"note: {attachments['unique']} embedded images/documents ({human_size(attachments['unique_bytes'])}) "
              "were not inspected and remain in the copies; use --strict to replace them")
    print(f"\nsanitized copies: {tilde(Path(args.output).expanduser())}  (mode 0600, not verified safe: run `verify`)")
    print(f"redaction summary: {tilde(target)}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"{target} does not exist", file=sys.stderr)
        return 1
    result = verify_path(target, strict=args.strict, use_trufflehog=not args.no_trufflehog)
    info = result["verification"]
    path = state_dir(args.state_dir) / "verify.json"
    write_json(path, result)
    print(f"files rescanned           {info['files']}")
    print(f"unredacted findings       {info['unredacted_occurrences']} occurrences, {info['unredacted_unique']} unique")
    print(f"flagged for review        {info['flagged_for_review_occurrences']} occurrences")
    print(f"placeholders present      {sum(info['placeholders_present'].values())}")
    print(f"lines that are not JSON   {info['invalid_json_lines']}")
    if info["trufflehog_unique_remaining"] is not None:
        print(f"trufflehog remaining      {info['trufflehog_unique_remaining']} unique "
              f"(+{info['trufflehog_in_unscanned_fields']} in fields this tool skips)")
    if info["file_name_findings"]:
        print(f"file names with findings  {info['file_name_findings']}")
    print(f"\nverification summary: {tilde(path)}")
    clean = not info["unredacted_occurrences"] and not info["trufflehog_unique_remaining"] and not info["file_name_findings"]
    if clean:
        print("no findings remain. This is a regression check, not a guarantee (docs/limitations.md).")
    else:
        print("findings remain; see the summary file", file=sys.stderr)
    return 0 if clean else 1


def cmd_report(args: argparse.Namespace) -> int:
    directory = state_dir(args.state_dir)
    if not (directory / "scan.json").exists():
        print(f"no scan.json in {tilde(directory)}; run `agenttraceguard scan` first", file=sys.stderr)
        return 1
    scan = read_json(directory / "scan.json")
    optional = {name: read_json(directory / f"{name}.json") if (directory / f"{name}.json").exists() else None
                for name in ("redact", "verify")}
    build = build_markdown if args.format == "markdown" else build_json
    text = build(scan, optional["redact"], optional["verify"])
    target = Path(args.output).expanduser() if args.output else directory / ("report.md" if args.format == "markdown" else "report.json")
    write_private(target, text)
    print(f"report written (mode 0600): {tilde(target)}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    sessions = select_sessions(args)
    if not sessions:
        print("no sessions found; use --path to point at a directory of logs", file=sys.stderr)
        return 1
    registry = Registry()
    scanner = make_scanner(args)
    external = run_trufflehog(args, sessions, registry, scanner)
    result = scan_sessions(sessions, scanner, registry, external)
    target = state_dir(args.state_dir) / "scan.json"
    write_json(target, result)
    print_summary(result)
    print(f"\nfull results (no secret values): {tilde(target)}")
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

    scan = sub.add_parser("scan", help="scan sessions for sensitive data")
    scan.add_argument("--agent", choices=AGENT_CHOICES, help="limit to one agent (default: all installed)")
    scan.add_argument("--last", type=int, metavar="N", help="only the N most recently modified sessions")
    scan.add_argument("--path", action="append", default=[], help="scan this file or directory instead of discovered sessions")
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip sessions whose path matches")
    scan.add_argument("--strict", action="store_true", help="flag more aggressively (private code, full paths)")
    scan.add_argument("--keep", action="append", default=[], metavar="CATEGORY",
                      help="report this category (e.g. REPO_URL) but do not redact it; repeatable")
    scan.add_argument("--no-trufflehog", action="store_true", help="skip the TruffleHog pass even if installed")
    scan.add_argument("--state-dir", help="where to write scan.json (default ~/.agenttraceguard)")
    scan.set_defaults(func=cmd_scan)

    redact = sub.add_parser("redact", help="write sanitized copies; originals are never modified")
    redact.add_argument("--input", action="append", default=[], metavar="PATH",
                        help="file or directory of logs (default: discovered sessions)")
    redact.add_argument("--output", required=True, help="directory for sanitized copies")
    redact.add_argument("--agent", choices=AGENT_CHOICES)
    redact.add_argument("--last", type=int, metavar="N")
    redact.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    redact.add_argument("--strict", action="store_true", help="also redact full paths, source code and sensitive command output")
    redact.add_argument("--keep", action="append", default=[], metavar="CATEGORY",
                        help="leave this category in place but flag it for review; repeatable")
    redact.add_argument("--no-trufflehog", action="store_true")
    redact.add_argument("--state-dir")
    redact.set_defaults(func=cmd_redact)

    verify = sub.add_parser("verify", help="rescan sanitized output and report what remains")
    verify.add_argument("--path", required=True, help="directory or file of sanitized logs")
    verify.add_argument("--strict", action="store_true")
    verify.add_argument("--no-trufflehog", action="store_true")
    verify.add_argument("--state-dir")
    verify.set_defaults(func=cmd_verify)

    report = sub.add_parser("report", help="build a report from the latest scan, redact and verify results")
    report.add_argument("--format", choices=["markdown", "json"], default="markdown")
    report.add_argument("--output", help="write here instead of the state directory")
    report.add_argument("--state-dir")
    report.set_defaults(func=cmd_report)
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
