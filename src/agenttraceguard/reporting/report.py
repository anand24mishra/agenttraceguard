from __future__ import annotations

import json
from typing import Any

CREDENTIAL_CATEGORIES = [
    "API_KEY", "AWS_CREDENTIAL", "GITHUB_TOKEN", "DATABASE_URL", "CREDENTIAL_URL", "JWT", "BEARER_TOKEN",
    "PASSWORD", "PRIVATE_KEY", "COOKIE", "HIGH_ENTROPY",
]
PERSONAL_CATEGORIES = ["EMAIL", "PHONE", "ACCOUNT_ID"]
OTHER_CATEGORIES = ["LOCAL_PATH", "REPO_URL", "ENV_VALUE", "COMMAND_OUTPUT", "PRIVATE_CODE", "ATTACHMENT"]
SEVERITIES = ["critical", "high", "medium", "low"]

LIMITATIONS = """\
- Detection is pattern, context and entropy based. A secret in a format none of the rules know, with no
  telling key name, is not found.
- Findings are never checked against the service that issued them. "Confirmed" means a distinctive format
  matched; it does not mean the credential works, and "suspected" means it may not be a credential at all.
- Source-code detection is a heuristic about what code looks like. It cannot know whether code is
  proprietary, so by default it only flags blocks for review.
- The post-redaction check reuses the same detectors, so it cannot see what they cannot see. TruffleHog,
  when present, is the only independent opinion. Sanitized logs are not guaranteed safe to publish;
  read a sample before sharing.
- Embedded images and documents (screenshots, PDFs) cannot be read. They are counted and, in strict
  mode, replaced; otherwise they stay in the sanitized copy untouched.
- Free-text personal information (names, addresses, project and company names) is not detected.
"""


def _n(value: int) -> str:
    return f"{value:,}"


def _size(num: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num < 1024 or unit == "GB":
            return f"{num:.1f} {unit}" if unit != "B" else f"{int(num)} B"
        num /= 1024
    return f"{num} B"


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


def _category_rows(findings: dict, categories: list[str]) -> list[list[Any]]:
    unique, occ = findings["unique_by_category"], findings["occurrences_by_category"]
    return [[c, _n(unique.get(c, 0)), _n(occ.get(c, 0))] for c in categories]


def build_markdown(scan: dict, redact: dict | None = None, verify: dict | None = None) -> str:
    totals, findings = scan["totals"], scan["findings"]
    agents_found = [a for a, v in scan["agents"].items() if v["sessions"]]
    lines = [
        "# AgentTraceGuard audit report",
        "",
        f"Generated {scan['created']} by agenttraceguard {scan['version']}"
        f"{' (strict mode)' if scan['strict'] else ''}. This report contains counts, categories and "
        "salted fingerprints only. It contains no secret values.",
        "",
        "## Scope",
        "",
        _table(["measure", "value"], [
            ["agents discovered", f"{len(agents_found)} ({', '.join(sorted(agents_found)) or 'none'})"],
            ["sessions scanned", _n(totals["sessions"])],
            ["files scanned", _n(totals["files"])],
            ["data scanned", _size(totals["bytes"])],
            ["JSON strings inspected", _n(totals["strings_scanned"])],
            ["opaque data skipped (signatures, encrypted reasoning, images)", _size(totals["opaque_bytes_skipped"])],
            ["lines that were not valid JSON", _n(totals["malformed_lines"])],
            ["scan time", f"{totals['seconds']} s ({_size(totals['bytes'] / max(totals['seconds'], 0.001))}/s)"],
        ]),
        "",
        "## Findings",
        "",
        f"**{_n(findings['unique'])} unique findings** across **{_n(findings['occurrences'])} occurrences**. "
        "Unique findings are counted by value, so a token pasted ten times counts once.",
        "",
        "### By severity",
        "",
        _table(["severity", "unique", "occurrences"], [
            [s, _n(findings["unique_by_severity"].get(s, 0)), _n(findings["occurrences_by_severity"].get(s, 0))]
            for s in SEVERITIES
        ]),
        "",
        "### By status",
        "",
        _table(["status", "unique", "occurrences"], [
            [s, _n(findings["unique_by_status"].get(s, 0)), _n(findings["occurrences_by_status"].get(s, 0))]
            for s in ("confirmed", "suspected", "review")
        ]),
        "",
        "`confirmed` = distinctive format matched. `suspected` = matched on context or entropy. "
        "`review` = flagged for a human and not redacted unless strict mode is on. None of these were "
        "verified against the issuing service.",
        "",
        "### Credentials and secrets",
        "",
        _table(["category", "unique", "occurrences"], _category_rows(findings, CREDENTIAL_CATEGORIES)),
        "",
        "### Personal information",
        "",
        _table(["category", "unique", "occurrences"], _category_rows(findings, PERSONAL_CATEGORIES)),
        "",
        "### Paths, repositories, environment and code",
        "",
        _table(["category", "unique", "occurrences"], _category_rows(findings, OTHER_CATEGORIES)),
        "",
    ]
    code = scan.get("private_code", {})
    if code.get("unique_blocks"):
        lines += [
            f"Potential private code: {_n(code['unique_blocks'])} distinct blocks, "
            f"{_size(code['unique_bytes'])} in total, flagged for manual review. This counts every "
            "multi-line code listing in tool output, file writes and prompts; it is an upper bound on "
            "proprietary code, not a measurement of it.",
            "",
        ]

    attach = scan.get("attachments", {})
    if attach.get("unique"):
        lines += [
            f"Embedded images or documents: {_n(attach['unique'])} distinct attachments, "
            f"{_size(attach['unique_bytes'])} of base64. Their contents were not inspected. They stay in "
            "the sanitized copy unless strict mode is used.",
            "",
        ]

    lines += ["## By agent", "", _table(["agent", "sessions", "data", "unique findings", "occurrences"], [
        [a, _n(v["sessions"]), _size(v["bytes"]), _n(v["unique"]), _n(v["occurrences"])]
        for a, v in sorted(scan["agents"].items())
    ]), ""]

    ignored = scan["ignored"]
    lines += [
        "## False positives and placeholders",
        "",
        f"{_n(ignored['placeholder']['occurrences'])} placeholder matches (example keys, `changeme`, "
        f"`${{VAR}}` and similar) and {_n(ignored['false_positive']['occurrences'])} other near-misses "
        "were recognised and left alone.",
        "",
    ]
    for status, title in (("false_positive", "Near-misses"), ("placeholder", "Placeholders")):
        reasons = list(ignored[status]["by_reason"].items())[:10]
        if reasons:
            lines += [f"**{title}** (rule:reason, occurrences)", ""]
            lines += [f"- `{k}`: {_n(v)}" for k, v in reasons] + [""]

    th = scan.get("trufflehog", {})
    lines += ["## TruffleHog cross-check", ""]
    if th.get("ran"):
        lines += [
            f"TruffleHog {th['version']} ran with verification disabled"
            f"{' and network access denied by the OS sandbox' if th.get('network_denied_by_os') else ''}, "
            f"taking {th['seconds']} s. It reported {_n(th['unique'])} unique values "
            f"({_n(th['detections'])} detections).",
            "",
            _table(["", "unique values"], [
                ["also found by the built-in detectors", _n(th["also_found_by_native"])],
                ["found only by TruffleHog", _n(th["only_trufflehog"])],
                ["placeholder-like or too short to act on", _n(th["placeholder_or_too_short"])],
                ["not located in any scanned string (opaque fields)", _n(th["not_located_in_scanned_strings"])],
            ]),
            "",
        ]
    else:
        lines += ["TruffleHog was not run for this scan.", ""]

    top = [g for g in scan["groups"] if g["severity"] in ("critical", "high") and g["category"] != "PRIVATE_CODE"][:25]
    if top:
        lines += ["## Highest-severity findings", "", _table(
            ["fingerprint", "category", "rule", "severity", "status", "occurrences", "sessions", "length"],
            [[g["fingerprint"], g["category"], ", ".join(g["rules"]), g["severity"], g["status"],
              _n(g["occurrences"]), g["sessions"], g["length"]] for g in top]), "",
            "Fingerprints are HMACs with a per-run salt: they identify repeats within this report and nothing else.", ""]

    if redact:
        info = redact["redaction"]
        lines += [
            "## Redaction",
            "",
            _table(["measure", "value"], [
                ["files written", _n(len(info["output_files"]))],
                ["replacements", _n(info["replacements"])],
                ["distinct placeholders", _n(sum(info["unique_placeholders_by_category"].values()))],
                ["original files unchanged", info["originals_unchanged"]],
                ["redaction time", f"{redact['totals']['seconds']} s"],
            ]),
            "",
        ]

    if verify:
        v, after = verify["verification"], verify["findings"]
        before_occ = findings["occurrences_by_category"]
        after_occ = after["occurrences_by_category"]
        categories = sorted(set(before_occ) | set(after_occ))
        lines += [
            "## Before and after redaction",
            "",
            "Both columns are measured: the first by scanning the original logs, the second by rescanning "
            "the sanitized copies with the same detectors.",
            "",
            _table(["category", "before (occurrences)", "after (occurrences)"],
                   [[c, _n(before_occ.get(c, 0)), _n(after_occ.get(c, 0))] for c in categories]
                   + [["**total**", f"**{_n(findings['occurrences'])}**", f"**{_n(after['occurrences'])}**"]]),
            "",
            f"After redaction: {_n(v['unredacted_occurrences'])} occurrences ({_n(v['unredacted_unique'])} unique) "
            f"still match as confirmed or suspected, and {_n(v['flagged_for_review_occurrences'])} occurrences "
            "remain flagged for manual review (these are not redacted by design outside strict mode).",
        ]
        if v["trufflehog_unique_remaining"] is not None:
            lines.append(f"TruffleHog on the sanitized copies: {_n(v['trufflehog_unique_remaining'])} unique values.")
        if v["file_name_findings"]:
            lines.append(f"File or directory names with findings: {v['file_name_findings']}.")
        lines.append("")

    lines += ["## Limitations", "", LIMITATIONS]
    return "\n".join(lines)


def build_json(scan: dict, redact: dict | None = None, verify: dict | None = None) -> str:
    payload = {"scan": scan}
    if redact:
        payload["redact"] = redact
    if verify:
        payload["verify"] = verify
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"
