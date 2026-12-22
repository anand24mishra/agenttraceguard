# Security

## Reporting a vulnerability

Please report privately through GitHub's "Report a vulnerability" on the Security tab of this
repository rather than opening a public issue. Include the shape of any value involved, not the
value.

Things I would want to know about: a way for the tool to write a secret value to disk, a terminal,
a report or the network; a way for a crafted log to make it execute something or write outside the
output directory; redaction that modifies an original file.

## What the tool promises

- Scanning and redaction run locally. The only subprocess is TruffleHog, run with verification and
  update checks disabled (and with network access denied by the OS on macOS).
- Original files are opened read-only and never modified. `redact` refuses output paths that overlap
  its inputs.
- Secret values are not printed, logged or written to scan, redact, verify or report files.
- Output files are created mode 0600 in 0700 directories.

## What it does not promise

Sanitized output is not guaranteed free of sensitive data. See `docs/limitations.md`.
