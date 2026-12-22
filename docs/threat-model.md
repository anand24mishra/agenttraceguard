# Threat model

## What this tool is for

You have AI coding-agent session logs and you are about to share some or all of them (a public
dataset, a bug report, a blog post). You want to find and remove sensitive content first.

## What it protects against

- Credentials and tokens that the agent printed, read or was given, and that ended up in the log.
- Personal data in the log: email addresses, phone numbers, home-directory paths containing your
  username, account and device identifiers, repository URLs.
- Accidental disclosure while *using the tool*: it runs locally, does not transmit anything, and
  never prints or stores the values it finds.

## What it does not protect against

- Anything a detector cannot recognise. See [limitations](limitations.md).
- Free-text personal or business information: names, customer data, internal project names,
  proprietary logic described in prose.
- A hostile log. Logs are untrusted input: they are parsed as data and never executed, and commands
  found inside them are only matched against patterns. Resource exhaustion from a crafted file is
  not specifically defended against beyond streaming and bounded regexes.
- A hostile local user. Output files are mode 0600 inside 0700 directories, which is ordinary
  file-permission protection and nothing more. It is not encryption.

## Trust boundaries

| data | where it goes |
|---|---|
| original session files | read only. Never written, moved or deleted. |
| secret values | memory only, for the lifetime of the process. Reports hold counts, categories, lengths, a character-class outline, and a salted HMAC fingerprint. |
| sanitized copies | the directory you name, outside the originals. |
| scan, redact, verify and report files | `~/.agenttraceguard` (override with `--state-dir`), outside any repository. |
| network | none from this tool. TruffleHog runs with verification and update checks off, and on macOS with network access denied by `sandbox-exec`. |

## Repository safeguards

- `.gitignore` excludes `*.jsonl`, `sessions/`, `sanitized/`, `audit/`, `reports/` except under
  `examples/` and `tests/fixtures/`.
- `tools/precommit_check.py` (installed with `git config core.hooksPath .githooks`) rejects commits
  that stage session-style files, key material, secret-shaped strings outside `tests/`, `examples/`
  and `docs/`, or the committer's own username, home path or git email.
- Test credentials are generated at runtime from seeded RNGs and have real-world shapes without
  being valid for any service.
