# AgentTraceGuard

A command line tool that finds and redacts secrets and personal data in the session logs written
by AI coding agents, so you can look at or share a trace without handing over your API keys,
home directory and customers' email addresses with it.

Agents record everything: the prompts you typed, every file they read, every shell command and its
output. If you ever ran `env`, `cat .env` or `git remote -v`, or pasted a token to explain a
problem, it is sitting in a plain-text file under your home directory. Those files are what you
would upload to a dataset, attach to a bug report or hand to a colleague.

AgentTraceGuard reads them, reports what it finds without printing the values, and writes
sanitized copies. Everything runs locally and the originals are never modified.

It uses the Python standard library only. [TruffleHog](https://github.com/trufflesecurity/trufflehog)
is used as an optional second opinion if it is installed.

## Status

Version 0.1. Written and tested on macOS with Python 3.13.

| agent | log location | status |
|---|---|---|
| Claude Code | `~/.claude/projects/**/*.jsonl` (including `subagents/`) | tested on real sessions |
| Codex CLI | `~/.codex/sessions/**/rollout-*.jsonl` | tested on real sessions |
| Pi | `~/.pi/agent/sessions/**/*.jsonl` | written from Pi's documentation, no install available to test against |
| Hermes | no fixed location | generic JSON/JSONL/text handling only, point it at an export with `--path` |

The CI matrix covers Python 3.10 to 3.13 on Linux, macOS and Windows. Only 3.13 on macOS has been
run by hand so far.

## Install

```sh
git clone <repository url>
cd agenttraceguard
python3 -m venv .venv && .venv/bin/pip install -e .
```

Optionally install TruffleHog (`brew install trufflehog`). If it is on your `PATH`, scans run it
with verification turned off, inside a sandbox with no network where the OS supports that (macOS
`sandbox-exec`). Nothing is ever sent to a service to check whether a credential works.

## Usage

```sh
agenttraceguard discover                       # which agents and sessions exist
agenttraceguard scan --last 100                # scan the newest 100 sessions
agenttraceguard scan --agent claude            # only one agent
agenttraceguard scan --path ./some/exported/logs
agenttraceguard redact --output ./sanitized    # write sanitized copies
agenttraceguard verify --path ./sanitized      # rescan the copies
agenttraceguard report --format markdown       # or json
```

Results go to `~/.agenttraceguard` (directory mode 0700, files 0600), or wherever `--state-dir` or
`AGENTTRACEGUARD_HOME` points. The scan results hold counts, categories and locations, never the
values themselves.

Output from the synthetic session in `examples/` (nothing in it is real):

```
$ agenttraceguard scan --agent claude --path examples/claude-projects
sessions scanned     1  (1 files, 5.0 KB)
unique findings      13
total occurrences    24
  critical           4 unique
  high               4 unique
  medium             5 unique
placeholders ignored 0
false positives      1
trufflehog           6 unique (5 also found natively, 0 only trufflehog, 1 not located)

$ agenttraceguard redact --agent claude --input examples/claude-projects --output ./sanitized
sessions redacted    1  (1 files)
replacements made    21
originals unchanged  True

$ agenttraceguard verify --path ./sanitized
unredacted findings       0 occurrences, 0 unique
flagged for review        3 occurrences
trufflehog remaining      0 unique (+0 in fields this tool skips)
no findings remain. This is a regression check, not a guarantee (docs/limitations.md).
```

`examples/sanitized/` holds the redacted version of that session so you can read the result
without running anything.

### What redaction does

- Each distinct value becomes a numbered placeholder such as `[REDACTED_API_KEY_001]`. The same
  value gets the same number everywhere in a run, so you can still follow "the same token was used
  here and there".
- JSON and JSONL structure, roles, tool calls and timestamps are kept. Output is still valid JSON
  per line. Lines that are not valid JSON are scanned and redacted as plain text.
- Usernames are replaced in file names and directory names as well as in content.
- Output goes to a new directory, mode 0700 and 0600 files. The tool refuses to write on top of
  its inputs.
- `--strict` also redacts source code blocks, the full path and sensitive command output.
  `--keep REPO_URL` reports a category but leaves it in place.

Findings are labelled `confirmed` (a distinctive format matched), `suspected` (context or entropy),
`review` (flagged, not redacted unless `--strict`), `placeholder` and `false_positive`. "Confirmed"
means the text has the shape of a credential. It does not mean the credential is live; nothing
is ever tested against a service.

## What it looks for

API keys, cloud credentials, GitHub tokens, database and credential URLs, JWTs, bearer headers,
passwords, private keys, cookies, high-entropy tokens, emails, phone numbers, account ids, home
directory paths, repository URLs, environment dumps, output of commands that print secrets, and
source code. The full table is in [docs/detection.md](docs/detection.md).

Beyond the pattern rules there is some context handling that a plain file scanner does not do:
it walks JSON values and keys instead of raw lines, knows which fields are tool output and which
are your prompts, links a tool call to its result (so the output of `cat .env` is treated as
sensitive even when no single line looks like a secret), and decodes base64 and percent-encoded
values before matching.

## What it does not do

A sanitized log is not guaranteed safe. `verify` reruns the same detectors, so it checks for
regressions, not for blind spots. The tool will miss low-entropy passwords in prose, secrets split
across records, anything obfuscated, text inside images, and personal information in free text such
as names and customer details. It also over-flags: test credentials, public repository URLs and
every multi-line code block. Read [docs/limitations.md](docs/limitations.md) and
[docs/threat-model.md](docs/threat-model.md) before sharing anything, and skim the sanitized
output yourself.

If a real credential showed up in a log, rotate it. Redacting the copy does nothing for the
original or for anything already uploaded.

## More

- [docs/architecture.md](docs/architecture.md): how the pieces fit together
- [docs/detection.md](docs/detection.md): categories and how each is detected
- [docs/threat-model.md](docs/threat-model.md): what is protected, against whom
- [docs/limitations.md](docs/limitations.md): misses, over-flagging and side effects
- [docs/benchmarks.md](docs/benchmarks.md): speed and memory
- [docs/comparison.md](docs/comparison.md): how it differs from TruffleHog and Gitleaks
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md)

## Development

```sh
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
git config core.hooksPath .githooks   # blocks committing session logs and secret-shaped strings
```

All credentials in the tests are synthetic and generated at runtime. No real log is, or should
ever be, committed.

## License

MIT
