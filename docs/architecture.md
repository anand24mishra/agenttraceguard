# Architecture

One pass over each file does all the work. `scan`, `redact` and `verify` are the same loop with
different sinks.

```
discover ──► sessions ──► read_lines ──► walk_strings ──► Scanner.scan ──► Registry (counts)
 adapters      (files)     streaming       every JSON        detectors         └► Redactor ──► output file
                                           string + key                          (redact only)
```

## Modules

| path | responsibility |
|---|---|
| `adapters/` | Where each agent keeps sessions, what a session is (Claude: a transcript plus its `subagents/` files), and how to classify a string (`leaf_kind`) and link tool calls to their results (`tool_events`). |
| `reader.py` | Streams a file line by line. JSONL lines are parsed; anything that fails to parse is yielded as text so it is still scanned. Bytes that are not valid UTF-8 survive the round trip. |
| `walk.py` | Visits every string value and every dict key in a record and rebuilds only what changed. |
| `detectors/patterns.py` | Provider formats and structural rules (PEM, JWT, credentialed URLs, assignments, cookies). A keyword prefilter decides which rules run on a string. |
| `detectors/entropy.py` | High-entropy fallback with a filter for hashes, UUIDs, URL parameters and base64 of readable text. |
| `detectors/encoded.py` | Decodes base64 and percent-encoding and re-runs the pattern rules on the result. |
| `detectors/contextual.py` | Emails, phones, home-directory paths, repository URLs, env-var dumps, account-id keys, and which shell commands print secrets. |
| `detectors/code.py` | Heuristic for pasted source code and sensitive command output. |
| `detectors/trufflehog.py` | Runs TruffleHog offline over the original files and returns its values for exact-match redaction. |
| `detectors/engine.py` | Combines detector output, resolves overlaps (strongest hit wins), caches results for repeated strings. |
| `results.py` | Counts occurrences and unique findings. Values are identified by a salted HMAC and never stored. |
| `redaction/` | Numbered placeholders that are stable within a run, the output writer, and the checks that stop it writing near the originals. |
| `verify.py` | Rescans sanitized output. |
| `reporting/` | Markdown and JSON reports from the three result files. |

## Decisions worth knowing about

**Strings, not lines.** Agent logs are JSON; a secret inside `"cmd": "curl -H \"Authorization: ..."`
is escaped on disk. Scanners that read raw lines see `\"` and `\n` where the real text has quotes
and newlines. Parsing first and scanning decoded strings avoids that, and means redaction can
replace a value without touching JSON syntax.

**The key tells you things the value does not.** `accountUuid` is an ordinary UUID. `password`
holding `hunter2-x9` has no prefix a regex could use. The walker passes the nearest key and a
coarse role (`tool_output`, `user_text`, `opaque`...) with every string.

**Overlaps.** Several detectors usually fire on the same bytes. `resolve()` keeps the highest
priority hit and the longest on ties, so `password=ghp_...` is one GitHub token finding, and a
whole cookie string wins over the tokens inside it.

**Placeholders are numbered per run, per category, by value.** `[REDACTED_EMAIL_001]` is the same
address everywhere in one run. The value-to-number map exists only in memory.

**Review versus redact.** Source code and sensitive command output cannot be classified with
confidence. Outside `--strict` they get status `review`: counted and reported, not changed.

**Output is never near the input.** `redact` refuses an output directory that equals, contains or
sits inside any input, writes mode 0700/0600, and snapshots input sizes and mtimes to confirm
nothing changed.

**TruffleHog values stay in memory.** They are fingerprinted immediately, used as exact-match
literals during redaction, and never serialised. On macOS the process runs under `sandbox-exec`
with network access denied, so the offline guarantee does not rest on flags alone.
