# Comparison with TruffleHog and Gitleaks

TruffleHog and Gitleaks are good at what they were built for: finding committed secrets in git
history and file trees. This tool exists because agent session logs are a different kind of
input, not because those scanners are weak. The notes below come from running both on the same
files as AgentTraceGuard. Anything I did not test is marked as such.

## What was run

- 69 sessions, 99 files, 407.9 MB of Claude Code and Codex logs from one developer machine
  (two agents, no Pi or Hermes). Three sessions belonging to this project's own development were
  excluded because they contain synthetic test credentials.
- TruffleHog 3.100.2: `filesystem --no-verification`, network denied by the macOS sandbox.
- Gitleaks 8.30.1: `dir` mode on each file with the default ruleset, one process per file.
- AgentTraceGuard at commit 8403f16 for the Gitleaks comparison, 8c0365d for the rest.

All three only reported counts and shapes to me. No secret value was printed or stored on disk.
No credential was checked against any service, so none of these numbers say anything about
whether a credential is live.

## Results on the same files

| | findings | unique values | time |
|---|---|---|---|
| Gitleaks (default rules) | 4,600 | 323 | 311 s, 99 process launches |
| TruffleHog | 259 detections | 159 | 4.3 s |
| AgentTraceGuard (includes personal data, paths and review items) | 71,582 occurrences | 4,289 | 115.9 s |

The counts are not comparable as precision or recall. They count different things: AgentTraceGuard
also reports paths, emails, repository URLs and code blocks, which the rules that fired in the other
two do not cover, and `review` findings are flagged without being redacted.

### Gitleaks

Four of its rules fired: `generic-api-key` 4,575, `jwt` 19, `aws-access-token` 4, `gcp-api-key` 2.

Of its 323 unique values, AgentTraceGuard redacted 13: all 3 JWTs, the GCP key, and 9 generic
keys. The other 310 were left alone:

- 308 sit in record metadata fields. Most are message UUIDs (`uuid`) and the rest are the `betas`
  list of a request. The generic rule fires on any high-entropy string next to a keyword.
- 1 is `AKIA` followed by 16 consecutive letters of the alphabet. It is an example key and is
  counted as a placeholder.
- 1 is a 28-character string in tool output next to a `/`, with no credential-like key name. I could not
  tell what it is; my best guess is a URL path segment, but I did not confirm that.

I looked at masked context for each class, not at every value. A tool with a looser threshold
would flag the same strings, so this is a precision trade-off. I did not find a case where Gitleaks
found a real credential that AgentTraceGuard missed, but the sample is one machine and absence of a
counterexample is not proof.

### TruffleHog

159 unique values, 12 of them also found by the native detectors. Of the rest:

- 132 were inside fields AgentTraceGuard does not scan (embedded images and signatures). I did not
  inspect them one by one. They are base64 data, where a loose detector can match a substring by chance;
  the three I did look at in an earlier run were inside an image.
- 13 were found only by TruffleHog and are kept as `suspected`. In an earlier run the most frequent
  detector names among its unverified matches were Box, TLy and NpmToken, which match plain
  32-character tokens with little surrounding context.

TruffleHog's value in this setup is as an independent second pass over the output. After
redaction, it found 0 unique values in the sanitized copies.

## Where the difference comes from

- **Structure.** Both scanners read lines. Session logs are JSON where one line can hold a
  500 KB tool result. AgentTraceGuard parses each line, walks every string, and knows whether a
  string is your prompt, model output, tool input or tool output. That is what lets it treat the
  output of `cat .env` as sensitive without any single line looking like a secret.
- **Escapes.** In a JSON line, a newline inside a value is `\n` and a path may be `\/`.
  AgentTraceGuard matches against decoded values. I did not test how the other two handle this.
- **Personal data and paths.** The four Gitleaks rules that fired are credential rules, and I did
  not review whether other rules or a custom config could cover these. Here AgentTraceGuard found
  your username in `/Users/<name>/...` (55,273 occurrences across 4 distinct usernames), emails
  (937 occurrences, 74 unique) and repository URLs (2,156 occurrences, 238 unique).
- **Redaction.** I only used both scanners to report. I am not aware of either writing
  sanitized copies of files, but I did not test that. AgentTraceGuard replaces each value with a
  stable numbered placeholder and keeps the JSON valid.
- **Noise.** AgentTraceGuard recognised 29,188 near-misses (hex digests, UUIDs, email-shaped
  service addresses and similar) and 584 placeholders and did not report them as findings. They
  are counted in the report rather than hidden.

## What AgentTraceGuard does worse

- It has 34 pattern rules, most of them provider formats. TruffleHog ships many more detectors, many of them with live
  verification, which this tool deliberately never does. If a provider is not covered here and
  the value has no telling context or entropy, it is missed.
- It is slower than TruffleHog on the same files (115.9 s against 4.3 s). It is single-threaded
  Python and does much more per string.
- It has no git history mode. It reads session files only.
- Its `confirmed` label means "the format matched", the same as a regex rule elsewhere. It is
  not a statement that a secret is real.

## Using them together

The workflow that made sense on this data: run `agenttraceguard redact`, then run TruffleHog or
Gitleaks on the output directory as an independent check. `agenttraceguard verify` does the
TruffleHog part automatically when the binary is installed.
