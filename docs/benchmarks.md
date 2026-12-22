# Benchmarks

Everything here was measured on one machine: Apple M3, 8 cores, 8 GB RAM, macOS, Python 3.13.
The tool is single-threaded. The machine was not idle during any of these runs (Spotlight
indexing and an editor were using CPU, load average 13 to 18), so treat the times as upper bounds
and expect run-to-run variation of tens of percent.

## Synthetic corpus

`tools/benchmark.py` builds Claude-style JSONL sessions from random filler plus uniquely seeded
fake credentials, so recall is planted-found divided by planted-total. The filler is random
text, so this says more about throughput than about accuracy on real logs: the planted secrets
are shapes the detectors were written for.

```sh
python tools/benchmark.py --size-mb 200
```

Three runs, 200 MB in 54 sessions, 267 planted secrets:

| run | scan | redact | peak memory |
|---|---|---|---|
| 1 | 24.9 s (8.0 MB/s) | 26.8 s (7.5 MB/s) | 94 MB |
| 2 | 24.2 s (8.3 MB/s) | 25.7 s (7.8 MB/s) | 101 MB |
| 3 | 24.9 s (8.0 MB/s) | 24.7 s (8.1 MB/s) | 95 MB |

All 267 planted values were found in every run, and rescanning the redacted copies found 0
remaining. Planted categories: GitHub token, AWS key, database URL, API key, email, home path.

Memory should not grow with file size because files are read and rewritten one line at a time.
The test suite streams a 20 MB, 30,000-line file; it has no test with a single line in the
megabytes, and a log with one enormous line needs memory for that whole line.

## Real sessions

69 sessions (Claude Code 59, Codex 10), 99 files, 407.9 MB, 2,722,424 JSON strings inspected.

| step | time | notes |
|---|---|---|
| scan, native detectors only | 143 s | peak memory 144 MB (`/usr/bin/time -l`) |
| scan, with TruffleHog pass | 116 to 118 s | TruffleHog itself took 4.3 s; the two figures come from different runs under different load |
| redact | 116 s | |
| verify | not recorded | rescans every output file with the same detectors plus TruffleHog |

That is about 3 MB/s, well below the synthetic 8 MB/s. Real traces are denser: long tool outputs
full of code, repeated prompts, and strings that trigger many keyword checks. The results cache
for long repeated strings (an agent resends earlier messages with every request) is what keeps
this from being much slower.

The 116 s and 143 s are two measurements of the same work, so the real variation from machine load
here is at least 20 percent. I did not repeat the real-corpus runs enough to give a tighter number.

## What these numbers do not show

- Scaling past about 400 MB of real logs, or across many cores. Nothing is parallelised.
- Linux and Windows. The CI workflow runs the test suite on Linux and macOS but not the benchmark,
  and it has not run yet. Windows is untested.
- Memory for a very large single line. It is not tested.
