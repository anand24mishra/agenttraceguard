# Contributing

Bug reports and detector improvements are welcome. A few ground rules because of what this
tool handles.

## Never attach real logs

Do not paste, attach or commit real session logs, real credentials or real personal data in
issues, pull requests or fixtures. If a detector misses something, describe the *shape* of the
value (length, character classes, the key it sat under) and reproduce it with a synthetic one.
`scan.json` is safe to share: it holds counts and fingerprints, not values. Still, read it first.

## Setup

```sh
git clone <repo>
cd agenttraceguard
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
git config core.hooksPath .githooks     # installs the pre-commit safety check
.venv/bin/pytest
```

TruffleHog is optional. Tests that need it skip when it is not on `PATH`.

## Adding or changing a detector

1. Write the failing test first, in `tests/test_secret_detection.py` or `tests/test_contextual.py`.
   Build test credentials with `tests/synthetic.py`; do not paste a real-looking token into the
   repository.
2. Add the rule to `detectors/patterns.py` (or the contextual module). Give it a `keywords` tuple so
   the prefilter can skip it.
3. If it can produce noise, also write the test for what it must *not* match.
4. Run the suite. `tests/test_examples.py` fails if redaction output for the shipped example changes;
   regenerate it with the command in `examples/README.md` and look at the diff.

## Adding an agent

Add an adapter in `adapters/`: where sessions live, what counts as one session, and how to classify a
string (`leaf_kind`) and link tool calls to results (`tool_events`). Check the format against a real
install, not just the docs, and say in your pull request which you did.

## Style

Plain Python, standard library only. Comments explain why. No new dependency without a reason
stated in the pull request.
