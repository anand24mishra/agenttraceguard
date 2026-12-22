# Detection limitations

Read this before sharing anything the tool produced.

**A clean `verify` is not a guarantee.** `verify` reruns the same detectors that did the
redaction. If a pattern was invisible to them the first time it is invisible again. TruffleHog,
when installed, is the only independent check and it has its own blind spots.

**What it will miss**

- Secrets with no known prefix, no telling key name and entropy below the threshold: short
  passwords inside prose ("the password is hunter2"), lowercase-hex API keys, anything under 28
  characters that is not next to a keyword.
- Secrets split across lines or JSON records.
- Obfuscated values: reversed, XOR-ed, hex-escaped, or base64 inside base64 more than one level deep.
- Secrets inside images (screenshots in the trace) or other binary payloads. Embedded images and PDFs
  are not decoded or OCR-ed. They are counted as `ATTACHMENT` and flagged for review; `--strict`
  replaces them with a placeholder.
- Secrets in entropy tokens next to a `/`, `&`, `?` or `%`, because those are almost always paths
  and signed URL parameters.
- Names, addresses, employer, customer data and project names in free text.
- Proprietary code that does not look like code to the heuristic (short snippets, configuration,
  SQL, prose descriptions of an algorithm).
- Parts of a lower-priority match that overlap a stronger one. Where two detections overlap, the
  stronger one is redacted and the weaker is dropped whole, so a leftover fragment of it can stay.
  In the real-session audit `verify` found this twice: one email-like fragment next to a redacted
  token (8 occurrences in one session) and, in strict mode only, one home-directory path (1
  occurrence).

**What it will over-flag**

- Test and demo credentials in code the agent edited.
- Repository URLs of public projects. Redaction cannot tell public from private without a network
  call, so it redacts all of them; `--keep REPO_URL` leaves them in and still reports them.
- Code blocks. Every multi-line code listing in tool output counts as "potential private code".

**Status labels**

- `confirmed`: a distinctive format matched. It does *not* mean the credential is live. Nothing is
  verified against any service.
- `suspected`: context or entropy. Could be wrong.
- `review`: flagged, not redacted unless `--strict`.

**Redaction side effects**

- Placeholders replace values, so a command that depended on the exact value is no longer
  reproducible. That is the point.
- Unchanged lines are copied byte for byte. Changed lines are re-serialised compactly, so key order
  is preserved but whitespace inside them is not. Whole-file `.json` inputs are re-indented.
- Pi and Hermes support follows their documentation; there was no Pi or Hermes install to test
  against. Claude Code and Codex were tested on real sessions.
