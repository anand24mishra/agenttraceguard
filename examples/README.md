# Examples

Everything here is synthetic: the names, addresses and credentials are made up and none of
the secret-shaped strings can authenticate anywhere.

- `claude-projects/` is a short Claude Code style session containing the kinds of things that
  end up in real traces: an `env` dump, a database URL in a command, a pasted bearer token,
  a file read back as tool output, an email address and a home directory.
- `sanitized/` is what `redact` produces for it, committed so you can read the result without
  running anything. A test fails if it drifts from the tool's current output.

Regenerate it with:

```sh
agenttraceguard redact --agent claude --input examples/claude-projects \
    --output examples/sanitized --no-trufflehog
```
