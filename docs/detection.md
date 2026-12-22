# What gets detected

Categories, as they appear in placeholders (`[REDACTED_<CATEGORY>_001]`) and reports.

| category | severity | examples | how |
|---|---|---|---|
| `AWS_CREDENTIAL` | critical | access key ids, `aws_secret_access_key = ...` | prefix pattern, assignment context |
| `GITHUB_TOKEN` | critical | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` | prefix pattern |
| `API_KEY` | critical/high | Anthropic, OpenAI, Slack, Stripe, Google, Hugging Face, npm, PyPI, SendGrid, GitLab, DigitalOcean... plus anything assigned to a key named `token`, `secret`, `api_key`... | prefix pattern, assignment, JSON key name, query parameter, CLI flag |
| `DATABASE_URL` | critical | `postgres://user:pw@host/db` and friends | URL with a password |
| `CREDENTIAL_URL` | high | `https://user:token@host` | URL with a password |
| `PRIVATE_KEY` | critical | PEM blocks | header plus a body that is long enough to be a key |
| `JWT` | high | three-part tokens whose header decodes to JSON with `alg` | structure |
| `BEARER_TOKEN` | high | `Authorization: Bearer ...` | header |
| `PASSWORD` | high | `password=...`, `--password ...`, `curl -u user:pw`, Basic auth | assignment, flag, base64 decode |
| `COOKIE` | high | `Cookie:` / `Set-Cookie:` headers and `a=1; b=2; c=3` strings with long values | header, structure |
| `HIGH_ENTROPY` | medium | unprefixed random tokens of 28-256 chars | entropy plus a false-positive filter |
| `EMAIL` | medium | addresses | pattern, minus file names, `git@`, hostnames, example domains, no-reply senders |
| `PHONE` | medium | `+1 415-555-0132`, `(415) 555-0132` | separators required |
| `ACCOUNT_ID` | medium | values under keys such as `accountUuid`, `organizationUuid`, `creator_user_id`, `account` | key name |
| `LOCAL_PATH` | medium | `/Users/<name>`, `/home/<name>`, `C:\Users\<name>`, Claude's `-Users-<name>-` directory encoding | pattern; generic users (`runner`, `user`, `Shared`) ignored |
| `REPO_URL` | medium | GitHub, GitLab, Bitbucket, Azure DevOps remotes | pattern; host kept, `owner/repo` replaced |
| `ENV_VALUE` | medium | `USER=`, `HOSTNAME=`, and every non-benign value in an `env`-style dump | context |
| `COMMAND_OUTPUT` | high | output of `printenv`, `cat .env`, `kubectl get secret`, `gh auth token`... | the tool call that produced it |
| `PRIVATE_CODE` | medium | multi-line source code in tool output, file writes and prompts | heuristic; review only unless `--strict` |
| `ATTACHMENT` | medium | embedded images, PDFs and `data:` URLs | field type; flagged for review, replaced only with `--strict` |

## Classification of near-misses

Matches that are recognised and left alone are counted, not hidden:

- `placeholder`: example keys, `changeme`, `${VAR}`, `<your-token>`, repeated or sequential characters,
  trivial values like `password`, local default credentials.
- `false_positive`: UUIDs, hex digests, lockfile integrity hashes, base64 of readable text, file
  names that look like emails (`icon@2x.png`), `git@host` remotes, code that references a variable
  instead of holding a value, env-var names, plain words after a keyword.

## Strict mode

`--strict` additionally replaces the whole path rather than just the home prefix, redacts
code blocks and sensitive command output outright, and drops the benign-variable allowlist for
env dumps.

## Encoded values

Base64 and percent-encoded strings are decoded and rechecked with the pattern rules. A hit
redacts the whole encoded token and shares a placeholder number with the plain form of the same
secret.
