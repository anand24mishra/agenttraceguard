"""Personal data and context that has no secret-shaped format of its own."""
from __future__ import annotations

import re

from ..models import Hit
from .values import placeholder_reason

EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]{1,64})@((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24})(?![A-Za-z0-9\-@])"
)
FILE_LIKE_TLDS = {
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "js", "ts", "tsx", "jsx", "css", "json", "md", "py",
    "html", "txt", "yml", "yaml", "lock", "map", "sh", "rb", "go", "rs", "toml", "xml", "pdf", "zip", "gz",
}
HOSTNAME_TLDS = {"local", "lan", "home", "internal", "localdomain", "localhost", "corp"}
EXAMPLE_DOMAINS = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|test|invalid|example)$", re.IGNORECASE)

PHONE = re.compile(
    r"(?<![\w.\-/])(?:\+\d{1,3}[ .\-]?)?(?:\(\d{3}\)[ .\-]?|\d{3}[ .\-])\d{3}[ .\-]\d{4}(?![\w\-])"
    r"|(?<![\w.\-/])\+\d{1,3}[ .\-]\d{2,5}[ .\-]\d{3,5}(?:[ .\-]\d{2,5})?(?![\w\-])"
)

UNIX_HOME = re.compile(r"(?<![A-Za-z0-9_.\-])(?:/Users|/home)/([A-Za-z0-9._\-]+)")
WINDOWS_HOME = re.compile(r"\b[A-Za-z]:[\\/]+Users[\\/]+([^\\/\s\"'<>|]+)")
# Claude Code names project directories after the working directory, with "/" turned into "-".
ENCODED_HOME = re.compile(r"(?<![A-Za-z0-9])Users-([A-Za-z0-9._]+)(?=-|\b)")
PATH_TAIL = re.compile(r"[^\s\"'`<>|;,)\]}]*")
GENERIC_USERS = {
    "user", "username", "you", "yourname", "your-username", "name", "me", "runner", "ubuntu", "vscode",
    "node", "root", "admin", "shared", "guest", "example", "dev", "developer", "deploy", "linuxbrew",
    "alice", "bob", "jane", "john", "foo", "bar", "test", "default", "docker", "app", "build",
}

REPO_URL = re.compile(
    r"(?:https?://(?:[\w.\-]+@)?|ssh://git@|git@)(?:github\.com|gitlab\.com|bitbucket\.org|(?:ssh\.)?dev\.azure\.com)"
    r"[/:]([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)"
)
NOT_A_REPO_OWNER = {
    "settings", "orgs", "features", "marketplace", "login", "apps", "topics", "sponsors", "notifications",
    "pulls", "issues", "explore", "about", "security", "enterprise", "users", "search", "collections",
}

ENV_LINE = re.compile(r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]{1,63})=([^\r\n]*)$")
IDENTITY_ENV = {
    "USER", "LOGNAME", "USERNAME", "HOSTNAME", "COMPUTERNAME", "MAIL", "EMAIL", "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
}
BENIGN_ENV = re.compile(
    r"^(?:LANG|LANGUAGE|SHELL|TERM|TERM_PROGRAM|TERM_PROGRAM_VERSION|COLORTERM|SHLVL|_|EDITOR|VISUAL|PAGER|"
    r"LC_\w+|XPC_\w+|__CF\w+|LESS\w*|LS_COLORS|COMMAND_MODE|NODE_ENV|CI|TZ|TMPDIR|PWD|OLDPWD|PATH|HOME|"
    r"PORT|DEBUG|LOG_LEVEL|\w+_(?:PORT|MODEL|LEVEL|ENV|MODE|ENABLED|TIMEOUT|DEBUG|REGION|VERSION|TIER))$"
)
SECRET_NAME = re.compile(r"(?i)pass|secret|token|key|credential|auth|private|cert|dsn")

IDENTITY_KEYS = {
    "accountuuid", "organizationuuid", "account_uuid", "organization_uuid", "creator_user_id", "creator_account_id", "account_id", "accountid",
    "user_id", "userid", "organization_id", "org_id", "device_id", "deviceid", "installation_id", "anonymous_id",
    "email", "emailaddress", "account",
}

SENSITIVE_COMMAND = re.compile(
    r"""(?ix)
    (?:^|[;&|(`\n]\s*)(?:sudo\s+)?(?:
        printenv\b | env\s*(?:$|[|;&>\n]) | export\s+-p | declare\s+-x | docker\s+inspect |
        kubectl\s+(?:get|describe)\s+secrets? | security\s+find-\w+-password |
        gh\s+auth\s+(?:token|status) | aws\s+configure\s+(?:get|list) | aws\s+secretsmanager\s+get-secret-value |
        aws\s+ssm\s+get-parameters?\b | gcloud\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token |
        op\s+(?:read|item\s+get) | vault\s+(?:read|kv\s+get) |
        (?:cat|less|more|head|tail|bat|type)\s+\S*(?:\.env(?:\.\w+)?|credentials|id_rsa|id_ed25519|\.npmrc|\.netrc|\.pgpass|secrets?\.\w+|\.pem|\.p12)\b |
        echo\s+["']?\$\{?\w*(?:TOKEN|SECRET|KEY|PASSWORD)\w*
    )
    """
)


def is_sensitive_command(text: str) -> bool:
    return bool(SENSITIVE_COMMAND.search(text))


def email_hits(text: str) -> list[Hit]:
    if "@" not in text:
        return []
    hits = []
    for match in EMAIL.finditer(text):
        local, domain = match.groups()
        tld = domain.rsplit(".", 1)[-1].lower()
        status, reason = "confirmed", ""
        if tld in FILE_LIKE_TLDS:
            status, reason = "false_positive", "file_name_with_at"
        elif local == "git":
            status, reason = "false_positive", "ssh_user"
        elif tld in HOSTNAME_TLDS:
            status, reason = "false_positive", "hostname"
        elif EXAMPLE_DOMAINS.search(domain):
            status, reason = "placeholder", "example_domain"
        elif re.match(r"(?i)no-?reply", local) and not domain.endswith("users.noreply.github.com"):
            status, reason = "false_positive", "service_address"
        hits.append(Hit(*match.span(), "EMAIL", "email-address", "medium", status, match.group().lower(),
                        reason=reason, priority=40))
    return hits


def phone_hits(text: str) -> list[Hit]:
    hits = []
    for match in PHONE.finditer(text):
        text_ = match.group()
        digits = sum(c.isdigit() for c in text_)
        # "540 1200 100" style coordinates and counts have only spaces between digit groups.
        spaced_digits_only = not re.search(r"[+()\-.]", text_)
        if 10 <= digits <= 13 and not spaced_digits_only:
            hits.append(Hit(*match.span(), "PHONE", "phone-number", "medium", "suspected", match.group(),
                            priority=30))
    return hits


def path_hits(text: str, strict: bool) -> list[Hit]:
    if "Users" not in text and "/home/" not in text:
        return []
    hits = []
    for regex in (UNIX_HOME, WINDOWS_HOME, ENCODED_HOME):
        for match in regex.finditer(text):
            user = match.group(1)
            start, end = match.span()
            if regex is ENCODED_HOME:
                start = match.start()
            if strict and regex is not ENCODED_HOME:
                end = start + len(match.group(0)) + len(PATH_TAIL.match(text, end).group(0))
            generic = user.lower() in GENERIC_USERS or user[0] in "$<{%~" or user.startswith("REDACTED")
            norm = text[start:end] if strict and regex is not ENCODED_HOME else user
            hits.append(Hit(start, end, "LOCAL_PATH", "local-path-username", "medium",
                            "placeholder" if generic else "confirmed", text[start:end], norm=norm,
                            reason="generic_user" if generic else "", priority=40))
    return hits


def repo_url_hits(text: str) -> list[Hit]:
    if "github" not in text and "gitlab" not in text and "bitbucket" not in text and "azure" not in text:
        return []
    hits = []
    for match in REPO_URL.finditer(text):
        owner, repo = match.groups()
        repo = repo[:-4] if repo.endswith(".git") else repo.rstrip(".")
        start = match.start(1)
        end = match.start(2) + len(repo)
        status, reason = "suspected", ""
        if owner.lower() in NOT_A_REPO_OWNER or not repo:
            status, reason = "false_positive", "not_a_repository"
        hits.append(Hit(start, end, "REPO_URL", "repository-url", "medium", status, text[start:end],
                        norm=f"{owner}/{repo}".lower(), reason=reason, priority=35))
    return hits


def env_hits(text: str, sensitive_output: bool, strict: bool) -> list[Hit]:
    if "=" not in text:
        return []
    hits = []
    for match in ENV_LINE.finditer(text):
        name, raw = match.group(1), match.group(2)
        value = raw.strip().strip("'\"")
        if len(value) < 3 or SECRET_NAME.search(name) or name.upper() != name:
            continue
        identity = name in IDENTITY_ENV
        if not identity and not (sensitive_output and (strict or not BENIGN_ENV.match(name))):
            continue
        offset = match.start(2) + raw.index(value) if value in raw else match.start(2)
        reason = placeholder_reason(value)
        hits.append(Hit(offset, offset + len(value), "ENV_VALUE", "environment-variable", "medium",
                        "placeholder" if reason else "suspected", value, norm=f"{name}={value}",
                        reason=reason or "", priority=30))
    return hits


def identity_key_hit(key: str, text: str) -> Hit | None:
    """Account and device identifiers stored as metadata, which no pattern would recognise."""
    if key.lower().replace("-", "_") not in IDENTITY_KEYS or len(text) < 8 or len(text) > 128:
        return None
    reason = placeholder_reason(text)
    return Hit(0, len(text), "ACCOUNT_ID", "identity-metadata-key", "medium", "placeholder" if reason else "confirmed",
               text, reason=reason or "", priority=70)
