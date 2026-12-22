import base64
import urllib.parse

import pytest

import synthetic as syn
from agenttraceguard.detectors.engine import Scanner

scanner = Scanner()


def actionable(text, **kwargs):
    return [h for h in scanner.scan(text, **kwargs) if h.actionable]


@pytest.mark.parametrize(
    "value, category",
    [
        (syn.aws_access_key(), "AWS_CREDENTIAL"),
        (syn.github_token(), "GITHUB_TOKEN"),
        (syn.openai_key(), "API_KEY"),
        (syn.anthropic_key(), "API_KEY"),
        (syn.slack_token(), "API_KEY"),
        (syn.stripe_key(), "API_KEY"),
        (syn.jwt(), "JWT"),
        (syn.database_url(), "DATABASE_URL"),
        (syn.private_key(), "PRIVATE_KEY"),
    ],
)
def test_provider_formats_are_confirmed(value, category):
    (hit,) = actionable(f"here is the thing: {value} (do not share)")
    assert hit.category == category
    assert hit.status == "confirmed"
    assert hit.value.strip("()") == value or value in hit.value


def test_aws_secret_needs_its_assignment_context():
    secret = syn.aws_secret()
    assert not [h for h in actionable(f"value {secret}") if h.category == "AWS_CREDENTIAL"]
    (hit,) = actionable(f"aws_secret_access_key = {secret}")
    assert hit.category == "AWS_CREDENTIAL" and hit.value == secret


def test_private_key_header_alone_is_not_a_key():
    hits = scanner.scan("grep -- '-----BEGIN RSA PRIVATE KEY-----' file.pem")
    assert not [h for h in hits if h.actionable]
    assert any(h.reason == "pem_header_only" for h in hits)


@pytest.mark.parametrize(
    "text",
    [
        "AKIAIOSFODNN7EXAMPLE",
        "api_key = YOUR_API_KEY_HERE",
        "password: changeme",
        "export TOKEN=${GITHUB_TOKEN}",
        "postgres://user:password@localhost:5432/dev",
        "token=xxxxxxxxxxxxxxxxxxxxxxxx",
        "Authorization: Bearer <your-token-here>",
    ],
)
def test_placeholders_are_not_actionable(text):
    assert not actionable(text)


@pytest.mark.parametrize(
    "text",
    [
        "commit 3f2a9c1b4d5e6f708192a3b4c5d6e7f801234567 fixed it",
        "session 123e4567-e89b-12d3-a456-426614174000 started",
        "integrity sha512-" + syn.high_entropy("int") + "==",
        "model claude-sonnet-4-5-20250929-v1 selected",
        "self.api_key = get_api_key()",
        "token = os.environ['SERVICE_TOKEN']",
        "max_tokens: 4096",
        "def refresh_token(self, password_hash):",
    ],
)
def test_common_noise_is_not_reported(text):
    assert not actionable(text)


def test_false_positives_are_counted_not_dropped():
    hits = scanner.scan("see 3f2a9c1b4d5e6f708192a3b4c5d6e7f801234567")
    assert [h.reason for h in hits if h.status == "false_positive"] == ["hex_digest"]


def test_entropy_catches_unprefixed_random_token():
    (hit,) = actionable(f"the vendor gave me {syn.high_entropy()} yesterday")
    assert hit.category == "HIGH_ENTROPY" and hit.status == "suspected"


def test_secret_assignment_in_json_text_with_escaped_quotes():
    secret = syn.high_entropy("pw")
    (hit,) = actionable('{\\"password\\":\\"' + secret + '\\"}')
    assert hit.value == secret


def test_key_name_context_flags_value_without_any_prefix():
    secret = "hunter2-" + syn.high_entropy("hn")[:10]
    (hit,) = actionable(secret, key="clientSecret")
    assert hit.rule == "secret-key-name"
    assert not actionable(secret, key="description")


def test_bearer_and_basic_headers():
    token = syn.high_entropy("br")
    assert actionable(f"curl -H 'Authorization: Bearer {token}' https://api.example.net")
    basic = base64.b64encode(b"deploy:" + syn.high_entropy("bp").encode()).decode()
    (hit,) = actionable(f"Authorization: Basic {basic}")
    assert hit.category == "PASSWORD"


def test_base64_encoded_secret_is_found_and_shares_identity_with_plain_copy():
    token = syn.github_token()
    encoded = base64.b64encode(f"GITHUB_TOKEN={token}".encode()).decode()
    (hit,) = actionable(f"config blob: {encoded}")
    assert hit.rule.startswith("base64:")
    assert hit.norm == token


def test_percent_encoded_secret_is_found():
    token = syn.github_token()
    encoded = urllib.parse.quote(f"token={token}&x=1", safe="")
    assert any(h.rule.startswith("urlencoded:") for h in actionable(f"callback?state={encoded}"))


def test_base64_of_ordinary_text_is_left_alone():
    blob = base64.b64encode(b"just some ordinary configuration text here").decode()
    assert not actionable(f"data: {blob}")


def test_overlapping_hits_resolve_to_the_strongest():
    token = syn.github_token()
    hits = actionable(f"password={token}")
    assert len(hits) == 1 and hits[0].rule == "github-token"
