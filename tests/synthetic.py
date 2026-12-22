"""Fake credentials with real-world shapes. Generated from a seeded RNG at test time,
so nothing secret-shaped is stored in the repository and none of it can authenticate."""
import base64
import json
import random
import string

ALNUM = string.ascii_letters + string.digits


def _rng(seed: str) -> random.Random:
    return random.Random(seed)


def _chars(seed: str, n: int, alphabet: str = ALNUM) -> str:
    rng = _rng(seed)
    return "".join(rng.choice(alphabet) for _ in range(n))


def aws_access_key(seed="aws") -> str:
    return "AKIA" + _chars(seed, 16, string.ascii_uppercase + "234567")


def aws_secret(seed="aws-secret") -> str:
    return _chars(seed, 40, ALNUM + "/+")


def github_token(seed="gh") -> str:
    return "ghp_" + _chars(seed, 36)


def openai_key(seed="oa") -> str:
    return "sk-proj-" + _chars(seed, 48, ALNUM + "_-")


def anthropic_key(seed="an") -> str:
    return "sk-ant-api03-" + _chars(seed, 60, ALNUM + "_-")


def slack_token(seed="sl") -> str:
    return "xoxb-" + _chars(seed, 12, string.digits) + "-" + _chars(seed + "b", 24)


def stripe_key(seed="st") -> str:
    return "sk_live_" + _chars(seed, 24)


def jwt(seed="jwt") -> str:
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part({'sub': '1234', 'name': 'synthetic'})}.{_chars(seed, 43, ALNUM + '_-')}"


def database_url(seed="db") -> str:
    return f"postgres://svc_app:{_chars(seed, 16)}@db.internal.example.net:5432/orders"


def private_key(seed="pk") -> str:
    body = "\n".join(_chars(f"{seed}{i}", 64, ALNUM + "+/") for i in range(8))
    return f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----"


def high_entropy(seed="he") -> str:
    return _chars(seed, 40, ALNUM)
