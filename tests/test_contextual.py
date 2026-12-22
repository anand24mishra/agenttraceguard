import pytest

import synthetic as syn
from agenttraceguard.adapters import discover_sessions
from agenttraceguard.audit import scan_sessions
from agenttraceguard.detectors.contextual import is_sensitive_command
from agenttraceguard.detectors.engine import Scanner
from agenttraceguard.results import Registry
from conftest import write_jsonl


def hits(text, strict=False, **kwargs):
    return Scanner(strict=strict).scan(text, **kwargs)


def real(text, **kwargs):
    return [h for h in hits(text, **kwargs) if h.actionable]


def test_email_found_and_normalised_for_dedup():
    (hit,) = real("contact Maria.Lopez@acme-corp.io for access")
    assert hit.category == "EMAIL" and hit.norm == "maria.lopez@acme-corp.io"


@pytest.mark.parametrize(
    "text, reason",
    [
        ("src/icon@2x.png", "file_name_with_at"),
        ("git clone git@github.com:acme/widgets.git", "ssh_user"),
        ("anand@MacBook-Pro.local", "hostname"),
        ("Co-Authored-By: Bot <noreply@anthropic.com>", "service_address"),
    ],
)
def test_email_lookalikes_are_false_positives(text, reason):
    assert not [h for h in real(text) if h.category == "EMAIL"]
    assert reason in [h.reason for h in hits(text)]


def test_example_domain_email_is_a_placeholder():
    assert not real("send to jane@example.com")


def test_home_path_keeps_the_rest_of_the_path():
    text = "cat /Users/priya.nair/work/app/main.py"
    (hit,) = real(text)
    assert hit.category == "LOCAL_PATH" and text[hit.start:hit.end] == "/Users/priya.nair"
    assert hit.norm == "priya.nair"


def test_strict_mode_covers_the_whole_path():
    text = "cat /Users/priya.nair/work/app/main.py now"
    (hit,) = real(text, strict=True)
    assert text[hit.start:hit.end] == "/Users/priya.nair/work/app/main.py"


@pytest.mark.parametrize("text", ["/home/runner/work/x", "/Users/Shared/data", "/Users/username/project", "C:\\Users\\<user>\\x"])
def test_generic_home_directories_are_ignored(text):
    assert not real(text)


def test_windows_and_claude_encoded_paths():
    assert real("C:\\Users\\PriyaN\\repo\\a.py")[0].norm == "PriyaN"
    (hit,) = real("project dir -Users-priya.nair-work-app")
    assert hit.norm == "priya.nair"


def test_repo_url_forms_share_identity():
    ssh = real("origin git@github.com:acme-labs/Billing-Service.git")[0]
    https = real("see https://github.com/acme-labs/billing-service/pull/12")[0]
    assert ssh.norm == https.norm == "acme-labs/billing-service"
    assert not real("https://github.com/settings/tokens")


def test_phone_numbers_need_separators_and_ignore_timestamps():
    assert real("call +1 415-555-0132 tomorrow")[0].category == "PHONE"
    assert not real("1766412345678 and 2026-12-22 19:02:58 and 4155550132")


def test_account_ids_found_by_key_name_only():
    uuid = "5d6f8c2e-1a3b-4c7d-9e0f-aa11bb22cc33"
    (hit,) = real(uuid, key="accountUuid")
    assert hit.category == "ACCOUNT_ID"
    assert not real(uuid, key="sessionId")


def test_env_dump_values_are_found_only_in_sensitive_output():
    dump = "HOME=/home/runner\nUSER=jdoe\nDATABASE_HOST=db01.corp.internal\nLANG=en_US.UTF-8\n"
    assert [h.norm for h in real(dump) if h.category == "ENV_VALUE"] == ["USER=jdoe"]
    found = [h.norm for h in real(dump, kind="tool_output", sensitive=True) if h.category == "ENV_VALUE"]
    assert found == ["USER=jdoe", "DATABASE_HOST=db01.corp.internal"]


@pytest.mark.parametrize(
    "command, expected",
    [
        ("printenv", True), ("env | sort", True), ("cat .env", True), ("cat ~/.aws/credentials", True),
        ("kubectl get secret app -o yaml", True), ("gh auth token", True),
        ("/usr/bin/env python3 script.py", False), ("ls -la", False), ("cat README.md", False),
        ("pytest -q", False),
    ],
)
def test_sensitive_command_detection(command, expected):
    assert is_sensitive_command(command) is expected


CODE = "\n".join(
    ["import os", "", "class Billing:", "    def total(self, items):", "        subtotal = 0", "        for item in items:",
     "            subtotal += item.price * item.qty", "        return subtotal", "", "    def tax(self, amount):",
     "        rate = self.config.get('rate', 0.2)", "        return amount * rate", "", "def main():", "    print(Billing())"]
    * 3
)


def test_source_code_is_flagged_for_review_but_not_redacted_by_default():
    flagged = [h for h in hits(CODE, kind="tool_output") if h.category == "PRIVATE_CODE"]
    assert len(flagged) == 1 and flagged[0].status == "review" and not flagged[0].redacts


def test_strict_mode_redacts_source_code():
    (hit,) = [h for h in hits(CODE, strict=True, kind="tool_output") if h.category == "PRIVATE_CODE"]
    assert hit.redacts and (hit.start, hit.end) == (0, len(CODE))


def test_redacted_env_listing_does_not_look_like_code_on_rescan():
    listing = "\n".join(f"SETTING_{i}=[REDACTED_ENV_VALUE_{i:03d}]" for i in range(30))
    assert not [h for h in hits(listing, strict=True, kind="tool_output") if h.category == "PRIVATE_CODE"]


def test_a_placeholder_alone_is_not_sensitive_command_output():
    found = hits("[REDACTED_COMMAND_OUTPUT_001]", strict=True, kind="tool_output", sensitive=True)
    assert not [h for h in found if h.category == "COMMAND_OUTPUT"]


def test_assistant_prose_and_short_snippets_are_not_code():
    assert not [h for h in hits(CODE, kind="text") if h.category == "PRIVATE_CODE"]
    assert not [h for h in hits("def f():\n    return 1\n", kind="tool_output") if h.category == "PRIVATE_CODE"]
    prose = ("This is a long explanation of the design with plenty of words in it. " * 12 + "\n") * 12
    assert not [h for h in hits(prose, kind="tool_output") if h.category == "PRIVATE_CODE"]


def test_output_of_a_sensitive_command_is_flagged_through_the_tool_call_link(tmp_path):
    token = "plain-looking-value-" + syn.high_entropy("cmd")[:10]
    write_jsonl(tmp_path / "p" / "s.jsonl", [
        {"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "cat .env"}}]}},
        {"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": f"MODE=staging\nSERVICE_NAME=billing\nOWNER={token}\n"}]}},
        {"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "other", "content": f"MODE=staging\nOWNER={token}\n"}]}},
    ])
    registry = Registry()
    result = scan_sessions(discover_sessions(["claude"], paths=[tmp_path]), Scanner(), registry)
    assert result["findings"]["unique_by_category"]["COMMAND_OUTPUT"] == 1
    assert result["findings"]["occurrences_by_category"]["COMMAND_OUTPUT"] == 1
    assert result["findings"]["occurrences_by_category"]["ENV_VALUE"] >= 1


def test_screen_coordinates_are_not_phone_numbers():
    assert not real("adb shell input swipe 540 1200 100")


def test_benign_env_names_are_left_alone_in_a_dump():
    dump = "PORT=3000\nLOG_LEVEL=information\nGEMINI_MODEL=gemini-2.5-flash\nOWNER_TEAM=platform-core\n"
    found = [h.norm for h in real(dump, kind="tool_output", sensitive=True) if h.category == "ENV_VALUE"]
    assert found == ["OWNER_TEAM=platform-core"]


def test_kept_categories_are_reported_but_not_redacted():
    scanner = Scanner(keep=frozenset({"REPO_URL"}))
    (hit,) = [h for h in scanner.scan("see https://github.com/acme-labs/ledger") if h.actionable]
    assert hit.category == "REPO_URL" and hit.status == "review" and not hit.redacts
