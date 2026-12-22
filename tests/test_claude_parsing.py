import json

from agenttraceguard.adapters import get_adapter
from agenttraceguard.reader import read_lines
from agenttraceguard.walk import walk_strings

from conftest import write_jsonl

USER_PROMPT = {
    "type": "user",
    "message": {"role": "user", "content": [{"type": "text", "text": "run the tests"}]},
    "timestamp": "2026-01-01T00:00:00Z",
    "cwd": "/work/app",
}
ASSISTANT = {
    "type": "assistant",
    "message": {
        "role": "assistant",
        "content": [
            {"type": "thinking", "thinking": "plan", "signature": "c2lnbmF0dXJl"},
            {"type": "text", "text": "Running now"},
            {"type": "tool_use", "id": "toolu_01", "name": "Bash", "input": {"command": "pytest -q"}},
        ],
    },
}
TOOL_RESULT = {
    "type": "user",
    "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01", "content": "3 passed"}]},
    "toolUseResult": {"stdout": "3 passed", "stderr": ""},
}


def kinds(record):
    adapter = get_adapter("claude")
    found = {}

    def visit(path, text, is_key):
        if not is_key:
            found[path] = adapter.leaf_kind(record, path)
        return text

    walk_strings(record, visit)
    return found


def test_user_and_assistant_text_are_distinguished():
    user = kinds(USER_PROMPT)
    assert user[("message", "content", 0, "text")] == "user_text"
    assistant = kinds(ASSISTANT)
    assert assistant[("message", "content", 1, "text")] == "text"


def test_thinking_signature_is_opaque_and_tool_input_is_flagged():
    found = kinds(ASSISTANT)
    assert found[("message", "content", 0, "signature")] == "opaque"
    assert found[("message", "content", 0, "thinking")] == "reasoning"
    assert found[("message", "content", 2, "input", "command")] == "tool_input"


def test_tool_results_are_tool_output():
    found = kinds(TOOL_RESULT)
    assert found[("message", "content", 0, "content")] == "tool_output"
    assert found[("toolUseResult", "stdout")] == "tool_output"


def test_image_read_results_are_attachments():
    record = {"type": "user", "toolUseResult": {"type": "image", "file": {"base64": "QUJD" * 200, "type": "image/png"}}}
    found = kinds(record)
    assert found[("toolUseResult", "file", "base64")] == "attachment"
    assert found[("toolUseResult", "file", "type")] == "tool_output"


def test_tool_events_link_calls_to_results():
    adapter = get_adapter("claude")
    assert adapter.tool_events(ASSISTANT) == [("call", "toolu_01", "pytest -q")]
    assert adapter.tool_events(TOOL_RESULT) == [("result", "toolu_01", "")]
    assert adapter.tool_events({"type": "ai-title"}) == []


def test_reader_parses_jsonl_and_keeps_malformed_lines_as_text(tmp_path):
    path = tmp_path / "s.jsonl"
    path.write_text(json.dumps(USER_PROMPT) + "\n{broken json\n\n" + json.dumps(ASSISTANT))
    lines = list(read_lines(path))
    assert [l.is_json for l in lines] == [True, False, False, True]
    assert lines[1].text == "{broken json"
    assert lines[3].eol == ""


def test_walk_renames_keys_without_dropping_collisions():
    record = {"a1": 1, "a2": 2}
    walk_strings(record, lambda p, t, is_key: "k" if is_key else t)
    assert sorted(record) == ["k", "k_"]
