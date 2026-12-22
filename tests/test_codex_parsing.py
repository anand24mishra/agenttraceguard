from agenttraceguard.adapters import get_adapter
from agenttraceguard.walk import walk_strings

CALL = {
    "type": "response_item",
    "payload": {"type": "function_call", "name": "shell", "call_id": "call_1", "arguments": '{"command":["bash","-lc","ls"]}'},
}
OUTPUT = {
    "type": "response_item",
    "payload": {"type": "function_call_output", "call_id": "call_1", "output": [{"type": "text", "text": "a.py"}]},
}
MESSAGE = {
    "type": "response_item",
    "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello"}]},
}
REASONING = {
    "type": "response_item",
    "payload": {"type": "reasoning", "summary": [{"type": "summary_text", "text": "thinking"}], "encrypted_content": "gAAAA"},
}


def kinds(record):
    adapter = get_adapter("codex")
    found = {}

    def visit(path, text, is_key):
        if not is_key:
            found[path] = adapter.leaf_kind(record, path)
        return text

    walk_strings(record, visit)
    return found


def test_tool_call_arguments_and_output():
    assert kinds(CALL)[("payload", "arguments")] == "tool_input"
    assert kinds(OUTPUT)[("payload", "output", 0, "text")] == "tool_output"


def test_message_roles():
    assert kinds(MESSAGE)[("payload", "content", 0, "text")] == "user_text"


def test_reasoning_summary_is_text_but_encrypted_content_is_opaque():
    found = kinds(REASONING)
    assert found[("payload", "summary", 0, "text")] == "reasoning"
    assert found[("payload", "encrypted_content")] == "opaque"


def test_tool_events_use_call_id():
    adapter = get_adapter("codex")
    ((event, call_id, text),) = adapter.tool_events(CALL)
    assert (event, call_id) == ("call", "call_1") and "bash" in text
    assert adapter.tool_events(OUTPUT) == [("result", "call_1", "")]
    assert adapter.tool_events(MESSAGE) == []
