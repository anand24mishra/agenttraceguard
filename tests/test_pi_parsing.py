from agenttraceguard.adapters import get_adapter
from agenttraceguard.walk import walk_strings

ASSISTANT = {
    "type": "message",
    "message": {
        "role": "assistant",
        "content": [
            {"type": "text", "text": "listing files"},
            {"type": "toolCall", "id": "call_9", "name": "bash", "arguments": {"command": "ls"}},
        ],
    },
}
RESULT = {
    "type": "message",
    "message": {"role": "toolResult", "toolCallId": "call_9", "content": [{"type": "text", "text": "a.py"}]},
}


def kinds(record):
    adapter = get_adapter("pi")
    found = {}

    def visit(path, text, is_key):
        if not is_key:
            found[path] = adapter.leaf_kind(record, path)
        return text

    walk_strings(record, visit)
    return found


def test_pi_kinds():
    assert kinds(ASSISTANT)[("message", "content", 1, "arguments", "command")] == "tool_input"
    assert kinds(RESULT)[("message", "content", 0, "text")] == "tool_output"


def test_pi_tool_events():
    adapter = get_adapter("pi")
    assert adapter.tool_events(ASSISTANT) == [("call", "call_9", "ls")]
    assert adapter.tool_events(RESULT) == [("result", "call_9", "")]
