from __future__ import annotations

from typing import Any, Callable

# fn(path, text, is_key) returns the replacement text (or the same text).
Visitor = Callable[[tuple, str, bool], str]


def walk_strings(node: Any, visit: Visitor, path: tuple = ()) -> Any:
    """Apply `visit` to every string value and dict key, rebuilding only what changed."""
    if isinstance(node, str):
        return visit(path, node, False)
    if isinstance(node, list):
        for index, item in enumerate(node):
            new = walk_strings(item, visit, path + (index,))
            if new is not item:
                node[index] = new
        return node
    if isinstance(node, dict):
        renamed: dict[str, str] = {}
        for key, value in node.items():
            new_key = visit(path + (key,), key, True)
            if new_key != key:
                renamed[key] = new_key
            new_value = walk_strings(value, visit, path + (key,))
            if new_value is not value:
                node[key] = new_value
        if renamed:
            rebuilt: dict[str, Any] = {}
            for key, value in node.items():
                target = renamed.get(key, key)
                while target in rebuilt:
                    target += "_"
                rebuilt[target] = value
            node.clear()
            node.update(rebuilt)
        return node
    return node


def flatten_text(node: Any) -> str:
    """All string values joined by newlines, for matching commands inside tool calls."""
    parts: list[str] = []

    def collect(_path: tuple, text: str, is_key: bool) -> str:
        if not is_key:
            parts.append(text)
        return text

    walk_strings(node, collect)
    return "\n".join(parts)
