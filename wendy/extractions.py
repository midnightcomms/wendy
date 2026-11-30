"""Static extraction of captured HTML, JavaScript, and JSON definitions."""

from __future__ import annotations

import json
from html.parser import HTMLParser
from pathlib import Path

from tree_sitter import Language, Parser
import tree_sitter_javascript

from . import artifact_store


_LANGUAGE = Language(tree_sitter_javascript.language())


class _HTMLSymbols(HTMLParser):
    def __init__(self, emit, parse_js, source: str, url: str, response_index: int | None):
        super().__init__(convert_charrefs=True)
        self.emit = emit
        self.parse_js = parse_js
        self.source = source
        self.url = url
        self.response_index = response_index
        self.in_script = False
        self.script_type = ""
        self.script_parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        line = self.getpos()[0]
        element = self.get_starttag_text() or f"<{tag}>"
        for key, kind in (("id", "dom_id"), ("name", "dom_name")):
            if fields.get(key):
                self.emit(kind, fields[key], self.source, self.url, self.response_index, line,
                          fields.get("value") if fields.get("value") is not None else element)
        for key, value in fields.items():
            if key.startswith("data-"):
                self.emit("data_attribute", key, self.source, self.url, self.response_index, line, value or "")
        if tag == "meta" and fields.get("name"):
            self.emit("meta", fields["name"], self.source, self.url, self.response_index, line,
                      fields.get("content") or "")
        if tag == "form":
            self.emit("form", fields.get("action") or "(current page)", self.source, self.url,
                      self.response_index, line, element)
        if tag == "script":
            self.in_script = "src" not in fields
            self.script_type = (fields.get("type") or "").lower()
            self.script_parts = []

    def handle_data(self, data):
        if self.in_script:
            self.script_parts.append(data)

    def handle_endtag(self, tag):
        if tag == "script":
            if self.in_script and self.script_type in ("", "text/javascript", "application/javascript", "module"):
                self.parse_js("".join(self.script_parts), self.source + " script", self.url,
                              self.response_index)
            self.in_script = False
            self.script_parts = []


def extract(dom: str, final_url: str, responses: list[dict]) -> dict:
    """Return definitions and their captured values without executing source code."""
    items: list[dict] = []
    seen: set[tuple] = set()
    unreadable: list[str] = []
    parser = Parser(_LANGUAGE)

    def emit(kind, name, source, url, response_index, line=None, value=None):
        name = str(name).strip()
        if not name or any(ord(c) < 32 for c in name):
            return
        key = (kind, name, source, url, response_index, line, value)
        if key in seen:
            return
        seen.add(key)
        items.append({"kind": kind, "name": name, "source": source, "url": url,
                      "response_index": response_index, "line": line, "value": value})

    def parse_js(value: str, source: str, url: str, response_index: int | None):
        content = value.encode("utf-8", errors="replace")
        tree = parser.parse(content)

        def name_of(node):
            return content[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type in ("function_declaration", "generator_function_declaration", "class_declaration"):
                name = node.child_by_field_name("name")
                if name:
                    emit("class" if node.type == "class_declaration" else "function", name_of(name),
                         source, url, response_index, node.start_point.row + 1, name_of(node))
            elif node.type == "variable_declarator":
                name = node.child_by_field_name("name")
                value = node.child_by_field_name("value")
                if name and name.type == "identifier":
                    kind = "function" if value and value.type in ("arrow_function", "function_expression", "generator_function") else "variable"
                    emit(kind, name_of(name), source, url, response_index, node.start_point.row + 1,
                         name_of(value) if value else None)
            elif node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                if left and left.type == "member_expression":
                    object_node = left.child_by_field_name("object")
                    property_node = left.child_by_field_name("property")
                    if object_node and property_node and name_of(object_node) in ("window", "globalThis", "self"):
                        assigned = node.child_by_field_name("right")
                        emit("global", name_of(property_node), source, url, response_index,
                             node.start_point.row + 1, name_of(assigned) if assigned else None)
            stack.extend(reversed(node.named_children))

    def parse_html(value: str, source: str, url: str, response_index: int | None):
        html_parser = _HTMLSymbols(emit, parse_js, source, url, response_index)
        html_parser.feed(value)
        html_parser.close()

    def parse_json(value: str, source: str, url: str, response_index: int | None):
        try:
            data = json.loads(value)
        except (ValueError, RecursionError):
            return
        stack = [(data, "")]
        while stack:
            current, prefix = stack.pop()
            if isinstance(current, dict):
                for key, child in reversed(list(current.items())):
                    path = f"{prefix}.{key}" if prefix else str(key)
                    emit("json_key", path, source, url, response_index, value=json.dumps(child, ensure_ascii=False, indent=2))
                    stack.append((child, path))
            elif isinstance(current, list):
                for index in range(len(current) - 1, -1, -1):
                    child = current[index]
                    path = f"{prefix}[{index}]"
                    emit("json_index", path, source, url, response_index, value=json.dumps(child, ensure_ascii=False, indent=2))
                    stack.append((child, path))

    parse_html(dom, "rendered DOM", final_url, None)
    for response_index, response in enumerate(responses):
        path = response.get("body_path")
        if not path:
            continue
        content_type = next((field.get("value", "") for field in response.get("headers", [])
                             if field.get("name", "").lower() == "content-type"), "").lower()
        resource_type = response.get("resource_type", "")
        url = response.get("url", "")
        kind = ("javascript" if "javascript" in content_type or resource_type == "script" else
                "json" if "json" in content_type else
                "html" if "html" in content_type or resource_type == "document" else "")
        if not kind or (kind == "html" and url == final_url):
            continue
        try:
            with artifact_store.open_gzip(Path(path)) as handle:
                body = handle.read()
        except (OSError, EOFError):
            unreadable.append(url)
            continue
        value = body.decode("utf-8", errors="replace")
        source = "HTTP response"
        if kind == "javascript":
            parse_js(value, source, url, response_index)
        elif kind == "json":
            parse_json(value, source, url, response_index)
        else:
            parse_html(value, source, url, response_index)
    counts: dict[str, int] = {}
    for item in items:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
    return {"version": 2, "items": items, "counts": counts, "unreadable": unreadable}
