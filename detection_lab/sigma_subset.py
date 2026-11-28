"""Fail-closed evaluator for the explicitly documented Sigma subset in this repo.

This is a fixture evaluator, not a Sigma compiler or a SIEM backend. Unsupported
rule syntax raises RuleError at load time, even in a branch that would not match.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import yaml


class RuleError(ValueError):
    """Invalid rule or a feature outside this project's supported subset."""


class UniqueKeyLoader(yaml.SafeLoader):
    """Reject duplicate YAML keys instead of silently replacing conditions."""


def _unique_mapping(loader: UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    result: dict = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise RuleError("YAML mapping keys must be strings")
        if key in result:
            raise RuleError(f"Duplicate YAML key: {key}")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


class Condition:
    """Small parser for identifiers, parentheses, not, and, or; never eval()."""

    def __init__(self, text: str, selectors: set[str]):
        if not isinstance(text, str) or len(text) > 2048:
            raise RuleError("condition must be a string of at most 2048 characters")
        self.tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*|[()]", text)
        if "".join(self.tokens) != re.sub(r"\s+", "", text):
            raise RuleError("Unsupported condition syntax; use names, and/or/not, parentheses")
        if len(self.tokens) > 128:
            raise RuleError("Condition exceeds 128-token safety limit")
        self.index = 0
        self.selectors = selectors
        self.tree = self._or()
        if self.index != len(self.tokens):
            raise RuleError(f"Unexpected condition token: {self.tokens[self.index]}")

    def _take(self, token: str) -> bool:
        if self.index < len(self.tokens) and self.tokens[self.index] == token:
            self.index += 1
            return True
        return False

    def _or(self) -> Any:
        node = self._and()
        while self._take("or"):
            node = ("or", node, self._and())
        return node

    def _and(self) -> Any:
        node = self._unary()
        while self._take("and"):
            node = ("and", node, self._unary())
        return node

    def _unary(self) -> Any:
        if self._take("not"):
            return ("not", self._unary())
        if self._take("("):
            node = self._or()
            if not self._take(")"):
                raise RuleError("Unclosed condition parenthesis")
            return node
        if self.index >= len(self.tokens):
            raise RuleError("Missing condition operand")
        token = self.tokens[self.index]
        self.index += 1
        if token not in self.selectors:
            raise RuleError(f"Unknown selector: {token}")
        return ("name", token)

    def evaluate(self, values: dict[str, bool]) -> bool:
        def walk(node: Any) -> bool:
            if node[0] == "name":
                return values[node[1]]
            if node[0] == "not":
                return not walk(node[1])
            if node[0] == "and":
                return walk(node[1]) and walk(node[2])
            return walk(node[1]) or walk(node[2])
        return walk(self.tree)


def _parse_field(key: str, expected: Any) -> tuple[str, str, bool, list]:
    parts = key.split("|")
    field, modifiers = parts[0], parts[1:]
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", field):
        raise RuleError(f"Unsupported field name: {field}")
    allowed = {(), ("contains",), ("startswith",), ("endswith",),
               ("contains", "all"), ("startswith", "all"), ("endswith", "all")}
    if tuple(modifiers) not in allowed:
        raise RuleError(f"Unsupported modifier chain: {key}")
    items = expected if isinstance(expected, list) else [expected]
    if not items or any(type(item) not in (str, int, bool) for item in items):
        raise RuleError(f"Only nonempty scalar strings/integers/booleans or their lists: {key}")
    if "all" in modifiers and not isinstance(expected, list):
        raise RuleError(f"all modifier requires a list: {key}")
    for item in items:
        if isinstance(item, str) and ("*" in item or "?" in item):
            raise RuleError("Wildcard values are outside this fixture evaluator's subset")
        if modifiers and not isinstance(item, str):
            raise RuleError(f"String modifier requires string values: {key}")
    return field, modifiers[0] if modifiers else "equals", "all" in modifiers, items


def validate_rule(rule: Any) -> dict:
    if not isinstance(rule, dict):
        raise RuleError("Rule must be a mapping")
    required = {"title", "id", "status", "description", "author", "date", "logsource",
                "detection", "falsepositives", "level", "tags", "references"}
    if required - rule.keys():
        raise RuleError(f"Missing metadata: {sorted(required - rule.keys())}")
    try:
        parsed_id = uuid.UUID(rule["id"])
        if parsed_id.version != 4:
            raise ValueError("UUID version must be 4")
    except (ValueError, AttributeError, TypeError) as exc:
        raise RuleError("Rule id must be a UUIDv4") from exc
    for field in ("title", "description", "author"):
        if not isinstance(rule[field], str) or not rule[field].strip():
            raise RuleError(f"{field} must be nonempty text")
    if rule["status"] not in {"experimental", "test", "stable", "deprecated", "unsupported"}:
        raise RuleError("Invalid Sigma status")
    if rule["level"] not in {"informational", "low", "medium", "high", "critical"}:
        raise RuleError("Invalid Sigma level")
    for field in ("tags", "references", "falsepositives"):
        if not isinstance(rule[field], list) or not all(isinstance(x, str) for x in rule[field]):
            raise RuleError(f"{field} must be a list of strings")
    logsource = rule["logsource"]
    if not isinstance(logsource, dict) or not logsource or set(logsource) - {"product", "service", "category"}:
        raise RuleError("Only product/service/category logsource keys are supported")
    if not all(isinstance(v, str) and v for v in logsource.values()):
        raise RuleError("Logsource values must be nonempty strings")
    detection = rule["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError("detection.condition is required")
    selectors = set(detection) - {"condition"}
    if not selectors:
        raise RuleError("At least one selector is required")
    for name in selectors:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) or name in {"and", "or", "not"}:
            raise RuleError(f"Invalid selector: {name}")
        selection = detection[name]
        if not isinstance(selection, dict) or not selection:
            raise RuleError("Selectors must be nonempty field maps; keyword/list selectors unsupported")
        for field, expected in selection.items():
            _parse_field(field, expected)
    Condition(detection["condition"], selectors)
    return rule


def load_rule(path: Path) -> dict:
    if path.stat().st_size > 65536:
        raise RuleError("Rule exceeds 64 KiB limit")
    text = path.read_text(encoding="utf-8")
    try:
        if any(isinstance(t, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken)) for t in yaml.scan(text)):
            raise RuleError("YAML aliases and anchors are outside this evaluator's subset")
        rule = yaml.load(text, Loader=UniqueKeyLoader)
    except yaml.YAMLError as exc:
        raise RuleError(f"Invalid YAML: {path.name}") from exc
    return validate_rule(rule)


def load_rules(directory: Path) -> list[tuple[Path, dict]]:
    paths = sorted(directory.rglob("*.yml"))
    if not paths:
        raise RuleError(f"No .yml rules found in {directory}")
    result = [(path, load_rule(path)) for path in paths]
    ids = [rule["id"] for _, rule in result]
    if len(ids) != len(set(ids)):
        raise RuleError("Duplicate rule IDs")
    return result


def _value_match(actual: Any, expected: Any, modifier: str) -> bool:
    if modifier == "equals" and not isinstance(expected, str):
        return type(actual) is type(expected) and actual == expected
    if not isinstance(actual, str) or not isinstance(expected, str):
        return False
    actual, expected = actual.casefold(), expected.casefold()
    if modifier == "contains":
        return expected in actual
    if modifier == "startswith":
        return actual.startswith(expected)
    if modifier == "endswith":
        return actual.endswith(expected)
    return actual == expected


def matches(rule: dict, event: dict) -> bool:
    """Match normalized scalar events; logsource context is mandatory."""
    validate_rule(rule)
    source = event.get("_source", {})
    if not isinstance(source, dict) or any(source.get(k) != v for k, v in rule["logsource"].items()):
        return False
    detection = rule["detection"]
    values: dict[str, bool] = {}
    for name, selection in detection.items():
        if name == "condition":
            continue
        fields = []
        for key, expected in selection.items():
            field, modifier, require_all, items = _parse_field(key, expected)
            if field not in event:
                fields.append(False)
                continue
            results = [_value_match(event[field], item, modifier) for item in items]
            fields.append(all(results) if require_all else any(results))
        values[name] = all(fields)
    return Condition(detection["condition"], set(values)).evaluate(values)
