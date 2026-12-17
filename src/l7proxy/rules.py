"""Rule engine for L7Proxy."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Rule:
    action: str  # allow or deny
    path: str | None = None
    path_regex: str | None = None
    method: str | None = None
    header: str | None = None
    header_contains: str | None = None
    src_ip: str | None = None
    rate_limit: int | None = None
    name: str = ""

    def matches(self, request: dict) -> bool:
        if self.method and request.get("method", "").upper() != self.method.upper():
            return False
        path = request.get("path", "")
        if self.path and not fnmatch.fnmatch(path, self.path):
            return False
        if self.path_regex and not re.search(self.path_regex, path):
            return False
        if self.header:
            if self.header not in request.get("headers", {}):
                return False
        if self.header_contains:
            key, _, val = self.header_contains.partition(":")
            actual = request.get("headers", {}).get(key.strip(), "")
            if val.strip().lower() not in actual.lower():
                return False
        if self.src_ip:
            try:
                ip = ipaddress.ip_address(request.get("src_ip", "0.0.0.0"))
                net = ipaddress.ip_network(self.src_ip, strict=False)
                if ip not in net:
                    return False
            except ValueError:
                return False
        return True


class RuleSet:
    def __init__(self, rules: list[Rule] | None = None):
        self.rules = rules or []

    def evaluate(self, request: dict) -> str:
        for rule in self.rules:
            if rule.matches(request):
                return rule.action
        return "allow"

    @classmethod
    def from_file(cls, path: str) -> "RuleSet":
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        rules = [Rule(**r) for r in data.get("rules", data if isinstance(data, list) else [])]
        return cls(rules)

    def to_dict(self) -> dict:
        return {"rules": [r.__dict__ for r in self.rules]}