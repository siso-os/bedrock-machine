"""`agency.json`: the few lines in which one client differs from another. The JSON Schema below is also the validator."""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import re
from typing import Any, Dict, Optional

from ..release_receiver import ed25519
from ..release_receiver.errors import Refused
from ..release_receiver.fetch import check_url
from ..release_receiver.trust import strict_json

Json = Dict[str, Any]
RELEASE = r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-(?:alpha|beta|rc)\.[0-9]{1,3})?"
CHANNEL = r"[a-z][a-z0-9-]{0,31}"
PACK = r"[a-z][a-z0-9-]{1,31}"
RINGS = (0, 1, 2, 3)  # our own machines, trials, one in ten, everybody
MAX_BYTES = 16 * 1024
_FOLDER = {"type": "string", "pattern": r"^(?!.*(?:^|/)\.{1,2}(?:/|$))[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+){0,7}$", "maxLength": 200}
SCHEMA: Json = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "agency.json",
    "description": "How one client takes the one signed Agency OS release. Hold no name, address or secret here.",
    "type": "object",
    "additionalProperties": False,
    "required": ["version", "ring", "release_url", "public_key"],
    "properties": {
        "schema": {"const": "siso.agency/1", "default": "siso.agency/1"},
        "version": {"type": "string", "pattern": f"^(?:latest|{RELEASE})$",
                    "description": "`latest` follows the ring. An exact version stays on that one."},
        "ring": {"type": "integer", "minimum": RINGS[0], "maximum": RINGS[-1],
                 "description": "0 our own machines, 1 trials, 2 one client in ten, 3 everybody."},
        "channel": {"type": "string", "pattern": f"^{CHANNEL}$", "default": "stable"},
        "packs": {"type": "array", "items": {"type": "string", "pattern": f"^{PACK}$"}, "uniqueItems": True, "maxItems": 64, "default": []},
        "own_dir": {**_FOLDER, "default": "own", "description": "The client's own code, beside this file. An upgrade never writes to it."},
        "brand_dir": {**_FOLDER, "default": "brand"},
        "release_url": {"type": "string", "pattern": r"^https://[^\s?#@]+$", "maxLength": 500},
        "public_key": {"type": "string", "pattern": "^ed25519:[A-Za-z0-9+/]{43}=$"},
    },
}
_TYPES = {"string": str, "integer": int, "array": list}


def fits(value: Any, rule: Json) -> bool:
    """The part of JSON Schema that `SCHEMA` uses. `type(...) is`, because True is an int to Python."""
    if "const" in rule:
        return type(value) is type(rule["const"]) and value == rule["const"]
    if type(value) is not _TYPES[rule["type"]]:
        return False
    if isinstance(value, str):
        return len(value) <= rule.get("maxLength", 64) and bool(re.fullmatch(rule["pattern"], value))
    if isinstance(value, int):
        return bool(rule["minimum"] <= value <= rule["maximum"])
    return len(value) <= rule["maxItems"] and all(fits(item, rule["items"]) for item in value) and len(set(value)) == len(value)


def validate(data: Json) -> Json:
    """The settings with every default filled in, or a refusal that names the field."""
    rules = SCHEMA["properties"]
    missing, unknown = set(SCHEMA["required"]) - set(data), set(data) - set(rules)
    if missing or unknown:
        raise Refused("agency_json_invalid", missing=sorted(missing), unknown=sorted(unknown))
    for name, value in data.items():
        if not fits(value, rules[name]):
            raise Refused("agency_json_invalid", field=name)
    settings = {name: copy.copy(rule["default"]) for name, rule in rules.items() if "default" in rule}
    settings.update(data)
    try:
        ed25519.parse_public_key(settings["public_key"])
    except ValueError:
        raise Refused("agency_json_invalid", field="public_key") from None
    check_url(settings["release_url"], production=True)
    return settings


def load(path: Path) -> Json:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise Refused("agency_json_unreadable", why=type(error).__name__) from None
    try:
        if len(raw) > MAX_BYTES:
            raise ValueError("too large")
        data = strict_json(raw)
    except (ValueError, RecursionError):
        raise Refused("agency_json_unreadable", why="not one small JSON object") from None
    return validate(data)


def key_id(public_key: str) -> str:
    """The name a release must give this key. It comes from the key, so nobody has to agree on names."""
    return "agency-" + hashlib.sha256(ed25519.parse_public_key(public_key)).hexdigest()[:16]


def pinned_version(settings: Json) -> Optional[str]:
    return None if settings["version"] == "latest" else settings["version"]
