"""cpio newc/crc archive validation with hard link groups."""

from __future__ import annotations

import hashlib

ERROR = "invalid cpio archive"
STAGES = ("magic", "fields", "name", "data", "hardlink", "plan")
FORMATS = {"newc": "070701", "crc": "070702"}
MAGICS = ("070701", "070702")
MAX_NAME = 255
MAX_ENTRY = 1 << 19
MAX_TOTAL = 1 << 20
MAX_COUNT = (1 << 32) - 1
TRAILER = "TRAILER!!!"
KIND_BITS = {0o100000: "file", 0o040000: "dir", 0o120000: "symlink"}
HEX = frozenset("0123456789abcdef")


def _uint(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= high:
        raise ValueError(ERROR)
    return value


def field_value(text):
    """Decode one mandatory eight digit hexadecimal header field."""
    if not isinstance(text, str) or len(text) != 8:
        raise ValueError(ERROR)
    if any(char not in HEX for char in text):
        raise ValueError(ERROR)
    return int(text, 16)


def profile(policy="strict"):
    """Expose the vocabulary, the stage list and the budgets."""
    if policy not in ("strict", "tolerant"):
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "formats": sorted(FORMATS),
        "magics": list(MAGICS),
        "stages": list(STAGES),
        "max_entry": MAX_ENTRY,
        "max_total": MAX_TOTAL,
    }


def parse_magic(block, fmt):
    """Check that one header carries the magic of the declared format."""
    if fmt not in FORMATS:
        raise ValueError(ERROR)
    if not isinstance(block, dict):
        raise ValueError(ERROR)
    magic = block.get("magic")
    if magic not in MAGICS or magic != FORMATS[fmt]:
        raise ValueError(ERROR)
    return magic


def _kind(mode):
    bits = mode & 0o170000
    kind = KIND_BITS.get(bits)
    if kind is None:
        raise ValueError(ERROR)
    return kind


def parse_fields(block):
    """Validate the numeric header fields and derive the entry kind."""
    if not isinstance(block, dict):
        raise ValueError(ERROR)
    expected = {
        "magic",
        "ino",
        "mode",
        "nlink",
        "mtime",
        "size",
        "devmajor",
        "devminor",
        "check",
        "name",
        "namesize",
        "pad",
        "data",
    }
    if set(block) != expected:
        raise ValueError(ERROR)
    mode = _uint(block["mode"], 0, MAX_COUNT)
    kind = _kind(mode)
    return {
        "magic": block["magic"],
        "ino": _uint(block["ino"], 0, MAX_COUNT),
        "mode": mode,
        "nlink": _uint(block["nlink"], 1, MAX_COUNT),
        "mtime": _uint(block["mtime"], 0, MAX_COUNT),
        "size": _uint(block["size"], 0, MAX_ENTRY),
        "devmajor": _uint(block["devmajor"], 0, MAX_COUNT),
        "devminor": _uint(block["devminor"], 0, MAX_COUNT),
        "check": block["check"],
        "name": block["name"],
        "namesize": block["namesize"],
        "pad": block["pad"],
        "data": block["data"],
        "kind": kind,
    }


def entry_name(block):
    """Validate the NUL terminated path and the four byte name padding."""
    name = _text(block["name"], 1, MAX_NAME)
    if block["namesize"] != len(name) + 1:
        raise ValueError(ERROR)
    if block["pad"] != (4 - ((110 + len(name) + 1) % 4)) % 4:
        raise ValueError(ERROR)
    if name == TRAILER:
        return TRAILER
    kind = block.get("kind") or _kind(block["mode"])
    if kind == "dir":
        if not name.endswith("/"):
            raise ValueError(ERROR)
        name = name[:-1]
    if name.startswith("/") or name.endswith("/") or "//" in name:
        raise ValueError(ERROR)
    for part in name.split("/"):
        if part in ("", ".", ".."):
            raise ValueError(ERROR)
    return name


def group_key(block):
    """Identity of one hard link group inside the archive."""
    return (block["devmajor"], block["devminor"], block["ino"])


def group_content(members):
    """The member whose payload defines the group content."""
    return max(members, key=lambda item: item["mtime"])


def _digest(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "entries": [],
        "total": 0,
        "digest": "",
        "policy": policy,
    }


def run_archive(document, policy="strict"):
    """Walk magic, fields, name, data, hardlink and plan in order."""
    if policy not in ("strict", "tolerant"):
        raise ValueError(ERROR)
    if not isinstance(document, dict) or set(document) != {"format", "blocks"}:
        raise ValueError(ERROR)
    fmt = document["format"]
    if fmt not in FORMATS:
        raise ValueError(ERROR)
    blocks = document["blocks"]
    if not isinstance(blocks, list) or not blocks:
        raise ValueError(ERROR)
    try:
        for block in blocks:
            parse_magic(block, fmt)
    except (ValueError, TypeError, KeyError):
        return _reject("magic", "magic_value", policy)
    try:
        parsed = [parse_fields(block) for block in blocks]
    except (ValueError, TypeError, KeyError):
        return _reject("fields", "field_value", policy)
    try:
        names = [entry_name(block) for block in parsed]
        for block, name in zip(parsed, names):
            if block["kind"] == "dir" and block["size"] != 0:
                raise ValueError(ERROR)
            if block["kind"] == "symlink" and block["size"] != len(block["data"]):
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("name", "name_shape", policy)
    try:
        for block in parsed:
            data = block["data"]
            if not isinstance(data, str) or not data.isascii():
                raise ValueError(ERROR)
            if len(data) != block["size"]:
                raise ValueError(ERROR)
            if block["kind"] == "dir" and data:
                raise ValueError(ERROR)
            if block["kind"] == "symlink":
                target = _text(data, 1, MAX_NAME)
                if target.startswith("/"):
                    raise ValueError(ERROR)
                if ".." in target.split("/"):
                    raise ValueError(ERROR)
            if fmt == "crc":
                expected = "%08x" % (sum(ord(char) for char in data) & 0xFFFFFFFF)
            else:
                expected = "00000000"
            if block["check"] != expected:
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("data", "data_payload", policy)
    groups = {}
    try:
        for block in parsed:
            if block["nlink"] > 1:
                groups.setdefault(group_key(block), []).append(block)
        for key, members in groups.items():
            for member in members:
                if member["nlink"] != len(members):
                    raise ValueError(ERROR)
            content = group_content(members)
            for member in members:
                if member is not content and member["size"] != 0:
                    raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("hardlink", "hardlink_group", policy)
    entries = []
    try:
        if names[-1] != TRAILER or parsed[-1]["size"] != 0:
            raise ValueError(ERROR)
        if TRAILER in names[:-1]:
            raise ValueError(ERROR)
        seen = {}
        for block, name in zip(parsed, names):
            if name == TRAILER:
                continue
            if name in seen:
                if policy == "strict":
                    raise ValueError(ERROR)
                continue
            seen[name] = block
            if block["nlink"] > 1:
                content = group_content(groups[group_key(block)])
                digest = _digest(content["data"])
            else:
                digest = _digest(block["data"])
            entries.append(
                {
                    "name": name,
                    "kind": block["kind"],
                    "size": block["size"],
                    "digest": digest,
                }
            )
        total = sum(item["size"] for item in entries)
        if total > MAX_TOTAL:
            raise ValueError(ERROR)
        material = "|".join("%s:%s:%s" % (item["name"], item["kind"], item["digest"]) for item in entries)
        report = hashlib.sha256(material.encode("ascii")).hexdigest()
    except (ValueError, TypeError, KeyError):
        return _reject("plan", "plan_conflict", policy)
    return {
        "state": "accepted",
        "stage": "plan",
        "reason": "",
        "stages": list(STAGES),
        "entries": entries,
        "total": total,
        "digest": report,
        "policy": policy,
        "format": fmt,
    }
