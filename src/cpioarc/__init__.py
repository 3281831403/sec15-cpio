"""cpio newc/crc archive reader with hard link groups."""

from .newc import (
    STAGES,
    entry_name,
    field_value,
    group_content,
    group_key,
    parse_fields,
    parse_magic,
    profile,
    run_archive,
)

__all__ = [
    "STAGES",
    "entry_name",
    "field_value",
    "group_content",
    "group_key",
    "parse_fields",
    "parse_magic",
    "profile",
    "run_archive",
]