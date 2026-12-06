"""Public smoke tests for the cpio newc reader."""

from __future__ import annotations

import pytest

from cpioarc import (
    STAGES,
    entry_name,
    field_value,
    group_key,
    parse_fields,
    profile,
    run_archive,
)


def block(
    name="a.bin",
    kind="file",
    data="",
    ino=1,
    nlink=1,
    mtime=100,
    devmajor=0,
    devminor=0,
    fmt="newc",
    magic=None,
    namesize=None,
    pad=None,
    check=None,
    mode=None,
):
    if mode is None:
        mode = {"file": 0o100644, "dir": 0o040755, "symlink": 0o120777}[kind]
    size = len(data)
    if namesize is None:
        namesize = len(name) + 1
    if pad is None:
        pad = (4 - ((110 + len(name) + 1) % 4)) % 4
    if check is None:
        if fmt == "crc" and data:
            check = "%08x" % (sum(ord(char) for char in data) & 0xFFFFFFFF)
        else:
            check = "00000000"
    return {
        "magic": magic if magic is not None else ("070701" if fmt == "newc" else "070702"),
        "ino": ino,
        "mode": mode,
        "nlink": nlink,
        "mtime": mtime,
        "size": size,
        "devmajor": devmajor,
        "devminor": devminor,
        "check": check,
        "name": name,
        "namesize": namesize,
        "pad": pad,
        "data": data,
    }


def trailer(fmt="newc", magic=None):
    return block(name="TRAILER!!!", data="", fmt=fmt, magic=magic)


def document(blocks, fmt="newc"):
    return {"format": fmt, "blocks": blocks}


def test_profile_and_magic_pairing():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["formats"] == ["crc", "newc"]
    assert prof["max_entry"] == 1 << 19
    assert run_archive(document([block(data="hi"), trailer()]))["state"] == "accepted"
    wrong = document([block(magic="070702"), trailer(magic="070702")], fmt="newc")
    assert run_archive(wrong)["stage"] == "magic"
    crc = document([block(data="hi"), trailer()], fmt="crc")
    assert run_archive(crc)["stage"] == "magic"
    with pytest.raises(ValueError):
        run_archive(document([block(data="hi")], fmt="loose"))


def test_mode_kind_and_field_widths():
    assert parse_fields(block(data="x"))["kind"] == "file"
    assert parse_fields(block(name="sub/", kind="dir"))["kind"] == "dir"
    with pytest.raises(ValueError):
        parse_fields(block(mode=0o010644))
    with pytest.raises(ValueError):
        field_value("0000000")
    assert field_value("0000000a") == 10


def test_directory_entries_need_trailing_slash():
    good = document([block(name="sub/", kind="dir"), trailer()])
    out = run_archive(good)
    assert out["state"] == "accepted" and out["entries"][0]["name"] == "sub"
    bad = document([block(name="sub", kind="dir"), trailer()])
    assert run_archive(bad)["stage"] == "name"


def test_hardlink_group_identity_uses_device():
    first = block(name="a.bin", data="payload", ino=7, nlink=2, devmajor=1, devminor=2)
    second = block(name="b.bin", data="", ino=7, nlink=2, devmajor=1, devminor=3)
    assert group_key(first) != group_key(second)
    assert run_archive(document([first, second, trailer()]))["stage"] == "hardlink"


def test_trailer_is_required_last():
    assert run_archive(document([block(data="hi"), trailer()]))["state"] == "accepted"
    missing = run_archive(document([block(data="hi")]))
    assert missing["state"] == "rejected" and missing["stage"] == "plan"
    early = document([trailer(), block(name="late.bin", data="hi")])
    assert run_archive(early)["stage"] == "plan"