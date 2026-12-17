"""Ecosystem version grammars, total-order comparators, and equivalence for Exposure Stage 2."""
from __future__ import annotations

import functools
import re
from typing import Any

ECOSYSTEMS: tuple[str, ...] = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET: frozenset[str] = frozenset(ECOSYSTEMS)
MAX_VERSION_LEN = 64

_N = r"(?:0|[1-9][0-9]{0,8})"
_NUM_RE = re.compile(rf"^{_N}$")
_PLAIN_RE = re.compile(rf"^({_N})\.({_N})\.({_N})$")
_WREN_RE = re.compile(
    rf"^({_N})\.({_N})\.({_N})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_HERON_RE = re.compile(
    rf"^(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?$"
)
_CRANE_RE = re.compile(
    rf"^(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$"
)
_CRANE_TEN_DIGITS_RE = re.compile(r"[0-9]{10}")
_CRANE_SPLIT_RE = re.compile(r"([^0-9]*)([0-9]*)")

_HERON_RANK: dict[str | None, int] = {
    "dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    "post": 5,
}
_CRANE_END = ((0,), 0)


def _crane_char_weight(ch: str) -> int:
    """crane non-digit order: `~` < end of run (0) < letters < `.` < `+`."""
    if ch == "~":
        return -1
    if ch == ".":
        return 300
    if ch == "+":
        return 301
    return ord(ch)


def _crane_part_key(text: str) -> tuple[Any, ...]:
    runs = [
        ((*(_crane_char_weight(c) for c in letters), 0), int(digits) if digits else 0)
        for letters, digits in _CRANE_SPLIT_RE.findall(text)
        if letters or digits
    ]
    return (*runs, _CRANE_END)


def _parse_plain(text: str) -> tuple[int, int, int]:
    m = _PLAIN_RE.fullmatch(text)
    if not m:
        raise ValueError(f"invalid plain version: {text!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _parse_wren(text: str) -> tuple[Any, ...]:
    m = _WREN_RE.fullmatch(text)
    if not m:
        raise ValueError(f"invalid wren version: {text!r}")
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre = m.group(4)
    if pre is None:
        return (core, 1, ())
    ids: list[tuple[int, Any]] = []
    for ident in pre.split("."):
        if ident.isdigit():
            if not _NUM_RE.fullmatch(ident):
                raise ValueError(f"invalid wren numeric pre-release identifier: {text!r}")
            # Stage 2 spec: numeric pre-release identifier is NEWER than alphanumeric (1 > 0)
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return (core, 0, tuple(ids))


def _parse_heron(text: str) -> tuple[Any, ...]:
    m = _HERON_RE.fullmatch(text)
    if not m:
        raise ValueError(f"invalid heron version: {text!r}")
    epoch_s, release_s, pre_k, pre_n, other_k, other_n = m.groups()
    nums = [int(p) for p in release_s.split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    if pre_k is not None:
        kind, n_s = pre_k, pre_n
    else:
        kind, n_s = other_k, other_n
    return (
        int(epoch_s) if epoch_s is not None else 0,
        tuple(nums),
        _HERON_RANK[kind],
        int(n_s) if n_s is not None else 0,
    )


def _parse_crane(text: str) -> tuple[Any, ...]:
    m = _CRANE_RE.fullmatch(text)
    if not m or _CRANE_TEN_DIGITS_RE.search(text):
        raise ValueError(f"invalid crane version: {text!r}")
    epoch_s, upstream, revision = m.groups()
    return (
        int(epoch_s) if epoch_s is not None else 0,
        _crane_part_key(upstream),
        _crane_part_key(revision if revision is not None else "0"),
    )


_PARSERS = {
    "plain": _parse_plain,
    "wren": _parse_wren,
    "heron": _parse_heron,
    "crane": _parse_crane,
}


@functools.lru_cache(maxsize=None)
def version_order(ecosystem: str, text: str) -> tuple[Any, ...]:
    """Return a total-order comparison key for `text` in `ecosystem`, or raise ValueError."""
    if ecosystem not in _PARSERS:
        raise ValueError(f"unknown ecosystem: {ecosystem!r}")
    if type(text) is not str or not text or len(text) > MAX_VERSION_LEN or not text.isascii():
        raise ValueError(f"invalid {ecosystem} version: {text!r}")
    if "\n" in text or "\r" in text:
        raise ValueError(f"invalid {ecosystem} version: {text!r}")
    return _PARSERS[ecosystem](text)


def same_version(ecosystem: str, a: str, b: str) -> bool:
    return version_order(ecosystem, a) == version_order(ecosystem, b)


def compile_ranges(
    ecosystem: str, ranges: list[dict[str, str | None]]
) -> tuple[tuple[tuple[Any, ...] | None, tuple[Any, ...] | None], ...]:
    return tuple(
        (
            version_order(ecosystem, r["introduced"]) if r["introduced"] is not None else None,
            version_order(ecosystem, r["fixed"]) if r["fixed"] is not None else None,
        )
        for r in ranges
    )


def version_in_ranges(
    ver_key: tuple[Any, ...],
    compiled_ranges: tuple[tuple[tuple[Any, ...] | None, tuple[Any, ...] | None], ...],
) -> bool:
    for intro, fixed in compiled_ranges:
        if (intro is None or ver_key >= intro) and (fixed is None or ver_key < fixed):
            return True
    return False
