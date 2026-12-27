#!/usr/bin/env python3
"""Verify the record of Seawall with the Python standard library only.

Usage: scripts/verify_chain.py [--anchor FILE] RECORD_DIR

RECORD_DIR holds the files evidence-000001.jsonl, evidence-000002.jsonl and so on. The script
checks every line and the chain of fingerprints across the files. Each line is checked under its
own version, v 1 to 5, and no line has a lower v than the line before it. With --anchor, it also
compares the last fingerprint with the one in FILE, which the operator stored off the machine.

The format, the output and the exit codes are in docs/evidence-schema.md.

Exit codes: 0 when the chain is whole and the anchor, when given, matches. 1 for a broken chain,
a malformed line or an anchor mismatch. 2 for a usage error, a missing directory, an unreadable
file or a malformed anchor file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path

ZERO = "0" * 64
KEYS = (
    "v",
    "installation",
    "seq",
    "time",
    "corr",
    "kind",
    "component",
    "target",
    "action",
    "inputs",
    "outputs",
    "state",
    "prev",
)
MIN_VERSION = 1
VERSION = 5
# Per version, the kinds and the states that each kind allows. None stands for a null state.
_STATES_V1 = {
    "check": {"finding", "clean", "not_checked", "check_failed"},
    "intent": {None},
    "outcome": {"applied", "reversed", "failed", "unknown"},
    "refusal": {None},
    "approval": {None},
    "placed": {None},
    "removed": {None},
    "control": {None},
}
_STATES_V2 = {
    **_STATES_V1,
    "outcome": _STATES_V1["outcome"] | {"not_started", "watch_passed", "watch_failed"},
    "run": {None},
    "read": {None},
    "exception": {None},
    "data_import": {None},
}
_STATES_V3 = {
    **_STATES_V2,
    "outcome": _STATES_V2["outcome"] | {"completed", "stopped"},
    "proof": {None, "proved", "not_proved"},
    "discovery": {None},
}
_STATES_V4 = {
    **_STATES_V3,
    "model_call": {"answered", "failed", "refused"},
    "draft": {None},
    "withdrawal": {None},
    "evaluation": {None},
}
_STATES_V5 = {
    **_STATES_V4,
    "decline": {None},
}
STATES = {1: _STATES_V1, 2: _STATES_V2, 3: _STATES_V3, 4: _STATES_V4, 5: _STATES_V5}
# Every kind and every state of any version.
ALL_KINDS = set().union(*STATES.values())
ALL_STATES = set().union(*(s for table in STATES.values() for s in table.values())) - {None}
FILE_NAME = re.compile(r"\Aevidence-([0-9]+)\.jsonl\Z")
FINGERPRINT = re.compile(r"\A[0-9a-f]{64}\Z")
SURROGATE = re.compile("[\ud800-\udfff]")
U64_MAX = 2**64 - 1
# serde_json, which the crate reads lines with, refuses a line whose arrays and objects nest 128
# deep or more, the line's own object included.
MAX_DEPTH = 127


class Malformed(Exception):
    """A file or a line that is not in the record's format, or a broken chain."""


class Fatal(Exception):
    """A problem that is not the record's content: exit code 2."""


def file_name(n: int) -> str:
    return "evidence-%06d.jsonl" % n


def record_files(directory: Path) -> list[Path]:
    """The record files in order from number 1. A gap in the numbers is malformed."""
    if not directory.is_dir():
        raise Fatal("%s: not a directory" % directory)
    try:
        names = [p.name for p in directory.iterdir()]
    except OSError as e:
        raise Fatal("%s: %s" % (directory, e)) from e
    numbers = []
    for name in names:
        m = FILE_NAME.match(name)
        # Only the canonical spelling counts, so each number has one name.
        if m and file_name(int(m.group(1))) == name:
            numbers.append(int(m.group(1)))
    numbers.sort()
    files = []
    for i, n in enumerate(numbers):
        if n != i + 1:
            raise Malformed(
                "%s:0: missing file before %s" % (directory / file_name(i + 1), file_name(n))
            )
        files.append(directory / file_name(n))
    return files


def _pairs(pairs: list) -> dict:
    """object_pairs_hook: refuses a duplicate key."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key %s" % json.dumps(key))
        obj[key] = value
    return obj


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number %s is out of range" % text)
    return value


def _int(text: str) -> int:
    # serde_json reads an integer outside the 64-bit range as a float, and refuses an infinite one.
    if not math.isfinite(float(text)):
        raise ValueError("number %s is out of range" % text)
    return int(text)


def _check_depth(text: str) -> None:
    """Refuses arrays and objects nested deeper than MAX_DEPTH, without recursion."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise ValueError("arrays and objects nest deeper than %d" % MAX_DEPTH)
        elif ch in "]}":
            depth -= 1


def _constant(name: str) -> None:
    raise ValueError("%s is not JSON" % name)


def _has_surrogate(value: object) -> bool:
    if isinstance(value, str):
        return SURROGATE.search(value) is not None
    if isinstance(value, list):
        return any(_has_surrogate(v) for v in value)
    if isinstance(value, dict):
        return any(_has_surrogate(k) or _has_surrogate(v) for k, v in value.items())
    return False


def _uint(obj: dict, key: str) -> int:
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= U64_MAX:
        raise ValueError("%s is not an unsigned integer" % key)
    return value


def _string(obj: dict, key: str) -> str:
    if not isinstance(obj[key], str):
        raise ValueError("%s is not a string" % key)
    return obj[key]


def _opt_string(obj: dict, key: str) -> None:
    if obj[key] is not None and not isinstance(obj[key], str):
        raise ValueError("%s is not a string or null" % key)


def check_line(text: str) -> tuple[int, int, str]:
    """Checks one line without its line feed under its own version. Returns its v, seq and prev,
    or raises ValueError."""
    _check_depth(text)
    obj = json.loads(
        text,
        object_pairs_hook=_pairs,
        parse_float=_float,
        parse_int=_int,
        parse_constant=_constant,
    )
    if not isinstance(obj, dict):
        raise ValueError("not a JSON object")
    if tuple(obj.keys()) != KEYS:
        raise ValueError("the keys are not exactly %s in that order" % ",".join(KEYS))
    if _has_surrogate(obj):
        raise ValueError("a string holds a surrogate code point")
    v = _uint(obj, "v")
    if not MIN_VERSION <= v <= VERSION:
        raise ValueError("v is %d, not from %d to %d" % (v, MIN_VERSION, VERSION))
    seq = _uint(obj, "seq")
    _string(obj, "installation")
    _string(obj, "time")
    for key in ("corr", "component", "target", "action"):
        _opt_string(obj, key)
    kind = _string(obj, "kind")
    if kind not in ALL_KINDS:
        raise ValueError("unknown kind %s" % kind)
    state = obj["state"]
    if state is not None and not isinstance(state, str):
        raise ValueError("state is not a string or null")
    if state is not None and state not in ALL_STATES:
        raise ValueError("unknown state %s" % state)
    table = STATES[v]
    if kind not in table:
        raise ValueError("kind %s does not exist in version %d" % (kind, v))
    if state not in table[kind]:
        raise ValueError(
            "kind %s does not allow state %s in version %d"
            % (kind, "null" if state is None else state, v)
        )
    prev = _string(obj, "prev")
    if not FINGERPRINT.match(prev):
        raise ValueError("prev is not 64 lower-case hexadecimal characters")
    return v, seq, prev


def verify(directory: Path) -> str:
    """Checks the whole record and returns the last fingerprint, or raises Malformed or Fatal."""
    files = record_files(directory)
    last_seq = 0
    last_fp = ZERO
    last_v = MIN_VERSION
    for i, path in enumerate(files):
        try:
            handle = path.open("rb")
        except OSError as e:
            raise Fatal("%s: %s" % (path, e)) from e
        with handle:
            line_no = 0
            try:
                for raw in handle:
                    line_no += 1
                    where = "%s:%d" % (path, line_no)
                    if not raw.endswith(b"\n"):
                        raise Malformed("%s: no line feed at the end" % where)
                    body = raw[:-1]
                    try:
                        text = body.decode("utf-8")
                        v, seq, prev = check_line(text)
                    except (ValueError, RecursionError) as e:
                        raise Malformed("%s: %s" % (where, e)) from e
                    if v < last_v:
                        raise Malformed(
                            "%s: v is %d, lower than v %d of the previous line" % (where, v, last_v)
                        )
                    if seq != last_seq + 1:
                        raise Malformed("%s: seq %d does not follow seq %d" % (where, seq, last_seq))
                    if prev != last_fp:
                        raise Malformed(
                            "%s: prev %s is not the fingerprint %s of the previous line"
                            % (where, prev, last_fp)
                        )
                    last_seq = seq
                    last_v = v
                    last_fp = hashlib.sha256(body).hexdigest()
            except OSError as e:
                raise Fatal("%s: %s" % (path, e)) from e
            if line_no == 0 and i + 1 < len(files):
                raise Malformed("%s:0: empty file before the last file" % path)
    return last_fp


def read_anchor(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise Fatal("%s: %s" % (path, e)) from e
    anchor = text.strip()
    if not FINGERPRINT.match(anchor):
        raise Fatal("%s: not 64 lower-case hexadecimal characters" % path)
    return anchor


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_chain",
        description="Verify the record of Seawall. See docs/evidence-schema.md.",
    )
    parser.add_argument("--anchor", type=Path, help="file that holds the stored fingerprint")
    parser.add_argument("record", type=Path, help="the record directory")
    args = parser.parse_args(argv)
    try:
        anchor = read_anchor(args.anchor) if args.anchor is not None else None
        last = verify(args.record)
    except Malformed as e:
        print("verify_chain: FAIL %s" % e)
        return 1
    except Fatal as e:
        print("verify_chain: ERROR %s" % e, file=sys.stderr)
        return 2
    if anchor is None:
        print("verify_chain: OK %s" % last)
        return 0
    if anchor != last:
        print("verify_chain: ANCHOR MISMATCH last %s anchor %s" % (last, anchor))
        return 1
    print("verify_chain: OK %s anchor matches" % last)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
