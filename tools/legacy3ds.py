#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the inputs or inspect the local output of an Emerald Legacy 3DS build."""

import argparse
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
from typing import NamedTuple

BASE_SHA1 = "f3ae088181bf583e55daf962a92bb46f4f1d07b7"
LEGACY_SHA1 = "cbd71af65ee3dcd53280a6a12014bfb11e8f626a"
PORT_COMMIT = "95b49135dfba3e3a14247766310ec08612a31bdf"
LEGACY_COMMIT = "b16b0a9cff776e81246e3972fef6eab5cf4e710d"
CHUNK = 1024 * 1024
SMDH_SLOTS = 16
SMDH_TEXT_START = 8
SMDH_SLOT_BYTES = 0x200
SMDH_SHORT_BYTES = 0x80
SMDH_LONG_BYTES = 0x100


class CheckFailed(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise CheckFailed(message)


def read_at(file, offset, count):
    file.seek(offset)
    buf = file.read(count)
    need(len(buf) == count, "truncated file")
    return buf


def digest_range(file, start, nbytes, hash_name="sha256"):
    # SHA-1 identifies known upstream ROM inputs, not a security signature.
    digest = hashlib.new(hash_name, usedforsecurity=(hash_name != "sha1"))
    file.seek(start)
    while nbytes:
        chunk = file.read(min(nbytes, CHUNK))
        need(chunk, "file changed or ended while hashing")
        digest.update(chunk)
        nbytes -= len(chunk)
    return digest.hexdigest()


def measure(file):
    info = os.fstat(file.fileno())
    need(stat.S_ISREG(info.st_mode), "expected a regular file")
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def check_hash(label, expected, actual):
    need(actual == expected, f"{label} does not match the expected revision")


def check_parts(file, file_size, payload_end, smdh_at, smdh_bytes, romfs_at):
    if smdh_at or smdh_bytes:
        need(smdh_at >= payload_end and smdh_bytes == 0x36C0
             and smdh_at + smdh_bytes <= file_size, "SMDH range is invalid")
        need(read_at(file, smdh_at, 4) == b"SMDH", "SMDH magic is missing")
        payload_end = smdh_at + smdh_bytes
    if romfs_at:
        need(payload_end <= romfs_at and romfs_at + 40 <= file_size,
             "RomFS range is truncated or overlaps")
        # devkitPro's 3dsxtool embeds a raw level-3 RomFS, not a full IVFC container.
        fields = struct.unpack("<10I", read_at(file, romfs_at, 40))
        header_size, data_at = fields[0], fields[-1]
        limit = file_size - romfs_at
        need(header_size == 40 and header_size <= data_at <= limit,
             "unsupported or invalid raw RomFS header")
        sections = tuple(zip(fields[1:9:2], fields[2:9:2]))
        cursor = header_size
        for offset, length in sections:
            need(cursor <= offset and offset + length <= data_at, "RomFS table range is invalid")
            cursor = offset + length


class Layout(NamedTuple):
    header_size: int
    program_end: int
    smdh_at: int
    smdh_bytes: int
    romfs_at: int
    code: int
    rodata: int
    data: int
    bss: int


def read_layout(file, size):
    kind, hsize, rsize, version, flags, code, rodata, data, bss = struct.unpack(
        "<4sHH6I", read_at(file, 0, 32)
    )
    need(kind == b"3DSX", "not a 3DSX file")
    need(hsize in (32, 44) and rsize == 8 and version == flags == 0,
         "unsupported 3DSX header or relocation format")
    need(code > 0 and bss <= data, "invalid 3DSX segment sizes")
    # Three relocation headers, each with absolute and relative entry counts.
    entry_counts = struct.unpack("<6I", read_at(file, hsize, 3 * rsize))
    main_end = hsize + 3 * rsize + code + rodata + data - bss + 4 * sum(entry_counts)
    need(main_end <= size, "truncated code, data or relocation tables")
    smdh_at, smdh_bytes, romfs_at = (
        struct.unpack("<3I", read_at(file, 32, 12)) if hsize == 44 else (0, 0, 0)
    )
    check_parts(file, size, main_end, smdh_at, smdh_bytes, romfs_at)
    return Layout(hsize, main_end, smdh_at, smdh_bytes, romfs_at, code, rodata, data, bss)


def inspect(path, *, require_smdh=False, require_romfs=False):
    with path.open("rb", buffering=0) as file:
        before = measure(file)
        size = before[2]
        hsize, main_end, smdh_at, smdh_bytes, romfs_at, code, rodata, data, bss = read_layout(file, size)
        need(not require_smdh or smdh_at != 0, "embedded SMDH is required")
        need(not require_romfs or romfs_at != 0, "embedded RomFS is required")
        parts = {
            "program": {"bytes": main_end - hsize,
                        "sha256": digest_range(file, hsize, main_end - hsize),
                        "code_bytes": code, "rodata_bytes": rodata,
                        "data_bytes": data, "bss_bytes": bss},
            "smdh": {"bytes": smdh_bytes, "sha256": digest_range(file, smdh_at, smdh_bytes)}
            if smdh_at else None,
            "romfs": {"bytes": size - romfs_at,
                      "sha256": digest_range(file, romfs_at, size - romfs_at)}
            if romfs_at else None,
        }
        result = {"size": size, "sha256": digest_range(file, 0, size), "parts": parts}
        need(measure(file) == before, "file changed during inspection")
    return result


def padded_utf16(text, width, name):
    need("\0" not in text, f"{name} cannot contain NUL")
    try:
        encoded = text.encode("utf-16le")
    except UnicodeError:
        raise CheckFailed(f"{name} is not valid UTF-16 text") from None
    need(len(encoded) <= width - 2, f"{name} does not fit with a UTF-16 terminator")
    return encoded.ljust(width, b"\0")


def same_range(left, right, start, stop):
    left.seek(start)
    right.seek(start)
    for offset in range(start, stop, CHUNK):
        size = min(stop - offset, CHUNK)
        a, b = left.read(size), right.read(size)
        need(len(a) == len(b) == size, "file changed or ended during comparison")
        if a != b:
            return False
    return True


def open_nonblocking(path, flags):
    # Reject named pipes at fstat instead of waiting for a writer to open them.
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0))


def check_title_change(left, right, *, short, long=None, slots=None):
    if slots is None:
        slots = range(SMDH_SLOTS)
    slots = sorted(set(slots))
    need(slots and 0 <= slots[0] and slots[-1] < SMDH_SLOTS, "SMDH slots must be between 0 and 15")
    need(short != "", "short title cannot be empty")
    fields = [("short title", 0, padded_utf16(short, SMDH_SHORT_BYTES, "short title"))]
    if long is not None:
        fields.append(("long description", SMDH_SHORT_BYTES,
                       padded_utf16(long, SMDH_LONG_BYTES, "long description")))

    with open(left, "rb", buffering=0, opener=open_nonblocking) as old, \
            open(right, "rb", buffering=0, opener=open_nonblocking) as new:
        before, after = measure(old), measure(new)
        size = before[2]
        need(size == after[2], "3DSX file sizes differ")
        layout = read_layout(old, size)
        other = read_layout(new, size)
        need(layout.smdh_at and other.smdh_at, "both 3DSX files need an embedded SMDH")
        need(layout == other, "3DSX layouts differ")
        start, end = layout.smdh_at, layout.smdh_at + layout.smdh_bytes
        old_data = read_at(old, start, layout.smdh_bytes)
        new_data = read_at(new, start, layout.smdh_bytes)
        need(old_data[4:6] == new_data[4:6] == b"\0\0", "unsupported SMDH version")

        expected = bytearray(old_data)
        changed_slots = []
        for slot in slots:
            base = SMDH_TEXT_START + slot * SMDH_SLOT_BYTES
            for name, offset, data in fields:
                region = slice(base + offset, base + offset + len(data))
                need(new_data[region] == data, f"SMDH slot {slot}: {name} does not match")
                expected[region] = data
            if expected[base:base + SMDH_SLOT_BYTES] != old_data[base:base + SMDH_SLOT_BYTES]:
                changed_slots.append(slot)

        need(new_data == expected, "protected SMDH bytes changed")
        need(same_range(old, new, 0, start), "3DSX bytes before SMDH changed")
        need(same_range(old, new, end, size), "3DSX bytes after SMDH changed")
        need(measure(old) == before and measure(new) == after, "file changed during comparison")
        need(changed_slots, "no selected SMDH text changed")
        return {"verified": True, "slots_checked": slots, "changed_slots": changed_slots}


def check_rom(path, label, expected):
    with path.open("rb", buffering=0) as file:
        before = measure(file)
        actual = digest_range(file, 0, before[2], "sha1")
        need(measure(file) == before, "input file changed during verification")
    check_hash(label, expected, actual)
    return {"size": before[2], "sha1": actual}


def git_read(path, *args):
    # Disable inherited checkout overrides and partial clone network fetches.
    env = {key: value for key, value in os.environ.items()
           if key not in {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
                          "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"}}
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        return subprocess.run(
            ["git", "-C", str(path), *args], check=True, capture_output=True, env=env
        ).stdout
    except subprocess.CalledProcessError:
        raise CheckFailed("could not read the local Git checkout") from None


def git_head(path):
    top = git_read(path, "rev-parse", "--show-toplevel").rstrip(b"\n")
    need(Path(os.fsdecode(top)).resolve() == path.resolve(), "expected the checkout root")
    return git_read(path, "rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()


def check_git(path, label, expected):
    actual = git_head(path)
    check_hash(label, expected, actual)
    return actual


def git_snapshot(path):
    commit = git_head(path)
    result = {}
    # Git trees contain digests, file modes and paths; no blobs or patches are loaded.
    raw = git_read(path, "ls-tree", "-rz", "--full-tree", commit)
    for entry in raw.split(b"\x00"):
        if entry:
            meta, name = entry.split(b"\t", 1)
            mode, kind, digest = meta.split(b" ")
            result[name] = mode, kind, digest
    return result


def merge_plan(base, left, right, include_paths=False):
    counts = dict.fromkeys(("port_only", "legacy_only", "same_change", "review"), 0)
    paths = []
    for name in sorted(base.keys() | left.keys() | right.keys()):
        a, b, c = base.get(name), left.get(name), right.get(name)
        if a == b == c:
            continue
        if b == c:
            status = "same_change"
        elif a == c:
            status = "port_only"
        elif a == b:
            status = "legacy_only"
        else:
            status = "review"
        counts[status] += 1
        if include_paths:
            paths.append({"path": os.fsdecode(name), "status": status})
    outcome = {"counts": counts}
    if include_paths:
        outcome["paths"] = paths
    return outcome


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate key in spawn audit JSON")
        result[key] = value
    return result


def read_spawn_audit(path):
    limit = 64 * 1024
    with open(path, "rb", opener=open_nonblocking) as file:
        before = measure(file)
        need(before[2] <= limit, "spawn audit exceeds 64 KiB")
        data = file.read(limit + 1)
        need(len(data) <= limit and before == measure(file), "spawn audit changed while reading")
    try:
        audit = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (UnicodeError, ValueError, RecursionError):
        raise CheckFailed("invalid spawn audit JSON") from None

    need(type(audit) is dict and audit.keys() == {
        "schema", "state_key", "eligible_frames", "period_frames", "reloaded_at_start",
        "extra_resets", "expirations", "capacity_skips", "attempts", "rejections", "accepted",
        "presentation_events", "first_presentations", "recreations",
    }, "unexpected or missing spawn audit fields")
    need(type(audit["schema"]) is int and audit["schema"] == 1, "unsupported spawn audit schema")
    need(type(audit["state_key"]) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", audit["state_key"]),
         "state_key must be a short neutral label")
    need(audit["reloaded_at_start"] is True, "timer must be freshly reloaded at the start")

    def count(value):
        return type(value) is int and 0 <= value <= 2**53 - 1

    for key in audit.keys() - {"schema", "state_key", "reloaded_at_start", "rejections"}:
        need(count(audit[key]), f"{key} must be a nonnegative integer")

    rejected = audit["rejections"]
    need(type(rejected) is dict and len(rejected) <= 32 and all(
        re.fullmatch(r"[a-z][a-z0-9_]{0,31}", key) and count(value)
        for key, value in rejected.items()
    ), "rejections must be counts by neutral reason code")
    need(audit["extra_resets"] == 0, "extra timer resets invalidate the fixed-period window")
    frames, period = audit["eligible_frames"], audit["period_frames"]
    need(frames > 0 and period > 0, "eligible frames and effective period must be positive")
    need(audit["expirations"] == frames // period, "expirations disagree with the declared frame period")
    need(audit["expirations"] == audit["capacity_skips"] + audit["attempts"],
         "expirations must equal capacity skips plus attempts")
    need(audit["attempts"] == sum(rejected.values()) + audit["accepted"],
         "attempts must equal all rejections plus accepted spawns")
    need(audit["presentation_events"] == audit["first_presentations"] + audit["recreations"],
         "presentation events must equal first presentations plus recreations")
    need(audit["first_presentations"] <= audit["accepted"],
         "first presentations exceed newly accepted logical spawns")
    return audit


def summarize_spawn_audit(audit):
    frames, attempts = audit["eligible_frames"], audit["attempts"]
    return {
        "eligible_frames": frames,
        "expirations_per_eligible_frame": str(Fraction(audit["expirations"], frames)),
        "accepted_per_eligible_frame": str(Fraction(audit["accepted"], frames)),
        "accepted_per_attempt": str(Fraction(audit["accepted"], attempts)) if attempts else None,
        "capacity_skips": audit["capacity_skips"],
        "first_presentations": audit["first_presentations"],
        "recreations": audit["recreations"],
    }


def check_spawn_audit(reference, candidate=None):
    left = read_spawn_audit(reference)
    report = {"verified": True, "reference": summarize_spawn_audit(left)}
    if candidate is None:
        return report
    right = read_spawn_audit(candidate)
    need(left["state_key"] == right["state_key"], "paired windows must declare the same state")
    need(left["eligible_frames"] == right["eligible_frames"], "paired windows need equal eligible frames")
    need(left["expirations"] > 0 and right["expirations"] > 0,
         "both paired windows must contain a timer expiration")
    report["candidate"] = summarize_spawn_audit(right)
    report["candidate_to_reference_rate"] = {
        "expected_timer": str(Fraction(left["period_frames"], right["period_frames"])),
        "observed_expirations": str(Fraction(right["expirations"], left["expirations"])),
    }
    return report


def sha256_arg(value):
    if not re.fullmatch("[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("expected a 64-digit hexadecimal SHA-256")
    return value.lower()


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    subs = root.add_subparsers(dest="command", required=True)
    proc = subs.add_parser("inspect", help="check 3DSX structure and report local digests")
    proc.add_argument("game", type=Path)
    proc.add_argument("--require-smdh", action="store_true")
    proc.add_argument("--require-romfs", action="store_true")
    proc.add_argument("--expect-sha256", type=sha256_arg)
    proc = subs.add_parser("compare", help="check whether two 3DSX builds are byte-for-byte identical")
    proc.add_argument("left", type=Path)
    proc.add_argument("right", type=Path)
    proc = subs.add_parser("check-title-change", help="verify that only selected embedded SMDH text changed")
    proc.add_argument("before", type=Path)
    proc.add_argument("after", type=Path)
    proc.add_argument("--expect-short", required=True, metavar="TEXT")
    proc.add_argument("--expect-long", metavar="TEXT", help="also allow this exact long description")
    proc.add_argument("--slot", type=int, action="append", metavar="N", help="slot 0–15; repeat to select (default: all)")
    proc = subs.add_parser("check-spawn-audit", help="check aggregated spawn counts and timer cadence")
    proc.add_argument("reference", type=Path)
    proc.add_argument("candidate", type=Path, nargs="?")
    proc = subs.add_parser("check-inputs", help="confirm exact ROM hashes and upstream HEAD commits")
    proc.add_argument("base", type=Path)
    proc.add_argument("legacy", type=Path)
    proc.add_argument("port_checkout", type=Path)
    proc.add_argument("legacy_checkout", type=Path)
    proc = subs.add_parser("plan-merge", help="classify changed paths across three Git HEADs")
    proc.add_argument("base", type=Path)
    proc.add_argument("port", type=Path)
    proc.add_argument("legacy", type=Path)
    proc.add_argument("--paths", action="store_true", help="include changed relative paths")
    return root


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    try:
        status = 0
        if args.command == "inspect":
            result = inspect(args.game, require_smdh=args.require_smdh,
                             require_romfs=args.require_romfs)
            if args.expect_sha256:
                check_hash("3DSX", args.expect_sha256, result["sha256"])
        elif args.command == "compare":
            left, right = inspect(args.left), inspect(args.right)
            result = {
                "identical": left["sha256"] == right["sha256"],
                "matching_parts": {
                    name: part == right["parts"][name] for name, part in left["parts"].items()
                },
            }
            status = 0 if result["identical"] else 1
        elif args.command == "check-title-change":
            result = check_title_change(args.before, args.after, short=args.expect_short,
                                        long=args.expect_long, slots=args.slot)
        elif args.command == "check-spawn-audit":
            result = check_spawn_audit(args.reference, args.candidate)
        elif args.command == "plan-merge":
            result = merge_plan(git_snapshot(args.base), git_snapshot(args.port),
                                git_snapshot(args.legacy), args.paths)
        else:
            result = {
                "base": check_rom(args.base, "base ROM", BASE_SHA1),
                "legacy": check_rom(args.legacy, "patched ROM", LEGACY_SHA1),
                "port_commit": check_git(args.port_checkout, "3DS port", PORT_COMMIT),
                "legacy_commit": check_git(args.legacy_checkout, "Legacy source", LEGACY_COMMIT),
            }
    except (OSError, CheckFailed) as error:
        # OSError can include a path; the tool's stdout never emits local filenames.
        print(f"check failed: {error.strerror if isinstance(error, OSError) else error}",
              file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
