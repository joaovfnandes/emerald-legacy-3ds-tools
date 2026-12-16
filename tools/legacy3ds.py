#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the inputs or inspect the local output of an Emerald Legacy 3DS build."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys

BASE_SHA1 = "f3ae088181bf583e55daf962a92bb46f4f1d07b7"
LEGACY_SHA1 = "cbd71af65ee3dcd53280a6a12014bfb11e8f626a"
PORT_COMMIT = "95b49135dfba3e3a14247766310ec08612a31bdf"
LEGACY_COMMIT = "b16b0a9cff776e81246e3972fef6eab5cf4e710d"
CHUNK = 1024 * 1024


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


def inspect(path, *, require_smdh=False, require_romfs=False):
    with path.open("rb", buffering=0) as file:
        before = measure(file)
        size = before[2]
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
