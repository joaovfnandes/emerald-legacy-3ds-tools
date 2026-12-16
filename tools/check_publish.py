#!/usr/bin/env python3
"""Verify the staged distribution files and pinned README images without reading the worktree."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

TEXT_FILES = frozenset(b"""
README.md LICENSE NOTICE.md .gitignore .gitattributes
.github/workflows/ci.yml tools/legacy3ds.py tools/check_publish.py
tests/test_legacy3ds.py
""".split())
# Only these reviewed images may ship. Pin each path, byte count and SHA-256.
IMAGES = {
    b"docs/images/evolution.svg": (453,
        "9e92d0ff7ab97b5df6bccd7c27cd973853adb15b32d5098195e8bfdbb53a1260"),
    b"docs/images/level-42.png": (28349,
        "6c7217a59aeaf76f772e8ab3d9379421ca79d93750d5858fe73b9cab4398a73f"),
    b"docs/images/metal-coat.png": (30704,
        "3785cc046ec31472a0326511e9c061fe417b1d97db8fc74c60d710c272d8d409"),
    b"docs/images/route-101-2d.png": (52545,
        "7e56576101c06ab2c40af2aaf815871bccf2f426410f489a1498cc24e96436f5"),
    b"docs/images/route-101-voxel.png": (143293,
        "e606ab39b63e5931a7c0794cfaedd9f9e00b2f8175fdd9b4bcaeca30e08b1d1c"),
    b"docs/images/terminal.svg": (388,
        "1db77c407c2398070c7321b0e9426526d494c17f54bc3dd822e69c40e9438943"),
    b"docs/images/voxel.svg": (405,
        "5edcad87713336a08447c8999a181006477039c9d35fff8a33aecb1bb4df4320"),
}
FILES = TEXT_FILES.union(IMAGES)
LIMIT = 64 * 1024
RULES = {
    "GitHub token": rb"(?i)(?<![a-z0-9_])(?:gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,})",
    "private key": rb"-----BEGIN (?:[A-Z0-9]+[ -])*PRIVATE KEY-----",
    "credential header": rb"(?im)\bAuthorization\s*:\s*(?:Bearer|Basic)\s+[A-Za-z0-9._/+~=-]{12,}",
    "session cookie": rb"(?im)(?:^[ \t]*#[ \t]*Netscape HTTP Cookie File[ \t]*\r?$|\b(?:Cookie|Set-Cookie)\s*:\s*[A-Za-z0-9_.-]+\s*=\s*[^;\s'\"<>]{5,}|\b(?:sessionid|auth_token|cf_clearance|__Secure-[\w.-]+|__Host-[\w.-]+)\s*=\s*[-\w+/=%:.]{10,})",
    "local home path": rb"(?:/(?:home|Users)/[A-Za-z0-9_.-]+|(?i:[a-z]:[\\/]+Users[\\/]+)[A-Za-z0-9_.-]+)",
}
ENV = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"}

class Rejected(Exception):
    pass

def git(repo, *args):
    result = subprocess.run(["git", "-C", str(repo), *args],
                            capture_output=True, env=ENV, check=False)
    if result.returncode:
        raise Rejected("Git index or blob unavailable")
    return result.stdout

def check(repo):
    if git(repo, "rev-parse", "--show-prefix") != b"\n":
        raise Rejected("run at the repository root")
    records = git(repo, "ls-files", "--stage", "-z").split(b"\0")
    seen = set()
    for record in records:
        if not record:
            continue
        fields, separator, path = record.partition(b"\t")
        if not separator or path not in FILES:
            raise Rejected("unexpected staged path (not shown)")
        name = path.decode("ascii")
        match = re.fullmatch(rb"(100644|100755) ([a-f0-9]{40}|[a-f0-9]{64}) 0", fields)
        if not match or path in seen or (match[1] == b"100755" and not path.endswith(b".py")):
            raise Rejected(f"{name}: unexpected mode, duplicate or unmerged entry")
        seen.add(path)
        oid = match[2].decode("ascii")
        size = int(git(repo, "cat-file", "-s", oid))
        if path in IMAGES:
            expected_size, digest = IMAGES[path]
            if size != expected_size:
                raise Rejected(f"{name}: unexpected image size")
            if hashlib.sha256(git(repo, "cat-file", "blob", oid)).hexdigest() != digest:
                raise Rejected(f"{name}: unapproved image")
            continue
        if size > LIMIT:
            raise Rejected(f"{name}: larger than 64 KiB")
        blob = git(repo, "cat-file", "blob", oid)
        if len(blob) != size or b"\0" in blob:
            raise Rejected(f"{name}: binary or invalid blob")
        try:
            blob.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise Rejected(f"{name}: not UTF-8") from None
        for description, pattern in RULES.items():
            if re.search(pattern, blob):
                raise Rejected(f"{name}: possible {description} (value not shown)")
    if seen != FILES:
        missing = ", ".join(path.decode("ascii") for path in sorted(FILES - seen))
        raise Rejected(f"required staged files missing: {missing}")
    return len(seen)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="Git repository root")
    args = parser.parse_args()
    try:
        count = check(args.repo)
    except (Rejected, OSError, ValueError) as exc:
        # Only display messages constructed here, never subprocess errors/content.
        print(f"Publish check failed: {exc if isinstance(exc, Rejected) else 'could not read Git index'}",
              file=sys.stderr)
        return 1
    print(f"Publish check passed: {count} allowlisted staged files")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
