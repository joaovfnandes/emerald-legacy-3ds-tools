#!/usr/bin/env python3
"""Verify the exact nine staged distribution files without reading the worktree."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

FILES = frozenset(b"""
README.md LICENSE NOTICE.md .gitignore .gitattributes
.github/workflows/ci.yml tools/legacy3ds.py tools/check_publish.py
tests/test_legacy3ds.py
""".split())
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
    print(f"Publish check passed: {count} allowlisted staged UTF-8 files")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
