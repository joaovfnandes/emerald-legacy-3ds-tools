# SPDX-License-Identifier: MIT
import subprocess
import sys
import unittest
from pathlib import Path
import hashlib
import json
import struct
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import legacy3ds


def toy_program(*, extended=False, romfs=False, smdh=False):
    # Fake machine data for structural checks, never a runnable program.
    hsize = 44 if extended else 32
    payload = bytes(24) + b"codeROdata"
    header = struct.pack("<4sHH6I", b"3DSX", hsize, 8, 0, 0, 4, 2, 8, 4)
    if not extended:
        return bytearray(header + payload)
    icon = b"SMDH" + bytes(0x36C0 - 4) if smdh else b""
    image = struct.pack("<10I", 40, 40, 4, 44, 8, 52, 4, 56, 0, 56) + bytes(16)
    metadata = struct.pack("<3I", hsize + len(payload) if smdh else 0,
                           len(icon), hsize + len(payload) + len(icon) if romfs else 0)
    return bytearray(header + metadata + payload + icon + (image if romfs else b""))


class FixtureTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def fixture(self, buf, name="test.3dsx"):
        path = self.root / name
        path.write_bytes(buf)
        return path

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/legacy3ds.py"), *map(str, args)],
            capture_output=True, text=True,
        )

    def check_fail(self, buf, msg):
        with self.assertRaisesRegex(legacy3ds.CheckFailed, msg):
            legacy3ds.inspect(self.fixture(buf))

    def test_minimal_no_optional_sections(self):
        result = legacy3ds.inspect(self.fixture(toy_program()))
        self.assertIsNone(result["parts"]["smdh"])
        self.assertIsNone(result["parts"]["romfs"])
        self.assertEqual(result["parts"]["program"]["bytes"], 34)

    def test_all_sections_and_hash(self):
        buf = toy_program(extended=True, romfs=True, smdh=True)
        path = self.fixture(buf)
        actual = legacy3ds.inspect(path, require_romfs=True, require_smdh=True)
        self.assertEqual(actual["parts"]["smdh"]["bytes"], 0x36C0)
        self.assertEqual(actual["parts"]["romfs"]["bytes"], 56)
        self.assertEqual(actual["sha256"], hashlib.sha256(buf).hexdigest())

    def test_romfs_only(self):
        result = legacy3ds.inspect(self.fixture(toy_program(extended=True, romfs=True)))
        self.assertIsNone(result["parts"]["smdh"])
        self.assertEqual(result["parts"]["romfs"]["bytes"], 56)

    def test_magic_and_truncated_inputs(self):
        self.check_fail(bytes(32), "not a 3DSX")
        self.check_fail(toy_program()[:18], "truncated")
        self.check_fail(toy_program()[:-1], "truncated code")

    def test_unsupported_version(self):
        buf = toy_program()
        struct.pack_into("<I", buf, 8, 1)
        self.check_fail(buf, "unsupported")

    def test_code_zero_and_bss_oversized(self):
        buf = toy_program()
        struct.pack_into("<I", buf, 16, 0)
        self.check_fail(buf, "invalid .* sizes")
        buf = toy_program()
        struct.pack_into("<I", buf, 28, 9)
        self.check_fail(buf, "invalid .* sizes")

    def test_overlarge_relocations(self):
        buf = toy_program()
        struct.pack_into("<I", buf, 32, 0xFFFFFFFF)
        self.check_fail(buf, "relocation tables")

    def test_one_relocation(self):
        buf = toy_program()
        struct.pack_into("<I", buf, 32, 1)
        buf.extend(struct.pack("<HH", 0, 1))
        self.assertEqual(legacy3ds.inspect(self.fixture(buf))["parts"]["program"]["bytes"], 38)

    def test_bad_smdh(self):
        buf = toy_program(extended=True, romfs=True, smdh=True)
        struct.pack_into("<I", buf, 32, 71)
        self.check_fail(buf, "SMDH range")
        buf = toy_program(extended=True, smdh=True)
        buf[78] = 0
        self.check_fail(buf, "SMDH magic")
        self.check_fail(toy_program(extended=True, smdh=True)[:-1], "SMDH range")

    def test_bad_romfs(self):
        buf = toy_program(extended=True, romfs=True)
        struct.pack_into("<I", buf, 40, 77)
        self.check_fail(buf, "RomFS range")
        buf = toy_program(extended=True, romfs=True)
        struct.pack_into("<I", buf, 78, 0)
        self.check_fail(buf, "raw RomFS header")
        buf = toy_program(extended=True, romfs=True)
        struct.pack_into("<I", buf, 78 + 8, 500)
        self.check_fail(buf, "RomFS table")

    def test_inspect_cli(self):
        path = self.fixture(toy_program(), "private-output.3dsx")
        ok = self.cli("inspect", path)
        self.assertEqual(ok.returncode, 0)
        self.assertNotIn(str(path), ok.stdout)
        self.assertEqual(self.cli("inspect", path, "--require-romfs").returncode, 2)
        self.assertEqual(self.cli("inspect", path, "--require-smdh").returncode, 2)
        self.assertEqual(self.cli("inspect", path, "--expect-sha256", "1" * 64).returncode, 2)

    def test_compare_cli(self):
        buf = toy_program(extended=True, romfs=True, smdh=True)
        left = self.fixture(buf)
        ok = self.cli("compare", left, left)
        self.assertEqual(ok.returncode, 0)
        self.assertTrue(json.loads(ok.stdout)["identical"])
        buf[-1] += 1
        right = self.fixture(buf, "second.3dsx")
        different = self.cli("compare", left, right)
        self.assertEqual(different.returncode, 1)
        self.assertEqual(json.loads(different.stdout)["matching_parts"],
                         {"program": True, "romfs": False, "smdh": True})

    def test_input_hash_success_and_rejection(self):
        dummy = b"synthetic data"
        path = self.fixture(dummy, "not-a-real-rom.gba")
        expected = hashlib.sha1(dummy, usedforsecurity=False).hexdigest()
        self.assertEqual(legacy3ds.check_rom(path, "fixture", expected)["size"], len(dummy))
        bad = self.cli("check-inputs", path, path, self.root, self.root)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("base ROM does not match", bad.stderr)
        self.assertNotIn(str(path), bad.stderr)

    def test_same_program_bytes_different_memory_sizes(self):
        buf = toy_program()
        a = self.fixture(buf)
        struct.pack_into("<II", buf, 24, 12, 8)  # Initialized data size remains 4.
        b = self.fixture(buf, "different-bss.3dsx")
        result = json.loads(self.cli("compare", a, b).stdout)
        self.assertFalse(result["matching_parts"]["program"])

    def test_merge_plan(self):
        a = {b"equal": "A", b"conflicting": "A", b"delete": "A", b"mode": "A"}
        b = {b"equal": "A", b"conflicting": "B", b"new": "D", b"mode": "B"}
        c = {b"equal": "A", b"conflicting": "C", b"new": "D", b"delete": "A", b"mode": "A", b"legacy": "E"}
        result = legacy3ds.merge_plan(a, b, c)
        self.assertEqual(result, {"counts": {"port_only": 2, "legacy_only": 1,
                                             "same_change": 1, "review": 1}})
        self.assertEqual(legacy3ds.merge_plan(a, b, c, True)["paths"][0],
                         {"path": "conflicting", "status": "review"})

    def test_merge_plan_cli_checks_git(self):
        bad = self.cli("plan-merge", self.root, self.root, self.root)
        self.assertEqual(bad.returncode, 2)
        self.assertNotIn(str(self.root), bad.stderr)

    def test_git_head(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        git = ["git", "-C", str(self.root)]
        subprocess.run(
            git + ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                   "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit",
                   "-q", "--allow-empty", "-m", "fixture"],
            check=True,
        )
        sha = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
        self.assertEqual(legacy3ds.check_git(self.root, "fixture", sha), sha)
        with self.assertRaisesRegex(legacy3ds.CheckFailed, "does not match"):
            legacy3ds.check_git(self.root, "fixture", "0" * 40)


if __name__ == "__main__":
    unittest.main()
