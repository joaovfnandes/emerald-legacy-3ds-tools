# SPDX-License-Identifier: MIT
import subprocess
import sys
import unittest
from pathlib import Path
import hashlib
import json
import os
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


def fixture_title(data, slot, value, *, offset=0, width=128):
    icon_offset = struct.unpack_from("<I", data, 32)[0]
    start = icon_offset + 8 + slot * 512 + offset
    field = value.encode("utf-16le").ljust(width, b"\0")
    assert len(field) == width
    data[start:start + width] = field


def title_build(*, romfs=True):
    buf = toy_program(extended=True, romfs=romfs, smdh=True)
    for slot in range(16):
        fixture_title(buf, slot, "Fixture before")
        fixture_title(buf, slot, "Fixture description", offset=128, width=256)
        fixture_title(buf, slot, "Fixture publisher", offset=384)
    return buf


def spawn_summary(**overrides):
    return {
        "schema": 1, "state_key": "fixture-a", "eligible_frames": 225,
        "period_frames": 40, "reloaded_at_start": True, "extra_resets": 0,
        "expirations": 5, "capacity_skips": 2, "attempts": 3,
        "rejections": {"placement": 1}, "accepted": 2,
        "presentation_events": 3, "first_presentations": 2, "recreations": 1,
        **overrides,
    }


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

    def test_title_change_all_slots_read_only_cli(self):
        old_data = title_build()
        new_data = bytearray(old_data)
        title = "Café 🧪"
        for slot in range(16):
            fixture_title(new_data, slot, title)
        old = self.fixture(old_data, "before.3dsx")
        new = self.fixture(new_data, "after.3dsx")
        result = self.cli("check-title-change", old, new, "--expect-short", title)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "verified": True, "slots_checked": list(range(16)), "changed_slots": list(range(16))
        })
        for output in (result.stdout, result.stderr):
            for secret in (str(old), str(new), title, "Fixture publisher", "Fixture before"):
                self.assertNotIn(secret, output)
        self.assertEqual(old.read_bytes(), old_data)
        self.assertEqual(new.read_bytes(), new_data)

    def test_title_change_selected_slots_with_long_description_no_romfs(self):
        old_data = title_build(romfs=False)
        new_data = bytearray(old_data)
        for slot in (1, 4):
            fixture_title(new_data, slot, "New")
            fixture_title(new_data, slot, "Changed description", offset=128, width=256)
        old = self.fixture(old_data, "before.3dsx")
        new = self.fixture(new_data, "after.3dsx")
        result = self.cli("check-title-change", old, new, "--expect-short", "New",
                          "--expect-long", "Changed description", "--slot", 4, "--slot", 1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["changed_slots"], [1, 4])
        for flags in ([], ["--slot", 1], ["--slot", 1, "--slot", 4]):
            result = self.cli("check-title-change", old, new, "--expect-short", "New", *flags)
            self.assertEqual(result.returncode, 2, result.stdout)

    def test_title_change_rejects_every_protected_region(self):
        base = title_build()
        start, size, romfs = struct.unpack_from("<3I", base, 32)
        # A synthetic relocation entry plus an unchanged gap before the SMDH.
        base[start:start] = bytes(4) + b"gap!"
        struct.pack_into("<I", base, 44, 1)
        struct.pack_into("<3I", base, 32, start + 8, size, romfs + 8)
        start += 8
        romfs += 8
        base.extend(bytes(2**20 + 16))
        before = self.fixture(base, "before.3dsx")
        after_data = bytearray(base)
        fixture_title(after_data, 1, "New")
        self.assertTrue(legacy3ds.check_title_change(
            before, self.fixture(after_data), short="New", slots=[1])["verified"])
        changed = {
            "code": 68, "rodata": 72, "relocation": start - 8, "gap": start - 1,
            "unselected slot": start + 8, "reserved": start + 6,
            "description": start + 8 + 512 + 128, "publisher": start + 8 + 512 + 384,
            "settings": start + 0x2008, "StreetPass ID": start + 0x2034,
            "small icon": start + 0x2040, "large icon": start + 0x24C0,
            "RomFS data": romfs + 55, "late trailing byte": len(base) - 1,
        }
        for region, offset in changed.items():
            with self.subTest(region=region):
                tampered = bytearray(after_data)
                tampered[offset] ^= 1
                with self.assertRaisesRegex(legacy3ds.CheckFailed, "changed"):
                    legacy3ds.check_title_change(before, self.fixture(tampered), short="New", slots=[1])

    def test_title_change_rejects_bad_text_and_padding(self):
        base = title_build()
        before = self.fixture(base, "before.3dsx")
        title = "X" * 61 + "🧪"
        new = bytearray(base)
        fixture_title(new, 0, title)
        self.assertTrue(legacy3ds.check_title_change(
            before, self.fixture(new), short=title, slots=[0])["verified"])
        self.assertRaisesRegex(legacy3ds.CheckFailed, "terminator", legacy3ds.check_title_change,
                               before, self.fixture(new), short=title + "!", slots=[0])
        self.assertRaisesRegex(legacy3ds.CheckFailed, "NUL", legacy3ds.check_title_change,
                               before, self.fixture(new), short="X\0Y", slots=[0])
        self.assertRaisesRegex(legacy3ds.CheckFailed, "valid UTF-16", legacy3ds.check_title_change,
                               before, self.fixture(new), short="\ud800", slots=[0])
        short_end = struct.unpack_from("<I", new, 32)[0] + 8 + 128
        new[short_end - 1] = 0xD8
        self.assertRaisesRegex(legacy3ds.CheckFailed, "does not match", legacy3ds.check_title_change,
                               before, self.fixture(new), short=title, slots=[0])

    def test_title_change_rejects_malformed_headers_or_no_change(self):
        base = title_build()
        before = self.fixture(base, "before.3dsx")
        new = bytearray(base)
        fixture_title(new, 0, "New")
        start, size, _ = struct.unpack_from("<3I", new, 32)
        cases = [
            (36, 0, "SMDH range"),
            (32, 45, "SMDH range"),
            (40, start + size - 1, "RomFS range"),
        ]
        for offset, value, error in cases:
            with self.subTest(offset=offset):
                bad = bytearray(new)
                struct.pack_into("<I", bad, offset, value)
                self.assertRaisesRegex(legacy3ds.CheckFailed, error, legacy3ds.check_title_change,
                                       before, self.fixture(bad), short="New", slots=[0])
        bad = bytearray(new)
        bad[start + 4] = 1
        self.assertRaisesRegex(legacy3ds.CheckFailed, "unsupported SMDH version",
                               legacy3ds.check_title_change, before, self.fixture(bad),
                               short="New", slots=[0])
        for filename, data, message in (
            ("truncated.3dsx", new[:-1], "sizes differ"),
            ("no-change.3dsx", base, "no selected SMDH text changed"),
        ):
            title = "Fixture before" if "no-change" in filename else "New"
            result = self.cli("check-title-change", before, self.fixture(data, filename),
                              "--expect-short", title, "--slot", 0)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn(message, result.stderr)
            self.assertNotIn(filename, result.stderr)
        self.assertEqual(self.cli("check-title-change", before, self.fixture(new),
                                  "--expect-short", "New", "--slot", 16).returncode, 2)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipe requires POSIX")
    def test_title_change_named_pipe_fails_without_waiting_for_writer(self):
        pipe = self.root / "pipe"
        os.mkfifo(pipe)
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/legacy3ds.py"), "check-title-change",
             str(pipe), str(self.fixture(title_build())), "--expect-short", "New"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("expected a regular file", result.stderr)
        self.assertNotIn(str(pipe), result.stderr)

    def spawn_file(self, name="reference.json", **values):
        return self.fixture(json.dumps(spawn_summary(**values)).encode(), name)

    def test_spawn_audit_verify_pair_cli(self):
        reference = self.spawn_file()
        candidate = self.spawn_file("candidate.json", period_frames=20, expirations=11,
                                    capacity_skips=6, attempts=5, rejections={"placement": 2},
                                    accepted=3, presentation_events=12, recreations=10)
        result = self.cli("check-spawn-audit", reference, candidate)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["candidate_to_reference_rate"], {
            "expected_timer": "2", "observed_expirations": "11/5",
        })
        self.assertEqual(report["reference"]["expirations_per_eligible_frame"], "1/45")
        self.assertEqual(report["candidate"]["accepted_per_attempt"], "3/5")
        self.assertEqual(report["candidate"]["first_presentations"], 2)
        for secret in (str(reference), str(candidate), "fixture-a"):
            self.assertNotIn(secret, result.stdout + result.stderr)

    def test_spawn_audit_all_expirations_skipped_at_capacity(self):
        reference = self.spawn_file(capacity_skips=5, attempts=0, rejections={}, accepted=0,
                                    presentation_events=20, first_presentations=0, recreations=20)
        report = legacy3ds.check_spawn_audit(reference)["reference"]
        self.assertEqual(report["expirations_per_eligible_frame"], "1/45")
        self.assertEqual(report["accepted_per_eligible_frame"], "0")
        self.assertIsNone(report["accepted_per_attempt"])
        self.assertEqual(report["recreations"], 20)

    def test_spawn_audit_rejects_invalid_accounting_or_clock(self):
        cases = (
            ({"eligible_frames": True}, "integer"),
            ({"attempts": 3.0}, "integer"),
            ({"accepted": -1}, "integer"),
            ({"recreated": 1}, "fields"),
            ({"host_seconds": 123}, "fields"),
            ({"eligible_frames": 0}, "positive"),
            ({"period_frames": 0}, "positive"),
            ({"reloaded_at_start": 1}, "freshly reloaded"),
            ({"extra_resets": 1}, "extra timer resets"),
            ({"expirations": 4, "capacity_skips": 1}, "frame period"),
            ({"capacity_skips": 1}, "capacity skips plus attempts"),
            ({"rejections": {"placement": 0}}, "rejections plus accepted"),
            ({"rejections": {"placement": False}}, "counts by neutral reason"),
            ({"presentation_events": 4}, "first presentations plus recreations"),
            ({"first_presentations": 3, "recreations": 0}, "exceed newly accepted"),
        )
        for changes, expected in cases:
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(legacy3ds.CheckFailed, expected):
                    legacy3ds.check_spawn_audit(self.spawn_file(**changes))

    def test_spawn_audit_pair_checks_state_frames_and_nonvacuous_window(self):
        reference = self.spawn_file()
        for change, expected in (
            ({"state_key": "fixture-b"}, "same state"),
            ({"eligible_frames": 222}, "equal eligible frames"),
        ):
            with self.assertRaisesRegex(legacy3ds.CheckFailed, expected):
                legacy3ds.check_spawn_audit(reference, self.spawn_file("candidate.json", **change))
        reference = self.spawn_file(period_frames=900, capacity_skips=0, expirations=0,
                                    attempts=0, accepted=0, rejections={},
                                    presentation_events=0, first_presentations=0, recreations=0)
        with self.assertRaisesRegex(legacy3ds.CheckFailed, "contain a timer expiration"):
            legacy3ds.check_spawn_audit(reference, reference)

    def test_spawn_audit_cli_rejects_duplicate_and_invalid_json_without_echoing(self):
        valid = json.dumps(spawn_summary()).encode()
        for data in (b"{", b"\xff", b"[]", b"x" * 65537,
                     b'{"schema": 1, ' + valid[1:],
                     valid.replace(b'"placement": 1', b'"placement": 1, "placement": 1')):
            with self.subTest(size=len(data)):
                path = self.fixture(data, "invalid-audit.json")
                error = self.cli("check-spawn-audit", path)
                self.assertEqual(error.returncode, 2)
                self.assertEqual(error.stdout, "")
                self.assertNotIn(str(path), error.stderr)
                self.assertNotIn("fixture-a", error.stderr)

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
