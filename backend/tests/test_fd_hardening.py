"""Descriptor-relative filesystem operations: races between validation and write must not escape the verified tree."""
import hashlib
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from codeguard.core import patching
from codeguard.core.exceptions import FileReadError, PatchError
from codeguard.core.models import Category, Finding, Severity, Source, SuggestedFix
from codeguard.core.orchestrator import Orchestrator, ScanRequest
from codeguard.core.pathsafety import DESCRIPTOR_ANCHORED, DirAnchor, identity_of, safety_mode
from codeguard.core.patching import apply_fix, plan_fix
from codeguard.scanner.file_discovery import discover_files, read_source

from .helpers import TmpDirTestCase, make_config

SRC = "import ast\n\n\ndef calc(expr):\n    return eval(expr)\n"
EVIL = "import os\nos.system(input())\n"


class AnchoringIsActuallyOnTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX only")
    def test_posix_platforms_use_descriptor_anchored_mode(self):
        # Regression: os.replace is missing from os.supports_dir_fd, which once silently disabled anchoring on Linux.
        self.assertTrue(DESCRIPTOR_ANCHORED, "descriptor-anchored mode is unexpectedly OFF on a POSIX platform")
        self.assertIn("descriptor-anchored", safety_mode())

    def test_doctor_reports_the_mode(self):
        from codeguard.cli import commands
        c = {x.name: x for x in commands.doctor(None)}["Filesystem safety mode"]
        self.assertEqual(c.status, "ok" if DESCRIPTOR_ANCHORED else "warn"); self.assertEqual(c.detail, safety_mode())


@unittest.skipUnless(DESCRIPTOR_ANCHORED, "descriptor-relative operations are POSIX-only")
class DirAnchorTests(TmpDirTestCase):
    def setUp(self):
        super().setUp()
        self.real = Path(os.path.realpath(self.tmp))
        (self.real / "a" / "b").mkdir(parents=True); (self.real / "a" / "b" / "f.txt").write_text("hi")

    def test_operations_stay_inside_the_verified_directory_after_a_swap(self):
        outside = self.real / "outside"; outside.mkdir()
        with DirAnchor.open_real(self.real) as root, root.descend(("a", "b")) as parent:
            (self.real / "a" / "b").rename(self.real / "a" / "b_moved")
            (self.real / "a" / "b").symlink_to(outside, target_is_directory=True)   # path now points OUTSIDE
            fd = parent.create_exclusive("new.txt"); os.write(fd, b"x"); os.close(fd)
            parent.replace("new.txt", "f.txt")
            raw, _ = parent.read_file("f.txt", 100)
        self.assertEqual(raw, b"x")
        self.assertEqual(os.listdir(outside), [])                                   # nothing was created outside
        self.assertEqual((self.real / "a" / "b_moved" / "f.txt").read_bytes(), b"x")  # it all happened in the verified dir

    def test_symlink_components_and_replaced_directories_are_refused(self):
        (self.real / "lnk").symlink_to(self.real / "a", target_is_directory=True)
        with self.assertRaises(OSError): DirAnchor.open_real(self.real / "lnk")
        with DirAnchor.open_real(self.real) as root:
            with self.assertRaises(OSError): root.child("lnk")
            ident = root.descend(("a",)).identity()
        (self.real / "a").rename(self.real / "a_old"); (self.real / "a").mkdir()
        with DirAnchor.open_real(self.real) as root, self.assertRaises(OSError):    # a DIFFERENT real directory
            root.descend(("a",), expect=ident)

    def test_plain_name_enforcement(self):
        with DirAnchor.open_real(self.real) as root:
            for bad in ("", "..", "a/b", "a\\b", "x\x00y"):
                with self.assertRaises(OSError, msg=repr(bad)): root.open_file(bad)

    def test_refuses_pipes_and_never_blocks(self):
        os.mkfifo(self.real / "pipe")
        with DirAnchor.open_real(self.real) as root, self.assertRaises(OSError): root.read_file("pipe", 100)


class PatchRaceTests(TmpDirTestCase):
    def setUp(self):
        super().setUp()
        self.proj = self.tmp / "proj"; (self.proj / "pkg").mkdir(parents=True)
        self.file = self.proj / "pkg" / "calc.py"; self.file.write_text(SRC)
        self.outside = self.tmp / "outside"; self.outside.mkdir(); (self.outside / "calc.py").write_text(SRC)
        self.finding = Finding("CG-1", "eval", Category.SECURITY, Severity.HIGH, 0.9, Source.AI, "pkg/calc.py", 5, 5,
                               fix=SuggestedFix("return eval(expr)", "return ast.literal_eval(expr)"))
        self.backups = self.tmp / "bk"

    def apply_with_hook(self, hook_name, swap):
        """Run apply_fix and perform ``swap`` the first time os.<hook_name> is called AFTER validation."""
        plan = plan_fix(self.finding, self.proj)
        real = getattr(os, hook_name); fired = []

        def hooked(*a, **kw):
            if not fired:
                fired.append(1); swap()
            return real(*a, **kw)

        with mock.patch.object(patching.os, hook_name, hooked):
            try:
                return apply_fix(plan, confirm=lambda d: True, backup_root=self.backups), fired
            except PatchError as exc:
                return exc, fired

    def swap_parent_for_symlink(self):
        (self.proj / "pkg").rename(self.proj / "pkg_moved"); (self.proj / "pkg").symlink_to(self.outside, target_is_directory=True)

    @unittest.skipUnless(DESCRIPTOR_ANCHORED, "POSIX-only guarantee")
    def test_parent_swapped_for_symlink_during_apply_never_writes_outside(self):
        """The exact attack the path-based implementation lost: swap the parent dir after validation, before the write."""
        for hook in ("fsync", "replace"):
            for p in (self.proj, self.outside):
                for c in list(p.iterdir()):
                    shutil.rmtree(c) if c.is_dir() and not c.is_symlink() else c.unlink()
            (self.proj / "pkg").mkdir(); self.file.write_text(SRC); (self.outside / "calc.py").write_text(SRC)
            before = (self.outside / "calc.py").read_bytes()
            res, fired = self.apply_with_hook(hook, self.swap_parent_for_symlink)
            self.assertTrue(fired, hook)
            self.assertEqual((self.outside / "calc.py").read_bytes(), before, f"hook={hook}: outside file was overwritten")
            self.assertEqual(sorted(os.listdir(self.outside)), ["calc.py"], f"hook={hook}: stray files outside")
            self.assertIn("literal_eval", (self.proj / "pkg_moved" / "calc.py").read_text(), hook)  # applied in the VERIFIED dir

    @unittest.skipUnless(DESCRIPTOR_ANCHORED, "POSIX-only guarantee")
    def test_root_swapped_for_symlink_during_apply_never_writes_outside(self):
        (self.outside / "pkg").mkdir(); (self.outside / "pkg" / "calc.py").write_text(SRC)

        def swap():
            self.proj.rename(self.tmp / "proj_moved"); self.proj.symlink_to(self.outside, target_is_directory=True)

        res, fired = self.apply_with_hook("fsync", swap)
        self.assertTrue(fired)
        self.assertEqual((self.outside / "pkg" / "calc.py").read_text(), SRC)         # nothing written through the new link
        self.assertIn("literal_eval", (self.tmp / "proj_moved" / "pkg" / "calc.py").read_text())

    def test_directory_replaced_by_a_different_real_directory_with_identical_content_is_stale(self):
        plan = plan_fix(self.finding, self.proj)
        (self.proj / "pkg").rename(self.proj / "pkg_old")
        (self.proj / "pkg").mkdir(); (self.proj / "pkg" / "calc.py").write_text(SRC)    # same bytes, different directory
        with self.assertRaisesRegex(PatchError, "replaced|symlink"):
            apply_fix(plan, confirm=lambda d: True, backup_root=self.backups)
        self.assertEqual((self.proj / "pkg" / "calc.py").read_text(), SRC)
        self.assertFalse(self.backups.exists())

    def test_file_replaced_by_identical_copy_is_stale_because_identity_changed(self):
        plan = plan_fix(self.finding, self.proj)
        copy = self.proj / "pkg" / "tmp_copy"; shutil.copy2(self.file, copy); os.replace(copy, self.file)  # same bytes, new inode
        with self.assertRaisesRegex(PatchError, "different file identity"):
            apply_fix(plan, confirm=lambda d: True, backup_root=self.backups)
        self.assertEqual(self.file.read_text(), SRC); self.assertFalse(self.backups.exists())

    def test_project_root_replaced_after_planning_is_refused(self):
        plan = plan_fix(self.finding, self.proj)
        moved = self.tmp / "proj_old"; self.proj.rename(moved)
        shutil.copytree(moved, self.proj)                                                # a different real directory, same content
        with self.assertRaisesRegex(PatchError, "project root was replaced"):
            apply_fix(plan, confirm=lambda d: True, backup_root=self.backups)
        self.assertEqual((self.proj / "pkg" / "calc.py").read_text(), SRC)

    def test_project_root_replaced_by_symlink_after_planning_is_refused(self):
        plan = plan_fix(self.finding, self.proj)
        shutil.rmtree(self.proj); (self.outside / "pkg").mkdir(); (self.outside / "pkg" / "calc.py").write_text(SRC)
        self.proj.symlink_to(self.outside, target_is_directory=True)
        with self.assertRaises(PatchError): apply_fix(plan, confirm=lambda d: True, backup_root=self.backups)
        self.assertEqual((self.outside / "pkg" / "calc.py").read_text(), SRC)

    def test_plan_records_identities_and_permissions(self):
        self.file.chmod(0o640)
        plan = plan_fix(self.finding, self.proj)
        st = os.stat(self.file)
        self.assertEqual(plan.file_id, (st.st_dev, st.st_ino)); self.assertEqual(plan.root_id, identity_of(self.proj))
        self.assertEqual(plan.parent_id, identity_of(self.proj / "pkg")); self.assertEqual(plan.mode, 0o640)
        apply_fix(plan, confirm=lambda d: True, backup_root=self.backups)
        self.assertEqual(oct(os.stat(self.file).st_mode & 0o777), "0o640")            # replacement keeps ITS permissions

    def test_backup_root_swapped_during_apply_never_writes_outside(self):
        outside_bk = self.tmp / "outside_bk"; outside_bk.mkdir()
        bk = self.tmp / "realbk"; bk.mkdir()

        def swap():
            bk.rename(self.tmp / "bk_moved"); bk.symlink_to(outside_bk, target_is_directory=True)

        plan = plan_fix(self.finding, self.proj)
        real = patching.os.mkdir; fired = []

        def hooked(path, *a, **kw):
            if not fired and kw.get("dir_fd") is not None:
                fired.append(1); swap()
            return real(path, *a, **kw)

        with mock.patch.object(patching.os, "mkdir", hooked):
            r = apply_fix(plan, confirm=lambda d: True, backup_root=bk)
        self.assertTrue(fired); self.assertEqual(os.listdir(outside_bk), [])             # the backup went to the verified dir
        landed = [x for x in (self.tmp / "bk_moved").rglob("calc.py")]                    # the backup is in the VERIFIED (moved) dir
        self.assertEqual([x.read_bytes() for x in landed], [SRC.encode()])

    def test_failure_translates_to_patcherror_not_raw_oserror(self):
        plan = plan_fix(self.finding, self.proj)
        shutil.rmtree(self.proj / "pkg")
        with self.assertRaises(PatchError): apply_fix(plan, confirm=lambda d: True, backup_root=self.backups)


class ReadRaceTests(TmpDirTestCase):
    def setUp(self):
        super().setUp()
        self.outside = self.tmp / "outside"; self.outside.mkdir(); (self.outside / "m.py").write_text(EVIL)
        self.proj = self.tmp / "proj"; (self.proj / "pkg").mkdir(parents=True); (self.proj / "pkg" / "m.py").write_text("safe = 1\n")

    def test_root_replaced_by_symlink_after_discovery_is_refused(self):
        res = discover_files([self.proj], make_config()); sf = res.files[0]
        moved = self.tmp / "proj_moved"; self.proj.rename(moved); self.proj.symlink_to(self.outside.parent, target_is_directory=True)
        (self.outside.parent / "pkg").symlink_to(self.outside, target_is_directory=True)
        with self.assertRaisesRegex(FileReadError, "symlink|replaced"): read_source(sf.path, 10_000, res.root, res.root_id)

    def test_root_replaced_by_a_different_real_directory_is_refused_via_identity(self):
        res = discover_files([self.proj], make_config()); sf = res.files[0]
        self.proj.rename(self.tmp / "proj_old"); (self.proj / "pkg").mkdir(parents=True); (self.proj / "pkg" / "m.py").write_text(EVIL)
        with self.assertRaisesRegex(FileReadError, "replaced"): read_source(sf.path, 10_000, res.root, res.root_id)
        read_source(sf.path, 10_000, res.root)                                          # without the pin it would have been read

    def test_end_to_end_root_swap_during_a_scan_reads_nothing_external(self):
        (self.proj / "pkg" / "n.py").write_text("also = 1\n"); swapped = []

        def attacker(stage, cur, total, msg):
            if stage == "files" and msg == "pkg/n.py" and not swapped:
                self.proj.rename(self.tmp / "proj_old"); self.outside.rename(self.tmp / "o2"); self.proj.mkdir()
                (self.proj / "pkg").mkdir(); (self.proj / "pkg" / "n.py").write_text(EVIL); swapped.append(1)   # impostor root

        res = Orchestrator(make_config(), progress=attacker).scan(ScanRequest([self.proj], use_ai=False))
        self.assertTrue(swapped)
        self.assertFalse([f for f in res.findings if f.file_path == "pkg/n.py"])         # the impostor's evil code was never analysed
        self.assertTrue(any(s.path == "pkg/n.py" for s in res.skipped))

    def test_scan_records_file_sha256(self):
        res = Orchestrator(make_config()).scan(ScanRequest([self.proj], use_ai=False))
        self.assertEqual(res.files[0].sha256, hashlib.sha256(b"safe = 1\n").hexdigest())


if __name__ == "__main__":
    unittest.main()
