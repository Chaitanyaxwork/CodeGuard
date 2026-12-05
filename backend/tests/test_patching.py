"""Patch application safety: traversal, symlinks in every path component, stale plans, atomicity, rollback."""
import hashlib
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from codeguard.core.exceptions import PatchError
from codeguard.core.models import Category, Finding, Severity, Source, SuggestedFix
from codeguard.core.patching import apply_fix, plan_fix

from .helpers import TmpDirTestCase

SRC = "import ast\n\n\ndef calc(expr):\n    return eval(expr)\n"


def tree_hash(root: Path) -> dict:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.rglob("*")) if p.is_file()}


class PatchSafetyTests(TmpDirTestCase):
    def setUp(self):
        super().setUp()
        self.proj = self.tmp / "proj"; (self.proj / "pkg").mkdir(parents=True)
        self.file = self.proj / "pkg" / "calc.py"; self.file.write_text(SRC)
        self.other = self.proj / "pkg" / "unrelated.py"; self.other.write_text("x = 1\n")
        self.outside = self.tmp / "outside"; self.outside.mkdir()
        (self.outside / "calc.py").write_text(SRC)
        self.backups = self.tmp / "backups"
        self.finding = Finding(id="CG-1", title="eval", category=Category.SECURITY, severity=Severity.HIGH, confidence=0.9,
                               source=Source.AI, file_path="pkg/calc.py", start_line=5, end_line=5,
                               fix=SuggestedFix("return eval(expr)", "return ast.literal_eval(expr)"))

    def plan(self):
        return plan_fix(self.finding, self.proj)

    def yes(self, d):
        return True

    # ---- path traversal -------------------------------------------------------------------
    def test_traversal_and_odd_paths_rejected(self):
        for evil in ("../outside/calc.py", "/etc/passwd", "pkg/../../outside/calc.py", "./pkg/calc.py", "pkg/./calc.py",
                     "", "pkg\\..\\x.py", "pkg"):
            self.finding.file_path = evil
            with self.assertRaises(PatchError, msg=evil): self.plan()

    # ---- symlinks in every component -------------------------------------------------------
    def test_final_component_symlink_rejected(self):
        (self.proj / "pkg" / "ln.py").symlink_to(self.file)
        self.finding.file_path = "pkg/ln.py"
        with self.assertRaisesRegex(PatchError, "symlink"): self.plan()

    def test_parent_directory_symlink_to_outside_rejected(self):
        (self.proj / "linked").symlink_to(self.outside, target_is_directory=True)
        self.finding.file_path = "linked/calc.py"
        with self.assertRaisesRegex(PatchError, "symlink"): self.plan()
        self.assertEqual((self.outside / "calc.py").read_text(), SRC)

    def test_parent_directory_symlink_staying_inside_root_also_rejected(self):
        (self.proj / "alias").symlink_to(self.proj / "pkg", target_is_directory=True)  # resolves inside root!
        self.finding.file_path = "alias/calc.py"
        with self.assertRaisesRegex(PatchError, "symlink"): self.plan()

    def test_middle_component_symlink_rejected(self):
        (self.proj / "pkg" / "sub").mkdir(); (self.outside / "deep").mkdir(); (self.outside / "deep" / "calc.py").write_text(SRC)
        (self.proj / "pkg" / "sub" / "x").symlink_to(self.outside / "deep", target_is_directory=True)
        self.finding.file_path = "pkg/sub/x/calc.py"
        with self.assertRaisesRegex(PatchError, "symlink"): self.plan()

    def test_symlink_swapped_in_after_planning_is_caught_at_apply(self):
        plan = self.plan()
        pkg_backup = self.proj / "pkg_real"
        self.proj.joinpath("pkg").rename(pkg_backup)
        (self.proj / "pkg").symlink_to(self.outside, target_is_directory=True)  # attacker swaps the directory for a link
        before = tree_hash(self.outside)
        with self.assertRaisesRegex(PatchError, "symlink"): apply_fix(plan, confirm=self.yes, backup_root=self.backups)
        self.assertEqual(tree_hash(self.outside), before)  # nothing outside was touched
        self.assertFalse(self.backups.exists())

    # ---- stale plans / hash verification ------------------------------------------------------
    def test_code_changed_since_scan_rejected_at_plan_time(self):
        self.file.write_text(SRC.replace("eval", "int"))
        with self.assertRaises(PatchError): self.plan()

    def test_file_modified_after_plan_is_not_overwritten(self):
        plan = self.plan()
        edited = SRC + "# someone else's edit\n"
        self.file.write_text(edited)
        with self.assertRaisesRegex(PatchError, "changed after"): apply_fix(plan, confirm=self.yes, backup_root=self.backups)
        self.assertEqual(self.file.read_text(), edited)  # the newer content survives
        self.assertFalse(self.backups.exists())          # and no backup/apply side effects happened

    def test_same_size_edit_after_plan_also_detected(self):
        plan = self.plan()
        self.file.write_text(SRC.replace("calc", "cakc"))  # identical length, different bytes
        with self.assertRaises(PatchError): apply_fix(plan, confirm=self.yes, backup_root=self.backups)

    # ---- confirmation, backup, no unrelated changes --------------------------------------------------
    def test_declined_confirmation_changes_nothing(self):
        before = tree_hash(self.proj)
        r = apply_fix(self.plan(), confirm=lambda d: False, backup_root=self.backups)
        self.assertFalse(r.applied); self.assertEqual(tree_hash(self.proj), before); self.assertFalse(self.backups.exists())

    def test_apply_changes_only_the_target_and_backup_is_byte_exact(self):
        before = tree_hash(self.proj); shown = []
        r = apply_fix(self.plan(), confirm=lambda d: shown.append(d) or True, backup_root=self.backups)
        after = tree_hash(self.proj)
        self.assertTrue(r.applied); self.assertIn("literal_eval", shown[0])
        self.assertEqual([k for k in after if after[k] != before.get(k)], ["pkg/calc.py"])  # nothing else modified
        self.assertEqual(set(after), set(before))                                             # no stray temp files
        self.assertEqual(r.backup_path.read_bytes(), SRC.encode())
        self.assertFalse(str(r.backup_path).startswith(str(self.proj)))                       # backup is outside the project

    # ---- atomic replacement -----------------------------------------------------------------
    def test_failed_replace_leaves_original_intact_and_no_temp_files(self):
        plan = self.plan()
        with mock.patch("codeguard.core.patching.os.replace", side_effect=OSError(28, "No space left")):
            with self.assertRaises(PatchError): apply_fix(plan, confirm=self.yes, backup_root=self.backups)
        self.assertEqual(self.file.read_text(), SRC)
        self.assertEqual(sorted(p.name for p in (self.proj / "pkg").iterdir()), ["calc.py", "unrelated.py"])

    def test_predictable_temp_name_symlink_is_never_followed(self):
        victim = self.outside / "victim.txt"; victim.write_text("precious")
        (self.proj / "pkg" / ".calc.py.codeguard.tmp").symlink_to(victim)  # the old fixed temp name
        apply_fix(self.plan(), confirm=self.yes, backup_root=self.backups)
        self.assertEqual(victim.read_text(), "precious")

    # ---- verification & rollback ------------------------------------------------------------
    def test_post_write_syntax_failure_rolls_back_exactly(self):
        plan = self.plan()
        with mock.patch("codeguard.core.patching.ast.parse", side_effect=SyntaxError("boom")):
            r = apply_fix(plan, confirm=self.yes, backup_root=self.backups)
        self.assertFalse(r.applied); self.assertIn("restored", r.verification)
        self.assertEqual(self.file.read_bytes(), SRC.encode())

    def test_verify_command_failure_rolls_back_and_success_keeps(self):
        r = apply_fix(self.plan(), confirm=self.yes, backup_root=self.backups,
                      verify_cmd=[sys.executable, "-c", "import sys; sys.exit(3)"])
        self.assertFalse(r.applied); self.assertEqual(self.file.read_bytes(), SRC.encode())
        r = apply_fix(self.plan(), confirm=self.yes, backup_root=self.backups, verify_cmd=[sys.executable, "-c", "pass"])
        self.assertTrue(r.applied); self.assertIn("literal_eval", self.file.read_text())

    def test_syntax_breaking_patch_never_reaches_disk(self):
        self.finding.fix = SuggestedFix("return eval(expr)", "return (((")
        with self.assertRaises(PatchError): self.plan()
        self.assertEqual(self.file.read_text(), SRC)

    # ---- encodings / newlines: unrelated bytes must not change ----------------------------------------
    def test_latin1_file_keeps_unrelated_bytes(self):
        raw = b"# caf\xe9 comment\nimport ast\n\n\ndef calc(expr):\n    return eval(expr)\n"
        self.file.write_bytes(raw)
        self.finding.start_line = self.finding.end_line = 6
        apply_fix(self.plan(), confirm=self.yes, backup_root=self.backups)
        self.assertEqual(self.file.read_bytes(), raw.replace(b"return eval(expr)", b"return ast.literal_eval(expr)"))

    def test_bom_and_crlf_preserved_and_mixed_newlines_refused(self):
        raw = b"\xef\xbb\xbf" + SRC.replace("\n", "\r\n").encode()
        self.file.write_bytes(raw)
        apply_fix(self.plan(), confirm=self.yes, backup_root=self.backups)
        self.assertEqual(self.file.read_bytes(), raw.replace(b"return eval(expr)", b"return ast.literal_eval(expr)"))
        self.file.write_bytes(b"import ast\r\n\r\n\r\ndef calc(expr):\n    return eval(expr)\r\n")  # mixed endings
        with self.assertRaisesRegex(PatchError, "mixed line endings"): self.plan()

    def test_no_fix_and_directory_targets_rejected(self):
        self.finding.fix = None
        with self.assertRaises(PatchError): self.plan()
        self.finding.fix = SuggestedFix("a", "b"); self.finding.file_path = "pkg"
        with self.assertRaises(PatchError): self.plan()


if __name__ == "__main__":
    unittest.main()


import stat as _stat


def mode(path) -> int:
    return _stat.S_IMODE(os.lstat(path).st_mode)


@unittest.skipIf(os.name == "nt", "POSIX permission bits do not apply on Windows (ACLs are inherited from the parent folder)")
class BackupPermissionTests(TmpDirTestCase):
    """Backups hold UNREDACTED original source: 0600 files in 0700 directories, byte-exact, symlink-safe."""

    def setUp(self):
        super().setUp()
        self.proj = self.tmp / "proj"; (self.proj / "pkg").mkdir(parents=True)
        self.file = self.proj / "pkg" / "calc.py"; self.file.write_text(SRC)
        self.finding = Finding(id="CG-1", title="eval", category=Category.SECURITY, severity=Severity.HIGH, confidence=0.9,
                               source=Source.AI, file_path="pkg/calc.py", start_line=5, end_line=5,
                               fix=SuggestedFix("return eval(expr)", "return ast.literal_eval(expr)"))

    def apply(self, backups, **kw):
        return apply_fix(plan_fix(self.finding, self.proj), confirm=lambda d: True, backup_root=backups, **kw)

    def with_umask(self, mask, fn):
        old = os.umask(mask)
        try:
            return fn()
        finally:
            os.umask(old)

    def assert_private_tree(self, backup_file, top):
        self.assertEqual(oct(mode(backup_file)), "0o600")
        d = backup_file.parent
        while d != top.parent:
            self.assertEqual(oct(mode(d)), "0o700", str(d)); d = d.parent
        for dirpath, dirs, files in os.walk(top):
            for n in dirs: self.assertEqual(oct(mode(Path(dirpath) / n)), "0o700")
            for n in files: self.assertEqual(oct(mode(Path(dirpath) / n)), "0o600")

    def test_new_backup_location_is_private_whatever_the_umask(self):
        for umask in (0o000, 0o022, 0o077):
            backups = self.tmp / f"new-{umask:o}" / "deep" / "bk"
            self.file.write_text(SRC)
            r = self.with_umask(umask, lambda: self.apply(backups))
            self.assertTrue(r.applied)
            self.assert_private_tree(r.backup_path, self.tmp / f"new-{umask:o}")
            self.assertEqual(r.backup_path.read_bytes(), SRC.encode())  # integrity: byte-exact original

    def test_backup_file_is_never_wider_than_0600_even_for_an_executable_original(self):
        self.file.chmod(0o755)
        r = self.with_umask(0, lambda: self.apply(self.tmp / "bk"))
        self.assertEqual(oct(mode(r.backup_path)), "0o600")
        self.assertEqual(oct(mode(self.file)), "0o755")  # the patched file keeps ITS permissions

    def test_preexisting_empty_backup_root_is_tightened(self):
        root = self.tmp / "bk"; root.mkdir(); root.chmod(0o755)
        r = self.apply(root)
        self.assertEqual(oct(mode(root)), "0o700"); self.assert_private_tree(r.backup_path, root)

    def test_backups_written_by_older_versions_are_hardened_with_content_preserved(self):
        root = self.tmp / "bk"; old = root / "20260101T000000000000Z" / "pkg"; old.mkdir(parents=True)
        (old / "x.py").write_bytes(b"old backup\n")
        for d in (root, root / "20260101T000000000000Z", old): d.chmod(0o755)        # the reported state: 0755 / 0644
        (old / "x.py").chmod(0o644)
        r = self.apply(root)
        self.assertEqual(oct(mode(old / "x.py")), "0o600"); self.assertEqual(oct(mode(old)), "0o700")
        self.assertEqual(oct(mode(root)), "0o700"); self.assertEqual((old / "x.py").read_bytes(), b"old backup\n")
        self.assert_private_tree(r.backup_path, root)

    def test_preexisting_shared_directory_is_not_chmodded_but_the_backup_is_still_private(self):
        root = self.tmp / "shared"; root.mkdir(); root.chmod(0o755); (root / "someone-elses.txt").write_text("keep")
        r = self.apply(root)
        self.assertEqual(oct(mode(root)), "0o755")                                   # not ours to restrict
        self.assertEqual(oct(mode(r.backup_path.parent)), "0o700"); self.assertEqual(oct(mode(r.backup_path)), "0o600")
        self.assertTrue(any("accessible to other users" in n for n in r.notes))
        self.assertEqual((root / "someone-elses.txt").read_text(), "keep")

    def test_backup_root_that_is_a_symlink_is_refused(self):
        real = self.tmp / "real"; real.mkdir(); link = self.tmp / "bk"; link.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(PatchError, "symlink"): self.apply(link)
        self.assertEqual(os.listdir(real), []); self.assertEqual(self.file.read_text(), SRC)  # nothing written, file untouched

    def test_symlink_anywhere_in_the_backup_path_is_refused(self):
        real = self.tmp / "real"; real.mkdir(); (self.tmp / "lnk").symlink_to(real, target_is_directory=True)
        for p in (self.tmp / "lnk" / "bk", self.tmp / "lnk" / "a" / "b"):
            with self.assertRaisesRegex(PatchError, "symlink"): self.apply(p)
        self.assertEqual(os.listdir(real), [])

    def test_backup_root_that_is_a_file_is_refused(self):
        f = self.tmp / "afile"; f.write_text("x")
        with self.assertRaises(PatchError): self.apply(f)

    def test_failed_backup_aborts_before_the_project_file_is_touched(self):
        link = self.tmp / "bk"; link.symlink_to(self.tmp, target_is_directory=True)
        with self.assertRaises(PatchError): self.apply(link)
        self.assertEqual(self.file.read_bytes(), SRC.encode())

    def test_no_copy_of_the_original_source_exists_outside_target_and_backup(self):
        backups = self.tmp / "bk"
        r = self.with_umask(0, lambda: self.apply(backups))
        holders = sorted(str(p.relative_to(self.tmp)) for p in self.tmp.rglob("*") if p.is_file() and b"return eval(expr)" in p.read_bytes())
        self.assertEqual(holders, [str(r.backup_path.relative_to(self.tmp))])  # only the private backup keeps the original
        self.assertFalse([p for p in self.tmp.rglob("*") if p.name.endswith(".tmp")])  # no temp files left behind

    def test_rollback_still_works_and_the_backup_stays_private(self):
        r = self.with_umask(0, lambda: self.apply(self.tmp / "bk", verify_cmd=[sys.executable, "-c", "import sys; sys.exit(1)"]))
        self.assertFalse(r.applied); self.assertEqual(self.file.read_bytes(), SRC.encode())
        self.assertEqual(oct(mode(r.backup_path)), "0o600")

    def test_two_backups_in_the_same_microsecond_do_not_collide(self):
        from codeguard.core import patching
        fixed = mock.MagicMock(); fixed.now.return_value = patching.datetime(2026, 1, 1, tzinfo=patching.timezone.utc)
        with mock.patch.object(patching, "datetime", fixed):
            root = self.tmp / "bk"; root.mkdir()
            a = patching._write_backup(root, "pkg/a.py", b"one"); b = patching._write_backup(root, "pkg/a.py", b"two")
        self.assertNotEqual(a, b); self.assertEqual((a.read_bytes(), b.read_bytes()), (b"one", b"two"))
