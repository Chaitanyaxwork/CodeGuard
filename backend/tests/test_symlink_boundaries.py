"""Symlink boundary protection — including the exact reported attack (a symlinked PARENT directory)."""
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from codeguard.core.orchestrator import Orchestrator, ScanRequest
from codeguard.core.pathsafety import vet_user_path
from codeguard.scanner.file_discovery import SourceFile, discover_files, read_source
from codeguard.scanner.git_analyzer import changed_files

from .helpers import TmpDirTestCase, make_config

EVIL = "import os\nos.system('echo ' + input())\npassword = 'hunter2hunter2'\n"


class BoundaryBase(TmpDirTestCase):
    """    project/
               ok.py
               linked  -> ../outside        (symlinked directory INSIDE the project)
           outside/
               secret.py
    """

    def setUp(self):
        super().setUp()
        self.outside = self.tmp / "outside"; self.outside.mkdir()
        (self.outside / "secret.py").write_text(EVIL)
        self.proj = self.tmp / "project"; self.proj.mkdir()
        (self.proj / "ok.py").write_text("x = 1\n")
        (self.proj / "linked").symlink_to(self.outside, target_is_directory=True)

    def discover(self, *targets):
        res = discover_files([Path(t) if not isinstance(t, Path) else t for t in targets], make_config())
        return [f.rel_path for f in res.files], res


class ReportedAttackTests(BoundaryBase):
    """`codeguard scan project/linked/secret.py --no-ai` must NOT scan the file outside the project."""

    def test_exact_reported_scenario_discovery(self):
        files, res = self.discover(self.proj / "linked" / "secret.py")
        self.assertEqual(files, [])  # the external file is not in scope
        self.assertEqual(len(res.skipped), 1)
        self.assertIn("passes through symlink 'linked'", res.skipped[0].reason)

    def test_exact_reported_scenario_full_scan_reads_nothing_external(self):
        res = Orchestrator(make_config()).scan(ScanRequest([self.proj / "linked" / "secret.py"], use_ai=False))
        self.assertEqual((res.files, res.findings), ([], []))  # no 'os.system' / hardcoded-password findings from outside
        self.assertTrue(any("Nothing was scanned" in w for w in res.warnings))
        self.assertNotIn(str(self.tmp), " ".join(s.path + s.reason for s in res.skipped))  # no absolute paths in reports

    def test_exact_reported_scenario_via_cli_commands_layer(self):
        from codeguard.cli import commands
        res, _ = commands.run_scan([self.proj / "linked" / "secret.py"], no_ai=True, config=make_config())
        self.assertEqual(res.findings, [])

    def test_relative_path_form_of_the_attack(self):
        old = os.getcwd(); os.chdir(self.proj)
        try:
            for target in ("linked/secret.py", "./linked/secret.py", "linked", "../project/linked/secret.py"):
                files, res = self.discover(target)
                self.assertEqual(files, [], target); self.assertTrue(res.skipped, target)
            self.assertEqual(self.discover("ok.py")[0], ["ok.py"])      # legitimate relative paths still work
            self.assertEqual(self.discover(".")[0], ["ok.py"])
            self.assertEqual(self.discover("../project/ok.py")[0], ["ok.py"])
        finally:
            os.chdir(old)

    def test_dotdot_cannot_be_used_to_step_around_a_link(self):
        files, res = self.discover(self.proj / "linked" / ".." / "project" / "ok.py")
        self.assertEqual(files, [])  # 'linked/..' is evaluated physically (outside/..), never lexically

    def test_trailing_slash_and_dot_segments_do_not_hide_the_link(self):
        for t in (str(self.proj / "linked") + "/", str(self.proj / "linked" / "."), str(self.proj / "." / "linked" / "secret.py")):
            self.assertEqual(self.discover(t)[0], [], t)


class SymlinkKindsTests(BoundaryBase):
    def test_direct_file_symlink(self):
        link = self.tmp / "direct.py"; link.symlink_to(self.outside / "secret.py")
        files, res = self.discover(link)
        self.assertEqual((files, res.skipped[0].path, res.skipped[0].kind), ([], "direct.py", "file"))

    def test_direct_directory_symlink(self):
        link = self.tmp / "dirlink"; link.symlink_to(self.outside, target_is_directory=True)
        files, res = self.discover(link)
        self.assertEqual((files, res.skipped[0].path, res.skipped[0].kind), ([], "dirlink/", "directory"))

    def test_nested_symlinked_directory_inside_project(self):
        (self.proj / "pkg" / "deep").mkdir(parents=True); (self.proj / "pkg" / "deep" / "m.py").write_text("y = 2\n")
        (self.proj / "pkg" / "deep" / "evil").symlink_to(self.outside, target_is_directory=True)
        (self.proj / "pkg" / "evil_file.py").symlink_to(self.outside / "secret.py")
        files, res = self.discover(self.proj)
        self.assertEqual(files, ["ok.py", "pkg/deep/m.py"])  # legitimate files are still found, nothing external
        paths = {s.path for s in res.skipped}
        self.assertTrue({"linked/", "pkg/deep/evil/", "pkg/evil_file.py"} <= paths)

    def test_file_reached_through_symlinked_parent_directory(self):
        (self.outside / "sub").mkdir(); (self.outside / "sub" / "m.py").write_text(EVIL)
        files, res = self.discover(self.proj / "linked" / "sub" / "m.py")
        self.assertEqual(files, []); self.assertIn("linked", res.skipped[0].reason)

    def test_symlink_in_the_middle_of_a_deep_path(self):
        (self.proj / "a" / "b").mkdir(parents=True)
        (self.proj / "a" / "b" / "mid").symlink_to(self.outside, target_is_directory=True)
        files, res = self.discover(self.proj / "a" / "b" / "mid" / "secret.py")
        self.assertEqual(files, []); self.assertIn("'mid'", res.skipped[0].reason)

    def test_broken_symlinks_are_skipped_not_errors(self):
        (self.tmp / "gone.py").symlink_to(self.tmp / "nowhere.py")
        (self.tmp / "gonedir").symlink_to(self.tmp / "nowhere", target_is_directory=True)
        for t in (self.tmp / "gone.py", self.tmp / "gonedir", self.tmp / "gonedir" / "x.py"):
            files, res = self.discover(t)
            self.assertEqual((files, len(res.skipped)), ([], 1), t)
        (self.proj / "dangling.py").symlink_to(self.tmp / "nowhere.py")
        files, res = self.discover(self.proj)
        self.assertEqual(files, ["ok.py"]); self.assertIn("dangling.py", {s.path for s in res.skipped})

    def test_multiple_targets_with_different_symlink_boundaries(self):
        real = self.tmp / "real"; real.mkdir(); (real / "r.py").write_text("z = 3\n")
        direct = self.tmp / "direct.py"; direct.symlink_to(self.outside / "secret.py")
        files, res = self.discover(real, self.proj / "ok.py", direct, self.proj / "linked" / "secret.py", self.proj / "linked")
        self.assertEqual({Path(f).name for f in files}, {"r.py", "ok.py"})
        self.assertNotIn("secret.py", {Path(f).name for f in files})
        self.assertEqual(len(res.skipped), 3)                                     # one report per rejected target
        self.assertEqual(len({s.path for s in res.skipped}), 3)

    def test_all_targets_rejected_is_a_clean_empty_result(self):
        files, res = self.discover(self.proj / "linked" / "secret.py", self.proj / "linked")
        self.assertEqual(files, []); self.assertEqual(len(res.skipped), 2)

    def test_missing_path_is_still_an_error(self):
        from codeguard.core.exceptions import FileReadError
        with self.assertRaises(FileReadError): self.discover(self.tmp / "nope" / "x.py")


class SystemAliasTests(TmpDirTestCase):
    """macOS-style aliases (/tmp -> private/tmp) are accepted ONLY when root-owned and directly under '/'.

    Simulated with a fake filesystem root because the real '/' cannot be modified. This verifies the policy
    logic on every platform; it is NOT a test on a real macOS machine.
    """

    def setUp(self):
        super().setUp()
        self.fake = Path(os.path.realpath(self.tmp)) / "fakeroot"
        (self.fake / "private" / "tmp" / "proj").mkdir(parents=True)
        (self.fake / "private" / "tmp" / "proj" / "a.py").write_text("x = 1\n")
        (self.fake / "tmp").symlink_to("private/tmp")  # relative link, exactly like macOS

    def vet(self, rel, owner=lambda st: True, anchor=None):
        return vet_user_path(rel, cwd=self.fake, fs_anchor=anchor or self.fake, trusted_owner=owner)

    def test_root_owned_alias_directly_under_root_is_accepted_and_expanded(self):
        v = self.vet("tmp/proj/a.py")
        self.assertTrue(v.ok, v); self.assertEqual(v.path, self.fake / "private" / "tmp" / "proj" / "a.py")

    def test_same_alias_owned_by_a_normal_user_is_rejected(self):
        v = self.vet("tmp/proj/a.py", owner=lambda st: False)
        self.assertEqual((v.ok, v.link), (False, "tmp"))

    def test_alias_below_the_top_level_is_never_trusted(self):
        (self.fake / "private" / "alias").symlink_to("tmp")
        v = self.vet("private/alias/proj/a.py")
        self.assertEqual((v.ok, v.link), (False, "alias"))

    def test_alias_as_the_final_target_is_rejected(self):
        v = self.vet("tmp")
        self.assertEqual((v.ok, v.link, v.link_is_final), (False, "tmp", True))

    def test_user_created_link_under_a_real_tmp_dir_is_rejected_even_when_running_as_root(self):
        # default owner check (root_owned) + the real '/' anchor: a link at depth > 1 must never qualify
        (self.fake / "private" / "tmp" / "proj" / "evil").symlink_to(self.fake / "private")
        v = vet_user_path(self.fake / "private" / "tmp" / "proj" / "evil" / "x.py")
        self.assertEqual((v.ok, v.link), (False, "evil"))

    def test_real_system_temp_directory_scans_normally(self):
        # whatever this OS's temp dir is (/tmp on Linux, /var/folders/... behind the /var alias on macOS)
        res = discover_files([self.fake / "private" / "tmp" / "proj"], make_config())
        self.assertEqual([f.rel_path for f in res.files], ["a.py"])


class ReplacedBetweenDiscoveryAndReadingTests(BoundaryBase):
    def discovered(self, rel):
        res = discover_files([self.proj], make_config())
        return next(f for f in res.files if f.rel_path == rel), res.root

    def test_file_swapped_for_a_symlink_after_discovery_is_refused(self):
        sf, root = self.discovered("ok.py")
        (self.proj / "ok.py").unlink(); (self.proj / "ok.py").symlink_to(self.outside / "secret.py")
        from codeguard.core.exceptions import FileReadError
        with self.assertRaisesRegex(FileReadError, "symlink"): read_source(sf.path, 10_000, root)

    def test_parent_directory_swapped_for_a_symlink_after_discovery_is_refused(self):
        (self.proj / "pkg").mkdir(); (self.proj / "pkg" / "m.py").write_text("safe = 1\n")
        (self.outside / "m.py").write_text(EVIL)
        sf, root = self.discovered("pkg/m.py")
        shutil.rmtree(self.proj / "pkg"); (self.proj / "pkg").symlink_to(self.outside, target_is_directory=True)
        from codeguard.core.exceptions import FileReadError
        with self.assertRaisesRegex(FileReadError, "symlink"): read_source(sf.path, 10_000, root)

    def test_end_to_end_swap_during_a_scan_never_reads_the_external_file(self):
        (self.proj / "pkg").mkdir(); (self.proj / "pkg" / "m.py").write_text("safe = 1\n")
        (self.outside / "m.py").write_text(EVIL)
        swapped = []

        def attacker(stage, cur, total, msg):  # runs after discovery, right before the file is read
            if stage == "files" and msg == "pkg/m.py" and not swapped:
                shutil.rmtree(self.proj / "pkg"); (self.proj / "pkg").symlink_to(self.outside, target_is_directory=True)
                swapped.append(1)

        res = Orchestrator(make_config(), progress=attacker).scan(ScanRequest([self.proj], use_ai=False))
        self.assertTrue(swapped)
        self.assertFalse([f for f in res.findings if f.file_path == "pkg/m.py"])      # EVIL was never analysed
        self.assertTrue(any(s.path == "pkg/m.py" and "symlink" in s.reason for s in res.skipped))  # and it is reported

    def test_without_root_only_the_final_component_is_protected(self):
        # documents the limit of the legacy signature: callers should always pass root
        (self.proj / "pkg").mkdir(); (self.proj / "pkg" / "m.py").write_text("safe = 1\n")
        link = self.proj / "late.py"; link.symlink_to(self.outside / "secret.py")
        from codeguard.core.exceptions import FileReadError
        with self.assertRaises(FileReadError): read_source(link, 10_000)


class OtherBoundaryTests(TmpDirTestCase):
    def test_unreadable_directories_are_reported_not_silently_skipped(self):
        (self.tmp / "ok.py").write_text("x = 1\n")

        def fake_walk(top, followlinks=False, onerror=None):
            onerror(PermissionError(13, "Permission denied", str(Path(top) / "locked")))
            yield str(top), [], ["ok.py"]

        with mock.patch("codeguard.scanner.file_discovery.os.walk", fake_walk):
            res = discover_files([self.tmp], make_config())
        self.assertEqual([f.rel_path for f in res.files], ["ok.py"])
        self.assertTrue(any(s.path == "locked/" and "cannot read directory" in s.reason for s in res.skipped))

    def test_git_changed_symlink_and_symlinked_dir_in_diff_output_are_skipped(self):
        from codeguard.scanner.file_discovery import classify_file
        out = self.tmp / "out"; out.mkdir(); (out / "s.py").write_text(EVIL)
        proj = self.tmp / "p"; proj.mkdir(); (proj / "d").symlink_to(out, target_is_directory=True)
        res = classify_file(proj / "d" / "s.py", proj, make_config())  # a path claimed to be inside the repo
        self.assertIn("symlinked directory 'd'", res.reason)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_repository_config_cannot_make_git_execute_programs(self):
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        git = lambda *a: subprocess.run(["git", *a], cwd=self.tmp, check=True, capture_output=True, env=env)
        git("init", "-q"); (self.tmp / "a.py").write_text("a = 1\n"); git("add", "."); git("commit", "-qm", "i")
        marker = self.tmp / "PWNED"
        hook = self.tmp.parent / (self.tmp.name + "-hook.sh")
        hook.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n"); hook.chmod(0o755); self.addCleanup(hook.unlink)
        git("config", "core.fsmonitor", str(hook)); (self.tmp / "a.py").write_text("a = 2\n")
        subprocess.run(["git", "diff", "--no-ext-diff", "--no-textconv"], cwd=self.tmp, capture_output=True, env=env)
        if not marker.exists():
            self.skipTest("this git version does not run core.fsmonitor for 'git diff'; nothing to prove")
        marker.unlink()                                     # baseline proven: plain git DOES execute the repo's program
        _, changes = changed_files(self.tmp)
        self.assertEqual(changes, {"a.py": [(1, 1)]})
        self.assertFalse(marker.exists(), "scanning a repository executed a program named in its own config")


if __name__ == "__main__":
    unittest.main()
