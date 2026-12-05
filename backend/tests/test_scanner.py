import os
import subprocess
import unittest
from pathlib import Path

from codeguard.core.exceptions import FileReadError, GitError
from codeguard.scanner.chunker import chunk_lines
from codeguard.scanner.file_discovery import discover_files, is_sensitive, read_source
from codeguard.scanner.git_analyzer import changed_files, parse_unified_diff, validate_ref
from codeguard.scanner.language_detection import detect_language

from .helpers import TmpDirTestCase, make_config


class DiscoveryTests(TmpDirTestCase):
    def test_discovers_supported_files_recursively(self):
        self.write("a.py"); self.write("pkg/b.js"); self.write("pkg/deep/C.java"); self.write("x.c"); self.write("y.cpp")
        res = discover_files([self.tmp], make_config())
        self.assertEqual([f.rel_path for f in res.files], ["a.py", "pkg/b.js", "pkg/deep/C.java", "x.c", "y.cpp"])

    def test_excluded_directories_are_pruned_and_reported(self):
        self.write("src/ok.py"); self.write("node_modules/lib/x.js"); self.write(".venv/lib/y.py"); self.write("build/z.py")
        res = discover_files([self.tmp], make_config())
        self.assertEqual([f.rel_path for f in res.files], ["src/ok.py"])
        dirs = {s.path for s in res.skipped if s.kind == "directory"}
        self.assertTrue({"node_modules/", ".venv/", "build/"} <= dirs)

    def test_sensitive_files_never_scanned_and_reported(self):
        for name in (".env", ".env.production", "server.pem", "id_rsa", "credentials.json", "my-secret-config.yaml"):
            self.write(name, "TOKEN=abc\n")
        self.write("credentials.py", "x = 1\n")  # real source code must still be scanned
        res = discover_files([self.tmp], make_config())
        self.assertEqual([f.rel_path for f in res.files], ["credentials.py"])
        reasons = {s.path: s.reason for s in res.skipped}
        self.assertIn("sensitive", reasons[".env"])
        self.assertIn("sensitive", reasons["server.pem"])
        self.assertTrue(is_sensitive("service-account-prod.json"))

    def test_explicit_sensitive_file_is_refused(self):
        p = self.write(".env", "SECRET=1\n")
        res = discover_files([p], make_config())
        self.assertEqual(res.files, [])
        self.assertIn("sensitive", res.skipped[0].reason)

    def test_size_limit_unsupported_symlink_and_empty(self):
        self.write("big.py", "x = 1\n" * 500)
        self.write("notes.md", "# hi"); self.write("empty.py", "")
        real = self.write("real.py")
        (self.tmp / "link.py").symlink_to(real)
        res = discover_files([self.tmp], make_config(max_file_bytes=1024))
        reasons = {s.path: s.reason for s in res.skipped}
        self.assertIn("size limit", reasons["big.py"])
        self.assertEqual(reasons["notes.md"], "unsupported file type")
        self.assertEqual(reasons["empty.py"], "empty file")
        self.assertEqual(reasons["link.py"], "symlink not followed")
        self.assertEqual([f.rel_path for f in res.files], ["real.py"])

    def test_user_exclusion_globs(self):
        self.write("a.py"); self.write("gen/auto_pb2.py")
        res = discover_files([self.tmp], make_config(exclude_globs=["*_pb2.py"]))
        self.assertEqual([f.rel_path for f in res.files], ["a.py"])
        self.assertTrue(any("exclusion pattern" in s.reason for s in res.skipped))

    def test_missing_path_raises(self):
        with self.assertRaises(FileReadError):
            discover_files([self.tmp / "nope"], make_config())

    def test_best_effort_languages_can_be_disabled(self):
        self.write("a.rb", "puts 1\n")
        self.assertEqual(len(discover_files([self.tmp], make_config()).files), 1)
        self.assertEqual(len(discover_files([self.tmp], make_config(include_best_effort_languages=False)).files), 0)


class SymlinkPolicyTests(TmpDirTestCase):
    """Symlinks are never followed or scanned — as scan targets or inside a project. No exceptions."""

    def setUp(self):
        super().setUp()
        self.ext = self.tmp / "external"; self.ext.mkdir()
        self.secret = self.ext / "secret.py"; self.secret.write_text("password = 'hunter2hunter2'\n")
        self.proj = self.tmp / "proj"; self.proj.mkdir()
        self.write("proj/ok.py", "x = 1\n")

    def scan_files(self, *targets):
        res = discover_files([Path(t) for t in targets], make_config())
        return [f.rel_path for f in res.files], res

    def test_direct_file_symlink_target_is_skipped_not_followed(self):
        link = self.tmp / "link.py"; link.symlink_to(self.secret)
        files, res = self.scan_files(link)
        self.assertEqual(files, [])
        self.assertEqual([(s.path, "symlink" in s.reason) for s in res.skipped], [("link.py", True)])

    def test_direct_directory_symlink_target_is_skipped_not_followed(self):
        link = self.tmp / "dirlink"; link.symlink_to(self.ext, target_is_directory=True)
        files, res = self.scan_files(link)
        self.assertEqual(files, []); self.assertEqual(res.skipped[0].path, "dirlink/"); self.assertIn("symlink", res.skipped[0].reason)

    def test_directory_symlink_with_trailing_slash_is_still_a_link(self):
        link = self.tmp / "dirlink"; link.symlink_to(self.ext, target_is_directory=True)
        files, _ = self.scan_files(str(link) + "/")
        self.assertEqual(files, [])

    def test_broken_symlink_target_is_skipped_not_an_error(self):
        link = self.tmp / "broken.py"; link.symlink_to(self.tmp / "nowhere.py")
        files, res = self.scan_files(link)
        self.assertEqual((files, len(res.skipped)), ([], 1))

    def test_symlinks_inside_project_are_skipped_and_reported(self):
        (self.proj / "flink.py").symlink_to(self.secret)
        (self.proj / "dlink").symlink_to(self.ext, target_is_directory=True)
        files, res = self.scan_files(self.proj)
        self.assertEqual(files, ["ok.py"])  # the external file never enters scope, legit files still found
        reasons = {s.path: s.reason for s in res.skipped}
        self.assertIn("symlink", reasons["flink.py"]); self.assertIn("symlinked directory", reasons["dlink/"])

    def test_symlink_to_file_inside_project_is_not_a_duplicate_scan(self):
        (self.proj / "alias.py").symlink_to(self.proj / "ok.py")
        files, res = self.scan_files(self.proj)
        self.assertEqual(files, ["ok.py"]); self.assertIn("alias.py", [s.path for s in res.skipped])

    def test_mixed_targets_only_real_ones_are_scanned(self):
        link = self.tmp / "link.py"; link.symlink_to(self.secret)
        files, res = self.scan_files(self.proj / "ok.py", link)
        self.assertEqual(files, ["ok.py"]); self.assertEqual([s.path for s in res.skipped], ["link.py"])

    def test_end_to_end_scan_of_a_symlink_never_reads_the_external_file(self):
        from codeguard.core.orchestrator import Orchestrator, ScanRequest
        link = self.tmp / "link.py"; link.symlink_to(self.secret)
        res = Orchestrator(make_config()).scan(ScanRequest([link], use_ai=False))
        self.assertEqual((res.files, res.findings), ([], []))
        self.assertTrue(any("symlink" in s.reason for s in res.skipped))

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "platform has no O_NOFOLLOW")
    def test_read_source_refuses_a_link_swapped_in_after_discovery(self):
        link = self.tmp / "late.py"; link.symlink_to(self.secret)
        with self.assertRaises(FileReadError): read_source(link, 10_000)

    def test_git_changed_symlink_is_skipped(self):
        from codeguard.scanner.file_discovery import classify_file
        link = self.proj / "g.py"; link.symlink_to(self.secret)
        res = classify_file(link, self.proj, make_config())
        self.assertEqual(res.reason, "symlink not followed")


class LanguageTests(TmpDirTestCase):
    def test_extensions_and_support_levels(self):
        cases = {"a.py": ("python", "ast"), "a.tsx": ("typescript", "pattern"), "A.java": ("java", "pattern"),
                 "a.h": ("c", "pattern"), "a.hpp": ("cpp", "pattern"), "a.go": ("go", "best-effort")}
        for name, (lang, support) in cases.items():
            d = detect_language(Path(name))
            self.assertEqual((d.name, d.support), (lang, support), name)
        self.assertIsNone(detect_language(Path("a.txt")))

    def test_shebang(self):
        self.assertEqual(detect_language(Path("tool"), "#!/usr/bin/env python3\n").name, "python")
        self.assertEqual(detect_language(Path("tool"), "#!/usr/bin/env node\n").name, "javascript")
        self.assertIsNone(detect_language(Path("tool"), "just text"))


class ReadSourceTests(TmpDirTestCase):
    def test_crlf_normalised_and_reported(self):
        p = self.tmp / "w.py"; p.write_bytes(b"a = 1\r\nb = 2\r\n")
        s = read_source(p, 1000)
        self.assertEqual(s.lines, ["a = 1", "b = 2"]); self.assertEqual(s.newline, "\r\n")

    def test_latin1_fallback_and_bom(self):
        p = self.tmp / "l.py"; p.write_bytes("x = 'caf\xe9'\n".encode("latin-1"))
        self.assertIn("latin-1", read_source(p, 1000).encoding)
        q = self.tmp / "b.py"; q.write_bytes(b"\xef\xbb\xbfx = 1\n")
        self.assertEqual(read_source(q, 1000).lines, ["x = 1"])

    def test_binary_and_oversize_rejected(self):
        p = self.tmp / "bin.py"; p.write_bytes(b"abc\x00def")
        with self.assertRaises(FileReadError): read_source(p, 1000)
        q = self.write("big.py", "x" * 2000)
        with self.assertRaises(FileReadError): read_source(q, 1000)


class ChunkerTests(unittest.TestCase):
    def test_small_file_single_chunk(self):
        ch = chunk_lines(["a", "b", "c"], 100, 5)
        self.assertEqual([(c.start_line, c.end_line) for c in ch], [(1, 3)])

    def test_empty(self):
        self.assertEqual(chunk_lines([]), [])

    def test_coverage_overlap_and_line_mapping(self):
        lines = [f"line {i}" if i % 13 else "" for i in range(1, 501)]
        chunks = chunk_lines(lines, 60, 6)
        covered = set()
        for c in chunks:
            self.assertLessEqual(c.end_line - c.start_line + 1, 60)
            for n in range(c.start_line, c.end_line + 1):
                self.assertEqual(c.line_at(n), lines[n - 1])  # original line numbers are preserved
                covered.add(n)
        self.assertEqual(covered, set(range(1, 501)))
        for a, b in zip(chunks, chunks[1:]):
            self.assertLessEqual(b.start_line, a.end_line + 1)  # no gaps
            self.assertGreater(b.start_line, a.start_line)      # always progresses

    def test_character_budget_and_long_lines(self):
        lines = ["x" * 5000] * 10
        chunks = chunk_lines(lines, 100, 0, max_chars=6000)
        self.assertTrue(all(len("\n".join(c.lines)) <= 6000 + 200 for c in chunks))
        self.assertEqual(sorted({n for c in chunks for n in range(c.start_line, c.end_line + 1)}), list(range(1, 11)))

    def test_invalid_params(self):
        with self.assertRaises(ValueError): chunk_lines(["a"], 10, 10)


class GitTests(TmpDirTestCase):
    def _git(self, *args):
        subprocess.run(["git", *args], cwd=self.tmp, check=True, capture_output=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                            "GIT_COMMITTER_EMAIL": "t@t"})

    def setUp(self):
        super().setUp()
        self._git("init", "-q")
        self.write("a.py", "\n".join(f"l{i} = {i}" for i in range(1, 11)) + "\n")
        self.write("b.py", "x = 1\n")
        self._git("add", "."); self._git("commit", "-qm", "init")

    def test_unstaged_and_staged_ranges(self):
        a = self.tmp / "a.py"
        a.write_text(a.read_text().replace("l3 = 3", "l3 = 33").replace("l8 = 8", "l8 = 88\nextra = 1"))
        root, ch = changed_files(self.tmp)
        self.assertEqual(ch["a.py"], [(3, 3), (8, 9)])
        self.assertNotIn("b.py", ch)
        self._git("add", "a.py")
        self.assertEqual(changed_files(self.tmp)[1], {})
        self.assertEqual(changed_files(self.tmp, staged=True)[1]["a.py"], [(3, 3), (8, 9)])

    def test_base_ref_and_option_injection_rejected(self):
        (self.tmp / "b.py").write_text("x = 2\n")
        self._git("commit", "-qam", "second")
        self.assertIn("b.py", changed_files(self.tmp, base="HEAD~1")[1])
        for bad in ("--output=/tmp/pwn", "-p", "a b", "x;y", ""):
            with self.assertRaises(GitError): validate_ref(bad)

    def test_not_a_repo(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, self.assertRaises(GitError):
            changed_files(Path(d))

    def test_parse_diff_ignores_deletions_and_deleted_files(self):
        diff = "+++ b/f.py\n@@ -5,2 +5,0 @@\n-a\n-b\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n+++ b/g.py\n@@ -0,0 +1,3 @@\n"
        self.assertEqual(parse_unified_diff(diff), {"f.py": [], "g.py": [(1, 3)]})


if __name__ == "__main__":
    unittest.main()
