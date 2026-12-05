import os
import sqlite3
import stat
import threading
import unittest
from pathlib import Path

from codeguard.storage import Database, MIGRATIONS, ScanRepository, SchemaError

from .helpers import TmpDirTestCase


def mode(p):
    return oct(stat.S_IMODE(os.lstat(p).st_mode))


def scan(i, status="completed", **kw):
    return {"id": f"sc_{i}", "status": status, "mode": "full", "target_path": "/x", "created_at": f"2026-01-01T00:00:{i:02d}Z", **kw}


class DatabaseFileTests(TmpDirTestCase):
    def test_new_database_is_private_whatever_the_umask(self):
        old = os.umask(0)
        try:
            db = Database(self.tmp / "new" / "deep" / "cg.db"); db.initialize()
        finally:
            os.umask(old)
        self.assertEqual((mode(self.tmp / "new" / "deep"), mode(self.tmp / "new" / "deep" / "cg.db")), ("0o700", "0o600"))
        self.assertEqual(db.schema_version(), max(v for v, _, _ in MIGRATIONS))

    def test_existing_wide_database_is_tightened_and_existing_dir_left_alone(self):
        d = self.tmp / "d"; d.mkdir(); d.chmod(0o755); f = d / "cg.db"; f.write_bytes(b""); f.chmod(0o644)
        Database(f).initialize()
        self.assertEqual((mode(f), mode(d)), ("0o600", "0o755"))

    def test_symlinked_database_or_directory_is_refused(self):
        real = self.tmp / "real.db"; real.write_bytes(b""); (self.tmp / "ln.db").symlink_to(real)
        with self.assertRaises(SchemaError): Database(self.tmp / "ln.db").initialize()
        (self.tmp / "realdir").mkdir(); (self.tmp / "lndir").symlink_to(self.tmp / "realdir", target_is_directory=True)
        with self.assertRaises(SchemaError): Database(self.tmp / "lndir" / "cg.db").initialize()
        self.assertEqual(os.listdir(self.tmp / "realdir"), [])

    def test_non_database_and_newer_schema_are_refused_untouched(self):
        junk = self.tmp / "junk.db"; junk.write_bytes(b"this is not sqlite at all" * 50)
        with self.assertRaises(SchemaError): Database(junk).initialize()
        self.assertEqual(junk.read_bytes()[:10], b"this is no")
        newer = self.tmp / "new.db"; c = sqlite3.connect(newer); c.execute("CREATE TABLE t (x)"); c.execute("INSERT INTO t VALUES (1)"); c.execute("PRAGMA user_version = 99"); c.commit(); c.close()
        with self.assertRaisesRegex(SchemaError, "newer CodeGuard"): Database(newer).initialize()
        c = sqlite3.connect(newer); self.assertEqual((c.execute("SELECT x FROM t").fetchone()[0], c.execute("PRAGMA user_version").fetchone()[0]), (1, 99)); c.close()


class MigrationTests(TmpDirTestCase):
    V2 = (2, "add note column", "ALTER TABLE scans ADD COLUMN note TEXT; CREATE INDEX idx_note ON scans(note)")

    def test_upgrade_backs_up_first_applies_in_order_and_records_history(self):
        path = self.tmp / "cg.db"; db = Database(path); ScanRepository(db).create_scan(scan(1))
        db2 = Database(path, [*MIGRATIONS, self.V2]); db2.initialize()
        self.assertEqual(db2.schema_version(), 2)
        with db2.read() as c:
            self.assertEqual([r[0] for r in c.execute("SELECT version FROM schema_migrations ORDER BY version")], [1, 2])
            self.assertEqual(c.execute("SELECT id, note FROM scans").fetchone()[:], ("sc_1", None))        # data survived
        bak = self.tmp / "cg.db.premigrate-v1.bak"
        self.assertTrue(bak.exists()); self.assertEqual(mode(bak), "0o600")
        b = sqlite3.connect(bak); self.assertEqual(b.execute("PRAGMA user_version").fetchone()[0], 1); self.assertEqual(b.execute("SELECT count(*) FROM scans").fetchone()[0], 1); b.close()

    def test_failed_migration_rolls_back_completely(self):
        path = self.tmp / "cg.db"; ScanRepository(Database(path)).create_scan(scan(1))
        bad = (2, "broken", "ALTER TABLE scans ADD COLUMN ok_col TEXT; ALTER TABLE no_such_table ADD COLUMN x TEXT")
        with self.assertRaisesRegex(SchemaError, "rolled back"): Database(path, [*MIGRATIONS, bad]).initialize()
        c = sqlite3.connect(path)
        self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], 1)                               # still v1
        self.assertNotIn("ok_col", [r[1] for r in c.execute("PRAGMA table_info(scans)")])                  # first statement undone too
        self.assertEqual(c.execute("SELECT count(*) FROM scans").fetchone()[0], 1); c.close()

    def test_initialising_twice_is_idempotent_and_makes_no_extra_backups(self):
        path = self.tmp / "cg.db"; Database(path).initialize(); Database(path).initialize()
        self.assertEqual([p.name for p in self.tmp.iterdir() if "premigrate" in p.name], [])


class RepositoryTests(TmpDirTestCase):
    def setUp(self):
        super().setUp(); self.db = Database(self.tmp / "d" / "cg.db"); self.repo = ScanRepository(self.db)

    def finding(self, fid, sev="HIGH", **kw):
        return {"finding_id": fid, "severity": sev, "category": "security", "source": "static", "file_path": "a.py", "start_line": 1,
                "end_line": 1, "confidence": 0.5, "title": fid, "data": {"local_id": fid, "explanation": "x"}, **kw}

    def test_transaction_rolls_back_on_error_and_save_results_is_atomic(self):
        self.repo.create_scan(scan(1))
        with self.assertRaises(RuntimeError):
            with self.db.transaction() as c:
                c.execute("INSERT INTO settings VALUES ('a', '1')"); raise RuntimeError("boom")
        self.assertEqual(self.repo.get_settings(), {})
        with self.assertRaises(Exception): self.repo.save_results("sc_1", [self.finding("A"), self.finding("A")], {})   # duplicate PK
        self.assertEqual(self.repo.all_findings("sc_1"), [])                                                 # nothing half-written
        self.repo.save_results("sc_1", [self.finding("A"), self.finding("B", "LOW")], {"k": 1})
        self.repo.save_results("sc_1", [self.finding("C")], {"k": 2})                                         # replaces, never appends
        self.assertEqual([f["finding_id"] for f in self.repo.all_findings("sc_1")], ["C"]); self.assertEqual(self.repo.get_details("sc_1"), {"k": 2})

    def test_cascade_delete_prune_and_clear_protect_running_scans(self):
        for i in range(1, 6): self.repo.create_scan(scan(i)); self.repo.save_results(f"sc_{i}", [self.finding("F")], {})
        self.repo.create_scan(scan(6, status="scanning"))
        self.assertTrue(self.repo.delete_scan("sc_1")); self.assertFalse(self.repo.delete_scan("sc_1"))
        with self.db.read() as c: self.assertEqual(c.execute("SELECT count(*) FROM findings WHERE scan_id='sc_1'").fetchone()[0], 0)
        self.assertEqual(self.repo.prune(2), 2)                                                               # keeps the 2 newest FINISHED scans
        self.assertEqual(sorted(s["id"] for s in self.repo.list_scans(50)[0]), ["sc_4", "sc_5", "sc_6"])
        self.assertEqual(self.repo.clear_history(keep_ids=["sc_6"]), 2); self.assertEqual([s["id"] for s in self.repo.list_scans(50)[0]], ["sc_6"])

    def test_hostile_values_are_stored_as_data_never_executed(self):
        evil = "x'); DROP TABLE scans; --"
        self.repo.create_scan(scan(1, target_path=evil))
        self.repo.save_results("sc_1", [self.finding("F", title=evil, file_path=evil)], {"n": evil})
        self.assertEqual(self.repo.get_scan("sc_1")["target_path"], evil)
        for term in (evil, "' OR 1=1 --", "%", "_", "\\", "a"):
            self.repo.query_findings("sc_1", search=term, file=term)                                           # must not raise or leak
        self.assertEqual(self.repo.query_findings("sc_1", search="' OR 1=1 --")[1], 0)
        with self.assertRaises(ValueError): self.repo.update_scan("sc_1", id="other")                         # column whitelist
        with self.assertRaises(ValueError): self.repo.update_scan("sc_1", **{"status = 'x', findings_count": 5})
        self.assertEqual(self.repo.list_scans()[1], 1)

    def test_concurrent_writers_do_not_corrupt_or_error(self):
        errors = []

        def work(n):
            try:
                for i in range(10): self.repo.set_settings({f"k{n}_{i}": i}); self.repo.create_scan(scan(n * 100 + i))
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))

        ts = [threading.Thread(target=work, args=(n,)) for n in range(1, 7)]; [t.start() for t in ts]; [t.join(60) for t in ts]
        self.assertEqual(errors, []); self.assertEqual(self.repo.list_scans(200)[1], 60); self.assertEqual(len(self.repo.get_settings()), 60)

    def test_pagination_ordering_and_distinct_files(self):
        self.repo.create_scan(scan(1))
        rows = [self.finding(f"F{i}", sev=("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")[i % 5], file_path=f"f{i % 3}.py", start_line=i + 1) for i in range(23)]
        self.repo.save_results("sc_1", rows, {})
        seen = []
        for page in range(1, 6):
            items, total = self.repo.query_findings("sc_1", page=page, page_size=5); seen += [i["finding_id"] for i in items]
        self.assertEqual((total, len(seen), len(set(seen))), (23, 23, 23))
        rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        by_id = {r["finding_id"]: r["severity"] for r in rows}
        ranks = [rank[by_id[r["finding_id"]]] for r in self.repo.all_findings("sc_1")]
        self.assertEqual(ranks, sorted(ranks)); self.assertEqual(self.repo.distinct_files("sc_1"), ["f0.py", "f1.py", "f2.py"])


if __name__ == "__main__":
    unittest.main()
