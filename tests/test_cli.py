from pathlib import Path
import json
import hashlib
import subprocess
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "curdlatch", *args], cwd=ROOT, capture_output=True, text=True)

    def test_demo_denies_unapproved_send_and_verifies(self):
        with tempfile.TemporaryDirectory() as temp:
            db = str(Path(temp) / "demo.db")
            result = self.run_cli("run","--policy","examples/policy.json","--plan","examples/plan.json","--db",db)
            self.assertEqual(result.returncode,2, result.stderr)
            self.assertEqual([x["status"] for x in json.loads(result.stdout)],["completed","completed","denied"])
            verified = self.run_cli("verify","--db",db)
            self.assertEqual(verified.returncode,0,verified.stderr)
            self.assertTrue(json.loads(verified.stdout)["valid"])
            events = self.run_cli("events","--db",db)
            self.assertEqual(len(json.loads(events.stdout)),3)
            self.assertNotIn("Send reviewed result",events.stdout)

    def test_demo_exact_approval(self):
        with tempfile.TemporaryDirectory() as temp:
            db = str(Path(temp) / "demo.db")
            filename = Path(temp)/"approvals.json"
            stamp = self.run_cli("digest","examples/approved-task.json")
            self.assertEqual(stamp.returncode,0,stamp.stderr)
            filename.write_text(json.dumps([{"id":"review-1", "approver":"reviewer", "task_digest":stamp.stdout.strip(), "expires_at":"2099-01-01T00:00:00Z"}]))
            result = self.run_cli("run","--policy","examples/policy.json","--plan","examples/plan.json","--approvals",str(filename),"--db",db)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual([x["status"] for x in json.loads(result.stdout)],["completed"]*3)

    def test_verify_missing_db_refuses(self):
        with tempfile.TemporaryDirectory() as temp:
            db = str(Path(temp) / "missing.db")
            result = self.run_cli("verify","--db",db)
            self.assertEqual(result.returncode,1)
            self.assertFalse(Path(db).exists())

    def test_inspection_never_initializes_existing_nonledger(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            unrelated = root / "unrelated.db"
            with sqlite3.connect(unrelated) as db:
                db.execute("CREATE TABLE unrelated (id INTEGER)")
            empty = root / "empty.db"
            empty.touch()
            malformed = root / "bad.db"
            malformed.write_bytes(b"not sqlite")
            incomplete = root / "incomplete.db"
            with sqlite3.connect(incomplete) as db:
                db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL)")
            for path in (unrelated, empty, malformed, incomplete):
                before = path.read_bytes()
                for command in ("verify", "events"):
                    with self.subTest(path=path.name, command=command):
                        result = self.run_cli(command, "--db", str(path))
                        self.assertEqual(result.returncode, 1)
                        self.assertNotIn("valid", result.stdout)
                        self.assertEqual(path.read_bytes(), before)
                result = self.run_cli("run","--policy","examples/policy.json","--plan","examples/plan.json","--db",str(path))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(path.read_bytes(), before)

    def test_verified_inspection_preserves_valid_and_tampered_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            # URI-sensitive filename characters must be treated literally.
            path = Path(temp) / "audit #?.db"
            self.assertEqual(self.run_cli("run","--policy","examples/policy.json","--plan","examples/plan.json","--db",str(path)).returncode,2)
            before = path.read_bytes()
            verified = self.run_cli("verify","--db",str(path))
            self.assertEqual(verified.returncode,0,verified.stderr)
            head = json.loads(verified.stdout)["head"]
            self.assertEqual(self.run_cli("verify","--db",str(path),"--expected-head",head).returncode,0)
            self.assertEqual(self.run_cli("verify","--db",str(path),"--expected-head","0"*64).returncode,1)
            self.assertEqual(self.run_cli("events","--db",str(path)).returncode,0)
            self.assertEqual(path.read_bytes(),before)
            with sqlite3.connect(path) as db:
                db.execute("UPDATE events SET body='{}' WHERE seq=1")
            modified = path.read_bytes()
            for command in ("verify","events"):
                self.assertEqual(self.run_cli(command,"--db",str(path)).returncode,1)
                self.assertEqual(path.read_bytes(),modified)

    def test_rejects_noncanonical_schema_and_invalid_event_without_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            cases = [
                ("hidden", "CREATE TABLE events (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL, bogus TEXT GENERATED ALWAYS AS (body) VIRTUAL)", None),
                ("constraint", "CREATE TABLE events (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL, CHECK(seq<0))", None),
                ("invalid-utf8", None, b"\xff"),
                ("missing-fields", None, json.dumps({"prev":"0"*64},sort_keys=True,separators=(",",":"))),
            ]
            for name, ddl, body in cases:
                path = Path(temp)/(name+".db")
                with sqlite3.connect(path) as db:
                    db.execute(ddl or "CREATE TABLE events (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL)")
                    db.execute("CREATE TABLE used_approvals (id TEXT PRIMARY KEY)")
                    if body is not None:
                        raw = body if isinstance(body,bytes) else body.encode()
                        db.execute("INSERT INTO events VALUES(1,?,?)",(body,hashlib.sha256(raw).hexdigest()))
                before = path.read_bytes()
                for command in ("verify","events","run"):
                    args = [command,"--db",str(path)]
                    if command == "run":
                        args.extend(["--policy","examples/policy.json","--plan","examples/plan.json"])
                    with self.subTest(name=name,command=command):
                        result = self.run_cli(*args)
                        self.assertEqual(result.returncode,1)
                        self.assertNotIn("Traceback",result.stderr)
                        self.assertNotIn(temp,result.stderr)
                        self.assertEqual(path.read_bytes(),before)

    def test_symlink_loop_path_failure_is_sanitized(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "symlink-loop.db"
            try:
                path.symlink_to(path.name)
            except OSError:
                self.skipTest("symlink creation unavailable on this platform")
            for command in ("verify","events","run"):
                with self.subTest(command=command):
                    args = [command,"--db",str(path)]
                    if command == "run":
                        args.extend(["--policy","examples/policy.json","--plan","examples/plan.json"])
                    result = self.run_cli(*args)
                    self.assertEqual(result.returncode,1)
                    self.assertNotIn("Traceback",result.stderr)
                    self.assertNotIn(temp,result.stderr)
                    self.assertTrue(path.is_symlink())
                    self.assertEqual(str(path.readlink()),path.name)

    def test_no_transient_or_uri_ledger(self):
        for path in (":memory:", "", "file:volatile?mode=memory"):
            with self.subTest(path=path):
                result = self.run_cli("run","--policy","examples/policy.json","--plan","examples/plan.json","--db",path)
                self.assertEqual(result.returncode,1)
                self.assertIn("durable file",result.stderr)

    def test_empty_plan_fails_without_creating_ledger(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp)/"unused.db"
            plan = Path(temp)/"empty.json"
            plan.write_text("[]")
            result = self.run_cli("run","--policy","examples/policy.json","--plan",str(plan),"--db",str(db))
            self.assertEqual(result.returncode,1,result.stderr)
            self.assertIn("nonempty",result.stderr)
            self.assertFalse(db.exists())

    def test_oversize_json_fails_without_creating_ledger(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp)/"unused.db"
            plan = Path(temp)/"oversize.json"
            plan.write_text(" "*(1024*1024+1))
            result = self.run_cli("run","--policy","examples/policy.json","--plan",str(plan),"--db",str(db))
            self.assertEqual(result.returncode,1)
            self.assertIn("exceeds 1 MiB",result.stderr)
            self.assertFalse(db.exists())

    def test_invalid_integer_size_no_traceback(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp)/"unused.db"
            plan = Path(temp)/"oversize-number.json"
            plan.write_text("["+"9"*5000+"]")
            result = self.run_cli("run","--policy","examples/policy.json","--plan",str(plan),"--db",str(db))
            self.assertEqual(result.returncode,1)
            self.assertNotIn("Traceback",result.stderr)
            self.assertFalse(db.exists())
