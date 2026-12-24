from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "handoff_gate", *args], cwd=ROOT, capture_output=True, text=True)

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
