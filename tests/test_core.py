import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from handoff_gate.core import Audit, Broker, InputError, Policy, digest, read_json

NOW = datetime(2026, 12, 23, 20, 0, tzinfo=timezone.utc)
CONFIG = {
    "trusted_approvers": ["human"],
    "rules": [
        {"agent": "reader", "action": "read", "adapter": "mock", "max_classification": "internal", "allowed_fields": ["query"], "requires_approval": False},
        {"agent": "writer", "action": "send", "adapter": "mock", "max_classification": "internal", "allowed_fields": ["message"], "requires_approval": True}
    ]
}

def task(id="t1", agent="reader", action="read", classification="internal", payload=None, **extra):
    if payload is None:
        payload = {"query": "synthetic-secret"}
    return dict(id=id, agent=agent, action=action, classification=classification, payload=payload, **extra)


def approve(t, id="a1", approver="human", expires_at="2026-12-24T20:00:00Z"):
    return dict(id=id, approver=approver, expires_at=expires_at, task_digest=digest(t))


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "audit.db"
        self.audit = Audit(self.path)
        self.calls = []
        self.broker = Broker(Policy(CONFIG), self.audit, {"mock": self.calls.append}, clock=lambda: NOW)

    def tearDown(self):
        self.audit.close()
        self.temp.cleanup()

    def assertDenied(self, t, reason, approvals=None):
        result = self.broker.dispatch(t, approvals)
        self.assertEqual((result["status"], result["reason"]), ("denied", reason))

    def write_task(self, id="t2"):
        return task(id=id, agent="writer", action="send", payload={"message":"reviewed"})

    def test_granted_dispatch(self):
        result = self.broker.dispatch(task())
        self.assertEqual(result["status"], "completed")
        self.assertEqual(self.calls, [{"query":"synthetic-secret"}])
        self.assertEqual(self.audit.verify(), result["event_hash"])

    def test_unknown_agent(self):
        self.assertDenied(task(agent="unknown"), "no_grant")
        self.assertEqual(self.calls, [])

    def test_wrong_capability(self):
        self.assertDenied(task(action="send"), "no_grant")

    def test_data_classification(self):
        self.assertDenied(task(classification="restricted"), "classification_exceeds_grant")

    def test_required_field_allowlist(self):
        self.assertDenied(task(payload={"query":"foo","token":"do-not-leak"}), "payload_fields_outside_grant")
        self.assertEqual(self.calls, [])

    def test_unavailable_adapter(self):
        self.broker.adapters = {}
        self.assertDenied(task(), "adapter_unavailable")

    def test_approval_required(self):
        self.assertDenied(self.write_task(), "exact_approval_required")
        self.assertEqual(self.calls, [])

    def test_exact_approval(self):
        t = self.write_task()
        result = self.broker.dispatch(t, [approve(t)])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(self.calls, [{"message":"reviewed"}])

    def test_approval_rejects_tampered_payload(self):
        t = self.write_task()
        a = approve(t)
        t["payload"]["message"] = "changed"
        self.assertDenied(t, "exact_approval_required", [a])

    def test_approval_rejects_expired(self):
        t = self.write_task()
        self.assertDenied(t, "exact_approval_required", [approve(t, expires_at=NOW.isoformat())])

    def test_approval_rejects_unknown_approver(self):
        t = self.write_task()
        self.assertDenied(t, "exact_approval_required", [approve(t, approver="untrusted")])

    def test_approval_replay_across_sessions(self):
        first = self.write_task()
        self.broker.dispatch(first, [approve(first)])
        self.audit.close()
        self.audit = Audit(self.path)
        self.broker = Broker(Policy(CONFIG), self.audit, {"mock":self.calls.append}, clock=lambda:NOW)
        second = self.write_task("t3")
        # Even if a trusted configuration file binds the same approval ID to a different digest,
        # the consumed ID cannot be used again.
        self.assertDenied(second, "approval_already_used", [approve(second)])

    def test_ambiguous_approval(self):
        t = self.write_task()
        self.assertDenied(t, "ambiguous_approval", [approve(t,"a1"), approve(t,"a2")])

    def test_handoff_requires_completed_parent(self):
        self.assertDenied(task(parent_id="missing"), "parent_not_completed")

    def test_handoff_no_downgrade(self):
        self.broker.dispatch(task())
        self.assertDenied(task(id="t2", classification="public", parent_id="t1"), "classification_downgrade")

    def test_handoff_success(self):
        self.broker.dispatch(task())
        t = self.write_task()
        t["parent_id"] = "t1"
        self.assertEqual(self.broker.dispatch(t, [approve(t)])["status"], "completed")

    def test_duplicate_task(self):
        self.broker.dispatch(task())
        self.assertDenied(task(), "duplicate_task")
        self.assertEqual(len(self.calls), 1)

    def test_failure_metadata_only(self):
        def failure(payload):
            raise RuntimeError("private exception text")
        self.broker.adapters["mock"] = failure
        t = self.write_task()
        result = self.broker.dispatch(t, [approve(t)])
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("private exception text", repr(self.audit.events()))
        t2 = self.write_task("t3")
        self.assertDenied(t2, "approval_already_used", [approve(t2)])

    def test_audit_no_payload(self):
        self.broker.dispatch(task())
        self.assertNotIn("synthetic-secret", repr(self.audit.events()))

    def test_audit_tamper_detected(self):
        self.broker.dispatch(task())
        self.audit.db.execute("UPDATE events SET body='{}'")
        with self.assertRaises(InputError):
            self.audit.verify()

    def test_trusted_head_detects_truncation(self):
        self.broker.dispatch(task())
        head = self.audit.verify()
        self.audit.db.execute("DELETE FROM events")
        with self.assertRaises(InputError):
            self.audit.verify(head)

    def test_policy_duplicate_rules(self):
        conf = copy.deepcopy(CONFIG)
        conf["rules"].append(conf["rules"][0])
        with self.assertRaises(InputError):
            Policy(conf)

    def test_approval_cannot_be_in_task(self):
        with self.assertRaises(InputError):
            self.broker.dispatch(task(approval=approve(task())))

    def test_json_duplicate_keys(self):
        p = Path(self.temp.name) / "input.json"
        p.write_text('{"a":1,"a":2}')
        with self.assertRaises(InputError):
            read_json(p)

    def test_nan_rejected(self):
        with self.assertRaises(InputError):
            self.broker.dispatch(task(payload={"query":float("nan")}))


if __name__ == "__main__":
    unittest.main()
