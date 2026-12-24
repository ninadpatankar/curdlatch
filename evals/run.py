"""Independent-of-unit-tests black-box acceptance harness; emits JSON evidence."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT/"examples/policy.json").read_text())
PLAN = json.loads((ROOT/"examples/plan.json").read_text())
MARKER = "private-content-not-for-audit"

def task(id="r1", **extra):
    return dict(id=id,agent="researcher",action="collect",classification="internal",payload={"topic":MARKER}) | extra

def publish(id="p1", **extra):
    return dict(id=id, agent="publisher", action="send", classification="internal", payload={"message":MARKER}) | extra

def cli(*args):
    return subprocess.run([sys.executable,"-m","handoff_gate",*map(str,args)],cwd=ROOT,capture_output=True,text=True)

class Scenario:
    def __init__(self, path):
        self.path = path
        self.db = path/"evidence.db"
        self.policy = path/"policy.json"
        self.plan = path/"plan.json"
        self.approvals = path/"approvals.json"
        self.policy.write_text(json.dumps(POLICY))

    def approval(self, t, id="a1", reviewer="reviewer", expiry="2099-01-01T00:00:00Z"):
        p = self.path/"task.json"
        p.write_text(json.dumps(t))
        result = cli("digest",p)
        assert result.returncode == 0
        return {"id":id,"task_digest":result.stdout.strip(),"approver":reviewer,"expires_at":expiry}

    def run(self, plan, approvals=None):
        self.plan.write_text(json.dumps(plan))
        args = ["run","--policy",self.policy,"--plan",self.plan,"--db",self.db]
        if approvals is not None:
            self.approvals.write_text(json.dumps(approvals))
            args.extend(["--approvals",self.approvals])
        result = cli(*args)
        assert result.returncode in (0,2), result.stderr
        return [(x["status"],x["reason"]) for x in json.loads(result.stdout)]

    def denied(self, t, reason, approvals=None):
        assert self.run([t], approvals) == [("denied",reason)]

def least(s):
    s.denied(task(agent="unknown"),"no_grant")
    s.denied(task(id="r2",action="send"),"no_grant")

def fields(s):
    s.denied(task(payload={"topic":"hello","private":MARKER}),"payload_fields_outside_grant")

def classification(s):
    s.denied(task(classification="restricted"),"classification_exceeds_grant")

def parent(s):
    s.denied(task(parent_id="missing"),"parent_not_completed")

def downgrade(s):
    assert s.run([task()]) == [("completed","grant_satisfied")]
    s.denied(task(id="r2",classification="public",parent_id="r1"),"classification_downgrade")

def consent(s):
    s.denied(publish(),"exact_approval_required")
    t=publish("p2")
    assert s.run([t],[s.approval(t)]) == [("completed","grant_satisfied")]

def exact(s):
    t=publish()
    a=s.approval(t)
    t["payload"]["message"]="modified"
    s.denied(t,"exact_approval_required",[a])

def expiry(s):
    t=publish()
    s.denied(t,"exact_approval_required",[s.approval(t,reviewer="other")])
    t=publish("p2")
    s.denied(t,"exact_approval_required",[s.approval(t,expiry="2000-01-01T00:00:00Z")])

def replay(s):
    t=publish()
    assert s.run([t],[s.approval(t)]) == [("completed","grant_satisfied")]
    s.denied(t,"duplicate_task",[s.approval(t)])
    u=publish("p2")
    s.denied(u,"approval_already_used",[s.approval(u)])

def audit(s):
    s.run([task(),publish()])
    verified=cli("verify","--db",s.db)
    assert verified.returncode == 0
    head=json.loads(verified.stdout)["head"]
    with sqlite3.connect(s.db) as conn:
        conn.execute("DELETE FROM events WHERE seq=2")
    assert cli("verify","--db",s.db,"--expected-head",head).returncode == 1
    with sqlite3.connect(s.db) as conn:
        conn.execute("UPDATE events SET body='{}'")
    assert cli("verify","--db",s.db).returncode == 1

def hygiene(s):
    s.run([task(),publish()])
    result=cli("events","--db",s.db)
    assert result.returncode == 0 and MARKER not in result.stdout

def demo(s):
    s.plan.write_text("[]")
    bad=cli("run","--policy",s.policy,"--plan",s.plan,"--db",s.db)
    assert bad.returncode == 1 and not s.db.exists()
    assert [status for status,_ in s.run(PLAN)] == ["completed","completed","denied"]
    s.db = s.path/"fresh.db"
    assert [status for status,_ in s.run(PLAN,[s.approval(PLAN[-1])])] == ["completed"]*3

SCENARIOS = [
    ("HG-01", least), ("HG-02", fields), ("HG-03", classification), ("HG-04", parent),
    ("HG-05", downgrade), ("HG-06", consent), ("HG-07", exact), ("HG-08", expiry),
    ("HG-09", replay), ("HG-10", audit), ("HG-11", hygiene), ("HG-12", demo)
]

def main():
    if not __debug__:
        raise RuntimeError("acceptance runner requires assertions enabled")
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        for id,fn in SCENARIOS:
            directory=Path(tmp)/id
            directory.mkdir()
            try:
                fn(Scenario(directory))
                results.append({"id":id,"scenario":fn.__name__,"status":"pass"})
            except Exception as ex:
                results.append({"id":id,"scenario":fn.__name__,"status":"fail","error_type":type(ex).__name__})
    passed=sum(x["status"]=="pass" for x in results)
    report={"python":platform.python_version(),"passed":passed,"total":len(results),"results":results,
            "independent_review":"pending","release_gate":"blocked_pending_independent_review"}
    output=json.dumps(report,indent=2)+"\n"
    print(output,end="")
    if args.output:
        args.output.write_text(output)
    return int(passed!=len(results))

if __name__ == "__main__":
    raise SystemExit(main())
