"""Exercise Aegis policy decisions without calling any upstream tool."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from aegis.guard import Guard


def main() -> None:
    policy = Path(__file__).resolve().parents[1] / "aegis.yaml"
    with TemporaryDirectory() as directory:
        audit = Path(directory) / "decisions.jsonl"
        guard = Guard(str(policy), audit_path=str(audit))
        session = "reviewer-demo"
        read = guard.check("read_file", {"path": "workspace/README.md"}, session)
        unknown = guard.check("unmapped_demo_tool", {}, session)
        write_args = {"path": "workspace/notes.txt", "content": "Demo note"}
        pending = guard.check("write_file", write_args, session)
        if pending.approval_id is None:
            raise RuntimeError("Expected the workspace write to require approval.")
        guard.approvals.approve(pending.approval_id, "demo-reviewer")
        approved = guard.check("write_file", write_args, session, approval_id=pending.approval_id)
        repeated = guard.check("write_file", write_args, session, approval_id=pending.approval_id)

        decisions = [read, unknown, pending, approved, repeated]
        expected = ["allow", "deny", "require_approval", "allow", "require_approval"]
        if [decision.outcome.value for decision in decisions] != expected:
            raise RuntimeError("Policy decisions differ from the expected sequence.")

        events = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
        if [event["outcome"] for event in events] != expected:
            raise RuntimeError("Audit decisions differ from policy decisions.")
        for event in events:
            summary = {key: event[key] for key in ("tool", "outcome", "policy_id")}
            print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
