from __future__ import annotations
import argparse, collections, json, shutil, sys
from importlib.resources import files


def cmd_init(a):
    from pathlib import Path
    if Path(a.out).exists():
        print("refusing to overwrite existing file: %s" % a.out, file=sys.stderr)
        sys.exit(2)
    shutil.copy(files("aegis") / "templates" / "policy.yaml", a.out)
    print("created %s - edit it, then: aegis proxy --policy %s -- <mcp server command>" % (a.out, a.out))

def cmd_validate(a):
    from .policy import Policy, PolicyError
    try:
        p = Policy.from_file(a.policy)
    except (PolicyError, ValueError, KeyError) as e:
        print("INVALID:", e); sys.exit(2)
    print("OK: %d rules, %d tool patterns" % (len(p.rules), len(p.tools)))

def cmd_audit(a):
    c, why = collections.Counter(), collections.Counter()
    with open(a.trace, encoding="utf-8") as stream:
        for line in stream:
            e = json.loads(line)
            if e.get("type") == "decision":
                c[e["outcome"]] += 1
                if e["outcome"] != "allow":
                    why[(e["policy_id"], e.get("tool"))] += 1
    print("decisions:", dict(c))
    for (pid, tool), n in why.most_common(10):
        print("  %3d x %-28s tool=%s" % (n, pid, tool))

def cmd_replay(a):
    """Summarize a trace without executing tools or calling a model."""
    from collections import Counter
    counts = Counter()
    total = 0
    with open(a.trace, encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit("invalid JSON on line %d: %s" % (number, exc))
            if event.get("type") == "decision":
                total += 1
                counts[event.get("outcome", "unknown")] += 1
    print("Replay summary (read-only; no tools or model are executed)")
    print("decisions: %d" % total)
    for outcome in ("allow", "require_approval", "deny"):
        print("  %-18s %d" % (outcome, counts[outcome]))
    if not total:
        print("No decision events found.")

def main(argv=None):
    ap = argparse.ArgumentParser(prog="aegis")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init"); s.add_argument("--out", default="policy.yaml"); s.set_defaults(f=cmd_init)
    s = sub.add_parser("validate"); s.add_argument("policy"); s.set_defaults(f=cmd_validate)
    s = sub.add_parser("audit"); s.add_argument("trace"); s.set_defaults(f=cmd_audit)
    s = sub.add_parser("replay", help="summarize recorded decisions without running tools")
    s.add_argument("trace"); s.set_defaults(f=cmd_replay)
    s = sub.add_parser("proxy", add_help=False)       # forwarded to proxy.main
    args, rest = ap.parse_known_args(argv)
    if args.cmd == "proxy":
        from .proxy import main as pm; pm(rest); return
    args.f(args)

if __name__ == "__main__":
    main()
