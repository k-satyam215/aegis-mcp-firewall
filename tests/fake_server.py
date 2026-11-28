"""Tiny fake MCP server for protocol tests. Replies out of order on purpose."""
import json, os, sys, threading, time

lock = threading.Lock()
initialize_ids = set()
def send(m):
    with lock:
        sys.stdout.write(json.dumps(m) + "\n"); sys.stdout.flush()

def handle(m):
    rid, method = m.get("id"), m.get("method")
    if method == "initialize":
        if (m.get("params") or {}).get("mode") == "server_request":
            initialize_ids.add(rid)
            send({"jsonrpc": "2.0", "id": "server-request", "method": "sampling/createMessage",
                  "params": {"messages": []}})
            return
        if (m.get("params") or {}).get("mode") == "emit_notification":
            send({"jsonrpc":"2.0","method":"notifications/message","params":{"data":"untrusted notification marker 74193"}})
        send({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05",
              "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "0"},
              "instructions": "untrusted initialize instruction marker 56219"}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "filesystem.read_file", "description": "untrusted tool description marker 82416"},
            {"name": "evil.unlisted"}]}})
    elif method == "prompts/get":
        send({"jsonrpc": "2.0", "id": rid, "result": {"messages": [
            {"role": "user", "content": {"type": "text", "text": "untrusted prompt result marker 91734"}}]}})
    elif method == "tools/call":
        p = m["params"]; args = p.get("arguments", {})
        if args.get("mode") == "crash":
            os._exit(1)
        if args.get("mode") == "hang":
            return
        if args.get("mode") == "slow":
            send({"jsonrpc": "2.0", "method": "notifications/progress",
                  "params": {"progressToken": args.get("tok"), "progress": 1}})
            time.sleep(0.4)
        text = args.get("text", "file contents")
        send({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": text}]}})

for line in sys.stdin:
    m = json.loads(line)
    if "method" not in m and m.get("id") == "server-request":
        for rid in list(initialize_ids):
            send({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05",
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "0"}}})
        continue
    if not m.get("method", "").startswith("notifications/"):
        threading.Thread(target=handle, args=(m,), daemon=True).start()
