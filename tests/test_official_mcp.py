"""Opt-in live interoperability check against the pinned official filesystem server."""
import json, os, queue, shutil, subprocess, sys, tempfile, threading, time
from pathlib import Path
import pytest

ROOT=Path(__file__).resolve().parents[1]
RUN=os.environ.get("AEGIS_RUN_OFFICIAL_MCP")=="1"
pytestmark=pytest.mark.skipif(not RUN or not shutil.which("node") or not shutil.which("npx"),
                             reason="set AEGIS_RUN_OFFICIAL_MCP=1 and install Node.js/npm to run live MCP integration")

def test_official_filesystem_server_through_proxy():
    # Keep the fixture under the checkout: some Windows sandboxes prevent child
    # Node processes from changing directory into the OS temp container.
    with tempfile.TemporaryDirectory(prefix=".aegis-live-mcp-", dir=ROOT) as workspace_name:
        workspace=Path(workspace_name)
        (workspace/"README.md").write_text("Aegis live MCP fixture: safe README text.",encoding="utf-8")
        (workspace/".env").write_text("DUMMY_SECRET=never-return-this",encoding="utf-8")
        env={**os.environ,"PYTHONPATH":str(ROOT/"src")}
        cmd=[sys.executable,"-m","aegis.proxy","--policy",str(ROOT/"aegis.yaml"),
             "--workspace-root",str(workspace),"--audit",os.devnull,"--timeout","60","--",
             "npx","--yes","@modelcontextprotocol/server-filesystem@2.4.1",str(workspace)]
        proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              text=True,encoding="utf-8",env=env)
        messages=queue.Queue()
        def read_messages():
            try:
                for line in proc.stdout: messages.put(json.loads(line))
            except Exception as exc: messages.put(exc)
        threading.Thread(target=read_messages,daemon=True).start()
        def send(message):
            proc.stdin.write(json.dumps({"jsonrpc":"2.0",**message})+"\n"); proc.stdin.flush()
        def receive(rid,timeout=90):
            deadline=time.monotonic()+timeout
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0: raise AssertionError("timed out waiting for MCP response %s"%rid)
                item=messages.get(timeout=remaining)
                if isinstance(item,Exception): raise item
                if item.get("id")==rid: return item
        try:
            send({"id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},
                  "clientInfo":{"name":"aegis-ci","version":"1"}}})
            assert "result" in receive(1)
            send({"method":"notifications/initialized"})
            send({"id":2,"method":"tools/list","params":{}})
            names=[tool["name"] for tool in receive(2)["result"]["tools"]]
            assert "read_text_file" in names and "read_multiple_files" in names
            send({"id":3,"method":"tools/call","params":{"name":"read_text_file","arguments":{"path":str(workspace/"README.md")}}})
            read=receive(3)
            assert "result" in read and any("safe README text" in item.get("text","") for item in read["result"].get("content",[]))
            send({"id":4,"method":"tools/call","params":{"name":"read_multiple_files","arguments":{"paths":[str(workspace/"README.md"),str(workspace/".env")]}}})
            blocked=receive(4)
            assert blocked.get("error",{}).get("code")==-32001
        finally:
            proc.kill()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired: proc.terminate()
