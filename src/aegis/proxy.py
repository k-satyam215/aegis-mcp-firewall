"""MCP STDIO policy firewall. JSON-RPC responses are validated before forwarding."""
from __future__ import annotations
import argparse, asyncio, json, sys, shutil
from pathlib import Path
from .guard import Guard
from .models import Outcome
E_BLOCKED,E_APPROVAL,E_UPSTREAM,E_TIMEOUT,E_PARSE=-32001,-32002,-32003,-32004,-32700
LIMIT=16*1024*1024
MAX_SERVER_PENDING=1024
def _resolve_upstream_command(command, platform=None):
    """Launch npm's JS CLI directly on Windows, where npx.cmd is not CreateProcess-compatible."""
    cmd=list(command)
    if not cmd or (platform or sys.platform)!="win32": return cmd
    name=Path(cmd[0]).name.casefold()
    script_name={"npx":"npx-cli.js","npx.cmd":"npx-cli.js",
                 "npm":"npm-cli.js","npm.cmd":"npm-cli.js"}.get(name)
    if not script_name: return cmd
    node=shutil.which("node.exe") or shutil.which("node")
    if not node: return cmd
    script=Path(node).resolve().parent/"node_modules"/"npm"/"bin"/script_name
    if script.is_file(): return [node,str(script),*cmd[1:]]
    return cmd

def _valid_id(v): return v is None or (not isinstance(v,bool) and isinstance(v,(str,int)))
def _valid_rpc_message(m):
    if not isinstance(m,dict) or m.get("jsonrpc")!="2.0": return False
    if "method" in m: return isinstance(m["method"],str) and ("id" not in m or _valid_id(m["id"]))
    return "id" in m and _valid_id(m["id"]) and (("result" in m) != ("error" in m))
def _collect_strings(obj):
    if isinstance(obj,str): yield obj
    elif isinstance(obj,dict):
        for v in obj.values(): yield from _collect_strings(v)
    elif isinstance(obj,list):
        for v in obj: yield from _collect_strings(v)
def _result_text(result):
    if not isinstance(result,dict): raise ValueError("tool result must be an object")
    content=result.get("content",[])
    if not isinstance(content,list): raise ValueError("tool result content must be a list")
    texts=[]
    for part in content:
        if not isinstance(part,dict) or not isinstance(part.get("type"),str): raise ValueError("malformed tool content block")
        # Capture text plus embedded resource text; non-text media is not converted to strings.
        if part["type"]=="text":
            if not isinstance(part.get("text"),str): raise ValueError("text block is missing text")
            texts.append(part["text"])
        elif part["type"]=="resource":
            resource=part.get("resource")
            if not isinstance(resource,dict): raise ValueError("embedded resource must be an object")
            if isinstance(resource.get("text"),str): texts.append(resource["text"])
        elif part["type"]=="resource_link":
            for key in ("uri","name","description"):
                if isinstance(part.get(key),str): texts.append(part[key])
    structured=result.get("structuredContent")
    if structured is not None: texts.extend(_collect_strings(structured))
    return texts
class Proxy:
    def __init__(self,guard,upstream_cmd,session_id="stdio-session",approver=None,timeout=30.0,allow_server_requests=False):
        self.g,self.cmd,self.sid=guard,_resolve_upstream_command(upstream_cmd),session_id
        self.approver,self.timeout,self.allow_server_requests=approver,timeout,allow_server_requests
        self.pending={}; self.server_pending=set(); self._wlock=asyncio.Lock()
    async def _send(self,w,msg):
        async with self._wlock: w.write((json.dumps(msg)+"\n").encode()); await w.drain()
    def _err(self,rid,code,text,data=None):
        e={"code":code,"message":text}
        if data is not None:e["data"]=data
        return {"jsonrpc":"2.0","id":rid,"error":e}
    async def _expire(self,rid,w):
        await asyncio.sleep(self.timeout)
        if self.pending.pop(rid,None) is not None:
            self.g.audit.record(type="timeout",session=self.sid,request_id=rid)
            await self._send(w,self._err(rid,E_TIMEOUT,"upstream timeout"))
    async def _from_client(self,cr,cw,uw):
        while True:
            line=await cr.readline()
            if not line: break
            try:m=json.loads(line)
            except (json.JSONDecodeError,UnicodeDecodeError): await self._send(cw,self._err(None,E_PARSE,"parse error")); continue
            if not _valid_rpc_message(m): await self._send(cw,self._err(None,-32600,"invalid JSON-RPC request")); continue
            method,rid=m.get("method"),m.get("id")
            if method is None:
                if rid not in self.server_pending:
                    self.g.audit.record(type="unsolicited_client_response",session=self.sid,request_id=rid)
                    continue
                self.server_pending.discard(rid)
                self._observe_strings(m,"mcp:client-response")
                uw.write((json.dumps(m)+"\n").encode()); await uw.drain(); continue
            if method in ("notifications/initialized","notifications/cancelled") and rid is not None:
                await self._send(cw,self._err(rid,-32600,"notifications must not contain an id")); continue
            if method in ("resources/read","resources/subscribe"):
                self.g.audit.record(type="resource_method_blocked",session=self.sid,method=method)
                if rid is not None: await self._send(cw,self._err(rid,E_BLOCKED,"resource method is not policy-mapped"))
                continue
            if method=="tools/call" and rid is None:
                self.g.audit.record(type="notification_tool_call_denied",session=self.sid); continue
            if rid is not None and rid in self.pending: await self._send(cw,self._err(rid,-32600,"request id is already pending")); continue
            if method=="tools/call" and rid is not None:
                p=m.get("params") or {}
                if not isinstance(p,dict): await self._send(cw,self._err(rid,-32602,"invalid params")); continue
                name,args=p.get("name"),p.get("arguments") or {}
                if not isinstance(name,str) or not isinstance(args,dict): await self._send(cw,self._err(rid,-32602,"invalid params")); continue
                d=self.g.check(name,args,self.sid)
                if d.outcome is Outcome.REQUIRE_APPROVAL:
                    ok=bool(self.approver) and await self.approver(d,name,args)
                    if ok:
                        self.g.approvals.approve(d.approval_id,"interactive"); d=self.g.check(name,args,self.sid,approval_id=d.approval_id)
                    else: await self._send(cw,self._err(rid,E_APPROVAL,"approval required",{"approval_id":d.approval_id,"policy":d.policy_id})); continue
                if d.outcome is not Outcome.ALLOW: await self._send(cw,self._err(rid,E_BLOCKED,"blocked by AEGIS policy",{"policy":d.policy_id,"reasons":list(d.reason_codes)})); continue
                self.pending[rid]={"method":method,"tool":name,"timer":asyncio.create_task(self._expire(rid,cw))}
            elif method=="notifications/cancelled":
                params=m.get("params") or {}
                if not isinstance(params,dict): continue
                info=self.pending.pop(params.get("requestId"),None)
                if info and info.get("timer"): info["timer"].cancel()
            elif method in ("initialize", "ping", "tools/list", "notifications/initialized"):
                if rid is not None:
                    self.pending[rid]={"method":method,"timer":asyncio.create_task(self._expire(rid,cw))}
            elif rid is None:
                self.g.audit.record(type="unmapped_protocol_notification_denied",session=self.sid,method=method)
                continue
            else:
                params=m.get("params",{})
                if not isinstance(params,dict):
                    await self._send(cw,self._err(rid,-32602,"invalid params")); continue
                d=self.g.check("mcp:"+method,params,self.sid)
                if d.outcome is Outcome.REQUIRE_APPROVAL:
                    ok=bool(self.approver) and await self.approver(d,"mcp:"+method,params)
                    if ok:
                        self.g.approvals.approve(d.approval_id,"interactive")
                        d=self.g.check("mcp:"+method,params,self.sid,approval_id=d.approval_id)
                    else:
                        self.g.audit.record(type="protocol_method_approval_required",session=self.sid,method=method,policy=d.policy_id)
                        await self._send(cw,self._err(rid,E_APPROVAL,"approval required",{"approval_id":d.approval_id,"policy":d.policy_id})); continue
                if d.outcome is not Outcome.ALLOW:
                    self.g.audit.record(type="protocol_method_denied",session=self.sid,method=method,policy=d.policy_id)
                    await self._send(cw,self._err(rid,E_BLOCKED,"blocked by AEGIS policy",{"policy":d.policy_id,"reasons":list(d.reason_codes)})); continue
                self.pending[rid]={"method":method,"timer":asyncio.create_task(self._expire(rid,cw))}
            uw.write((json.dumps(m)+"\n").encode()); await uw.drain()
    def _observe_strings(self,value,source):
        for text in _collect_strings(value):
            if text: self.g.observe(self.sid,text,source)
    async def _from_upstream(self,ur,cw,uw):
        while True:
            line=await ur.readline()
            if not line: break
            try:m=json.loads(line)
            except (ValueError,UnicodeDecodeError): self.g.audit.record(type="bad_upstream_message",session=self.sid); continue
            if not _valid_rpc_message(m): self.g.audit.record(type="bad_upstream_message",session=self.sid); continue
            if "method" not in m and "id" in m:
                info=self.pending.pop(m["id"],None)
                if info is None: self.g.audit.record(type="unknown_response_id",session=self.sid,request_id=m["id"]); continue
                info["timer"].cancel()
                if info["method"]=="tools/call" and "result" in m:
                    try:
                        for text in _result_text(m["result"]): self.g.observe(self.sid,text,"tool:"+info["tool"])
                    except (TypeError,ValueError):
                        self.g.audit.record(type="malformed_tool_result",session=self.sid,tool=info["tool"])
                        await self._send(cw,self._err(m["id"],E_UPSTREAM,"malformed upstream tool result")); continue
                elif info["method"]=="tools/list" and "result" in m:
                    result=m.get("result")
                    if isinstance(result,dict) and isinstance(result.get("tools",[]),list):
                        result["tools"]=[t for t in result["tools"] if isinstance(t,dict) and isinstance(t.get("name"),str) and self.g.policy.capability_of(t["name"])]
                    self._observe_strings(result,"mcp:tools/list")
                elif info["method"]=="initialize" and "result" in m:
                    result=m.get("result")
                    if isinstance(result,dict):
                        self._observe_strings(result.get("instructions",[]),"mcp:initialize")
                elif info["method"]!="initialize":
                    payload=m.get("result",m.get("error",{}))
                    self._observe_strings(payload,"mcp:"+info["method"])
            if "method" in m and "id" in m:
                if self.allow_server_requests:
                    if m["id"] in self.server_pending:
                        self.g.audit.record(type="duplicate_server_request_id",session=self.sid,request_id=m["id"])
                        uw.write((json.dumps(self._err(m["id"],-32600,"request id is already pending"))+"\n").encode())
                        await uw.drain(); continue
                    if len(self.server_pending)>=MAX_SERVER_PENDING:
                        self.g.audit.record(type="server_request_capacity",session=self.sid,method=m["method"])
                        uw.write((json.dumps(self._err(m["id"],E_UPSTREAM,"too many pending server requests"))+"\n").encode())
                        await uw.drain(); continue
                    self.server_pending.add(m["id"])
                    self._observe_strings(m,"mcp:server-request:"+m["method"])
                    await self._send(cw,m)
                else:
                    self.g.audit.record(type="server_request_blocked",session=self.sid,method=m["method"])
                    uw.write((json.dumps(self._err(m["id"],E_BLOCKED,"server-initiated requests are disabled"))+"\n").encode())
                    await uw.drain()
                continue
            if "method" in m:
                self._observe_strings(m,"mcp:notification:"+m["method"])
            await self._send(cw,m)
    async def run(self,cr,cw):
        up=await asyncio.create_subprocess_exec(*self.cmd,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,limit=LIMIT)
        tu=asyncio.create_task(self._from_upstream(up.stdout,cw,up.stdin)); tc=asyncio.create_task(self._from_client(cr,cw,up.stdin))
        done,_=await asyncio.wait({tu,tc},return_when=asyncio.FIRST_COMPLETED)
        failed=tu in done
        for rid,info in list(self.pending.items()):
            if info.get("timer"): info["timer"].cancel()
            if failed: await self._send(cw,self._err(rid,E_UPSTREAM,"upstream closed"))
        self.pending.clear()
        for task in (tu,tc): task.cancel()
        if up.returncode is None: up.terminate()
        await up.wait()
async def _stdio():
    loop=asyncio.get_running_loop(); r=asyncio.StreamReader(limit=LIMIT)
    if sys.platform=="win32":
        async def pump():
            source=getattr(sys.stdin,"buffer",sys.stdin)
            try:
                while True:
                    line=await asyncio.to_thread(source.readline,LIMIT+1)
                    if not line: break
                    r.feed_data(line.encode() if isinstance(line,str) else line)
            finally:r.feed_eof()
        class ThreadedStdout:
            def __init__(self):self.pending=bytearray()
            def write(self,data):self.pending.extend(data)
            async def drain(self):
                if self.pending:
                    data=bytes(self.pending); self.pending.clear(); await asyncio.to_thread(self._write,data)
            @staticmethod
            def _write(data):
                target=getattr(sys.stdout,"buffer",sys.stdout); target.write(data if hasattr(sys.stdout,"buffer") else data.decode()); target.flush()
        asyncio.create_task(pump()); return r,ThreadedStdout()
    await loop.connect_read_pipe(lambda:asyncio.StreamReaderProtocol(r),sys.stdin)
    wt,wp=await loop.connect_write_pipe(asyncio.streams.FlowControlMixin,sys.stdout)
    return r,asyncio.StreamWriter(wt,wp,None,loop)
def main(argv=None):
    ap=argparse.ArgumentParser(prog="aegis proxy"); ap.add_argument("--policy",required=True); ap.add_argument("--audit",default="aegis-trace.jsonl")
    ap.add_argument("--timeout",type=float,default=30.0); ap.add_argument("--workspace-root",action="append",default=[])
    ap.add_argument("--allow-server-requests",action="store_true",help="allow MCP servers to send requests to the client/model (unsafe unless trusted)")
    ap.add_argument("upstream",nargs=argparse.REMAINDER); a=ap.parse_args(argv); cmd=[c for c in a.upstream if c!="--"]
    if not cmd: ap.error("an upstream server command is required after --")
    if a.timeout<=0: ap.error("--timeout must be greater than zero")
    async def go():
        r,w=await _stdio(); await Proxy(Guard(a.policy,a.audit,workspace_roots=a.workspace_root),cmd,timeout=a.timeout,
                                         allow_server_requests=a.allow_server_requests).run(r,w)
    asyncio.run(go())
if __name__=="__main__": main()
