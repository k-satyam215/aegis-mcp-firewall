from __future__ import annotations
import json, re, time, uuid
REDACT=[re.compile(p) for p in (
    r"gh[pousr]_[A-Za-z0-9]{20,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"gsk_[A-Za-z0-9]{20,}",
    r"AKIA[0-9A-Z]{16}",
    r"ASIA[0-9A-Z]{16}",
    r"AIza[0-9A-Za-z_-]{35}",
    r"sk[-_][A-Za-z0-9_-]{20,}",
    r"hf_[A-Za-z0-9]{20,}",
    r"xox[baprs]-[A-Za-z0-9-]{20,}",
    r"Bearer\s+[A-Za-z0-9._~+/=-]{20,}",
)]
MAX_MEMORY_EVENTS=1000
def redact(obj):
    if isinstance(obj,str):
        for p in REDACT: obj=p.sub("***REDACTED***",obj)
        return obj
    if isinstance(obj,dict): return {k:redact(v) for k,v in obj.items()}
    if isinstance(obj,(list,tuple)): return [redact(v) for v in obj]
    return obj
class AuditLog:
    """Append complete JSONL audit; keep only a bounded in-memory recent window."""
    def __init__(self,path=None): self.path,self.events=path,[]
    def record(self,**fields):
        ev=redact({"event_id":"evt_"+uuid.uuid4().hex[:8],"ts":time.time(),**fields})
        self.events.append(ev)
        if len(self.events)>MAX_MEMORY_EVENTS: del self.events[:len(self.events)-MAX_MEMORY_EVENTS]
        if self.path:
            with open(self.path,"a",encoding="utf-8") as f:f.write(json.dumps(ev,default=str)+"\n")
        return ev
