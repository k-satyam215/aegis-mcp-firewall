from __future__ import annotations
import hashlib, json, secrets, time
from dataclasses import dataclass
def action_digest(tool,arguments,session_id,principal):
    blob=json.dumps([tool,arguments,session_id,principal],sort_keys=True,default=str)
    return "sha256:"+hashlib.sha256(blob.encode()).hexdigest()
@dataclass
class Approval:
    approval_id:str; digest:str; expires_at:float; nonce:str; approved:bool=False; used:bool=False; approver:str|None=None
class ApprovalManager:
    def __init__(self,ttl_seconds=300,clock=time.time,max_items=10000):
        if ttl_seconds<=0 or max_items<1: raise ValueError("ttl_seconds and max_items must be positive")
        self.ttl,self.clock,self.max_items=ttl_seconds,clock,max_items; self._items={}
    def _prune(self):
        now=self.clock()
        for key,a in list(self._items.items()):
            if now>=a.expires_at or a.used: self._items.pop(key,None)
    def request(self,tool,arguments,session_id,principal):
        self._prune()
        if len(self._items)>=self.max_items: raise RuntimeError("approval capacity reached; fail closed")
        a=Approval("apr_"+secrets.token_hex(6),action_digest(tool,arguments,session_id,principal),self.clock()+self.ttl,secrets.token_hex(8))
        self._items[a.approval_id]=a; return a
    def approve(self,approval_id,approver):
        self._prune(); a=self._items.get(approval_id)
        if not a:return False
        a.approved,a.approver=True,approver; return True
    def consume(self,approval_id,tool,arguments,session_id,principal):
        self._prune(); a=self._items.get(approval_id)
        if not a or not a.approved or a.used:return False
        if a.digest!=action_digest(tool,arguments,session_id,principal):return False
        a.used=True; self._items.pop(approval_id,None); return True
