from __future__ import annotations
from pathlib import Path
from .models import ActionRequest, Decision, Outcome
from .policy import Policy, resources_of
from .provenance import ProvenanceStore
from .approvals import ApprovalManager, action_digest
from .audit import AuditLog
class Guard:
    """Framework-neutral policy entry point with bounded, per-session provenance."""
    def __init__(self,policy,audit_path=None,approvals=None,workspace_roots=None,max_sessions=1024):
        self.policy=Policy.from_file(policy) if isinstance(policy,str) else policy
        self.audit=AuditLog(audit_path); self.approvals=approvals or ApprovalManager(); self._stores={}
        self.max_sessions=max_sessions
        self.workspace_roots=tuple(Path(p).expanduser().resolve() for p in (workspace_roots or ()))
    def store(self,sid):
        if sid not in self._stores:
            if len(self._stores)>=self.max_sessions: raise RuntimeError("maximum active provenance sessions reached")
            self._stores[sid]=ProvenanceStore()
        return self._stores[sid]
    def forget_session(self,sid):
        """Remove completed-session provenance state; callers must not reuse its id."""
        self._stores.pop(sid,None)
    def _resources(self,args):
        out=[]
        for item in resources_of(args):
            p=Path(item).expanduser()
            if p.is_absolute():
                resolved=p.resolve()
                if self.workspace_roots:
                    for base in self.workspace_roots:
                        try: rel=resolved.relative_to(base)
                        except ValueError: continue
                        out.append("workspace/"+rel.as_posix()); break
                    else: out.append("external/"+resolved.as_posix().lstrip("/"))
                else: out.append("external/"+item.replace("\\","/").lstrip("/"))
            else: out.append(item)
        return tuple(dict.fromkeys(out))
    def observe(self,sid,text,source,label="untrusted"):
        self.store(sid).register(text,source,label); self.audit.record(type="data_in",session=sid,source=source,label=label)
    def check(self,tool,arguments,sid,principal="agent",approval_id=None):
        if not isinstance(arguments,dict): arguments={}
        if sid not in self._stores and len(self._stores)>=self.max_sessions:
            d=Decision(Outcome.DENY,"session-capacity",("SESSION_CAPACITY",))
            self.audit.record(type="decision",session=sid,principal=principal,tool=tool,outcome=d.outcome.value,policy_id=d.policy_id,reasons=list(d.reason_codes))
            return d
        resources=self._resources(arguments)
        req=ActionRequest(tool,arguments,sid,principal,capability=self.policy.capability_of(tool),
                          resource=resources[0] if resources else None,resources=resources)
        req.provenance=self.store(sid).labels_for(arguments); d=self.policy.evaluate(req)
        if d.outcome is Outcome.REQUIRE_APPROVAL:
            if approval_id and self.approvals.consume(approval_id,tool,arguments,sid,principal): d=Decision(Outcome.ALLOW,d.policy_id,d.reason_codes+("APPROVED",))
            else:
                try:
                    a=self.approvals.request(tool,arguments,sid,principal); d=Decision(Outcome.REQUIRE_APPROVAL,d.policy_id,d.reason_codes,a.approval_id)
                except RuntimeError:
                    d=Decision(Outcome.DENY,d.policy_id,d.reason_codes+("APPROVAL_CAPACITY",))
        self.audit.record(type="decision",session=sid,principal=principal,tool=tool,
            capability=req.capability.value if req.capability else None,resource=list(resources),provenance=list(req.provenance),
            outcome=d.outcome.value,policy_id=d.policy_id,reasons=list(d.reason_codes),
            args_digest=action_digest(tool,arguments,sid,principal))
        return d
