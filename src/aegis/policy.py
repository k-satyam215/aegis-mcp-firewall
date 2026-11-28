from __future__ import annotations
import fnmatch, posixpath, re
import yaml
from .models import Capability, Outcome, Decision, ActionRequest

RANK = {Outcome.ALLOW: 0, Outcome.REQUIRE_APPROVAL: 1, Outcome.DENY: 2}
POLICY_KEYS = {"version", "default", "tools", "rules", "secret_patterns"}
RULE_KEYS = {"id", "effect", "tools", "capabilities", "principals", "resources", "resources_not", "when"}
WHEN_KEYS = {"provenance_any", "has_secret"}
PATH_KEYS = ("path", "paths", "file", "filepath", "filename", "directory", "source", "destination", "from", "to", "target")
RAW_RESOURCE_KEYS = ("url", "uri", "command", "resource")
class PolicyError(ValueError): pass
def normalize_path(p: str) -> str:
    """Normalize separators and dot segments; escaping paths remain visibly outside."""
    return posixpath.normpath(p.replace("\\", "/"))
def resources_of(args: dict) -> tuple[str, ...]:
    """Collect path/resource arguments recursively, preserving raw sinks verbatim."""
    found=[]
    path_keys={key.casefold() for key in PATH_KEYS}
    raw_keys={key.casefold() for key in RAW_RESOURCE_KEYS}

    def add(value, *, raw=False):
        if isinstance(value,(list,tuple)):
            for item in value: add(item,raw=raw)
        elif isinstance(value,str) and value:
            item=value if raw else normalize_path(value)
            if item not in found: found.append(item)

    def visit(value):
        if isinstance(value,dict):
            for key,item in value.items():
                normalized_key=key.casefold() if isinstance(key,str) else ""
                if normalized_key in path_keys: add(item)
                elif normalized_key in raw_keys: add(item,raw=True)
                if isinstance(item,(dict,list,tuple)): visit(item)
        elif isinstance(value,(list,tuple)):
            for item in value: visit(item)

    visit(args)
    return tuple(found)
def resource_of(args: dict) -> str | None:
    values=resources_of(args); return values[0] if values else None
def _strings(v,label):
    if not isinstance(v,list) or any(not isinstance(x,str) or not x for x in v): raise PolicyError(label+" must be a list of non-empty strings")
class Policy:
    def __init__(self,cfg):
        if not isinstance(cfg,dict): raise PolicyError("policy document must be a YAML mapping")
        if set(cfg)-POLICY_KEYS: raise PolicyError("unknown policy keys: "+", ".join(sorted(set(cfg)-POLICY_KEYS)))
        for k in ("default","tools"):
            if k in cfg and not isinstance(cfg[k],dict): raise PolicyError("%s must be a mapping"%k)
        if "rules" in cfg and not isinstance(cfg["rules"],list): raise PolicyError("rules must be a list")
        if "secret_patterns" in cfg and not isinstance(cfg["secret_patterns"],list): raise PolicyError("secret_patterns must be a list")
        self.cfg=cfg
        try:
            self.default={Capability(k):Outcome(v) for k,v in cfg.get("default",{}).items()}
            self.tools={str(t):Capability(c) for t,c in cfg.get("tools",{}).items()}
        except (ValueError,TypeError) as e: raise PolicyError("invalid default or tool capability: %s"%e) from e
        if any(not p for p in self.tools): raise PolicyError("tool patterns must be non-empty")
        for pattern in self.tools:
            if any(ch in pattern for ch in "?[]") or pattern.count("*") > 1 or ("*" in pattern and not pattern.endswith("*")):
                raise PolicyError("tool patterns may only use one trailing '*': " + pattern)
        tool_patterns=list(self.tools)
        for i,left in enumerate(tool_patterns):
            for right in tool_patterns[i+1:]:
                if self.tools[left] is self.tools[right]: continue
                lp=left[:-1] if left.endswith("*") else None
                rp=right[:-1] if right.endswith("*") else None
                overlap=(left==right or (lp is not None and right.startswith(lp)) or
                         (rp is not None and left.startswith(rp)) or
                         (lp is not None and rp is not None and (lp.startswith(rp) or rp.startswith(lp))))
                if overlap: raise PolicyError("conflicting tool patterns overlap: %s and %s"%(left,right))
        self.rules=cfg.get("rules",[])
        try: self.secret_patterns=[re.compile(p) for p in cfg.get("secret_patterns",[])]
        except (TypeError,re.error) as e: raise PolicyError("invalid secret pattern: %s"%e) from e
        self.version=cfg.get("version",1); self.validate()
    @classmethod
    def from_file(cls,path):
        with open(path,encoding="utf-8") as f: return cls(yaml.safe_load(f) or {})
    def validate(self):
        ids=set()
        for r in self.rules:
            if not isinstance(r,dict): raise PolicyError("each rule must be a mapping")
            extra=set(r)-RULE_KEYS
            if extra: raise PolicyError("unknown keys in rule: "+", ".join(sorted(extra)))
            if "id" not in r or "effect" not in r: raise PolicyError("rule needs 'id' and 'effect': %r"%r)
            if not isinstance(r["id"],str) or not r["id"]: raise PolicyError("rule id must be a non-empty string")
            if r["id"] in ids: raise PolicyError("duplicate rule id "+r["id"])
            ids.add(r["id"])
            try: Outcome(r["effect"])
            except (ValueError,TypeError) as e: raise PolicyError("bad effect in rule %s"%r["id"]) from e
            for k in ("tools","capabilities","principals","resources","resources_not"):
                if k in r: _strings(r[k],"rule %s.%s"%(r["id"],k))
            try:
                for c in r.get("capabilities",[]): Capability(c)
            except ValueError as e: raise PolicyError("bad capability in rule %s: %s"%(r["id"],e)) from e
            w=r.get("when",{})
            if not isinstance(w,dict): raise PolicyError("rule when must be a mapping")
            extra=set(w)-WHEN_KEYS
            if extra: raise PolicyError("unknown keys in when: "+", ".join(sorted(extra)))
            if "provenance_any" in w: _strings(w["provenance_any"],"provenance_any")
            if "has_secret" in w and not isinstance(w["has_secret"],bool): raise PolicyError("has_secret must be boolean")
        for cap in Capability: self.default.setdefault(cap,Outcome.DENY)
    def capability_of(self,tool):
        matches={cap for pat,cap in self.tools.items() if fnmatch.fnmatchcase(tool,pat)}
        return next(iter(matches)) if len(matches)==1 else None
    @staticmethod
    def _match_resource(resource,patterns):
        return any(fnmatch.fnmatchcase(resource.casefold(),g.casefold()) for g in patterns)
    def _match(self,r,req):
        if "tools" in r and not any(fnmatch.fnmatchcase(req.tool,t) for t in r["tools"]): return False
        if "capabilities" in r and req.capability.value not in r["capabilities"]: return False
        if "principals" in r and req.principal not in r["principals"]: return False
        resources=req.resources or ((req.resource,) if req.resource is not None else ())
        effect=Outcome(r["effect"])
        if "resources" in r:
            hits=[self._match_resource(x,r["resources"]) for x in resources]
            if not resources or (not any(hits) if effect in (Outcome.DENY,Outcome.REQUIRE_APPROVAL) else not all(hits)): return False
        if "resources_not" in r:
            outside=[not self._match_resource(x,r["resources_not"]) for x in resources]
            if not resources or (not any(outside) if effect in (Outcome.DENY,Outcome.REQUIRE_APPROVAL) else not all(outside)): return False
        w=r.get("when",{})
        if "provenance_any" in w and not set(w["provenance_any"])&set(req.provenance): return False
        if w.get("has_secret") and not any(p.search(str(req.arguments)) for p in self.secret_patterns): return False
        return True
    def evaluate(self,req):
        if req.capability is None: return Decision(Outcome.DENY,"unknown-tool",("UNKNOWN_TOOL",))
        matched=[r for r in self.rules if self._match(r,req)]
        if matched:
            top=max(matched,key=lambda r:RANK[Outcome(r["effect"])])
            return Decision(Outcome(top["effect"]),top["id"],tuple(r["id"] for r in matched))
        return Decision(self.default[req.capability],"default:"+req.capability.value,("DEFAULT",))
