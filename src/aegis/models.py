from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum

class Capability(str, Enum):
    READ = "read"; WRITE = "write"; EXECUTE = "execute"; NETWORK = "network"; SECRET_ACCESS = "secret_access"; ADMIN = "admin"
class Outcome(str, Enum):
    ALLOW = "allow"; DENY = "deny"; REQUIRE_APPROVAL = "require_approval"
@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    policy_id: str
    reason_codes: tuple = ()
    approval_id: str | None = None
@dataclass
class ActionRequest:
    tool: str
    arguments: dict
    session_id: str
    principal: str = "agent"
    capability: Capability | None = None
    resource: str | None = None
    provenance: tuple = field(default_factory=tuple)
    resources: tuple[str, ...] = field(default_factory=tuple)
