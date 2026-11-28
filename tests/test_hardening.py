import pytest
from pathlib import Path
from aegis import Guard, Outcome
from aegis.policy import Policy, PolicyError
from aegis.proxy import _result_text

def test_unknown_policy_keys_fail_closed():
    with pytest.raises(PolicyError): Policy({"tools":{"x":"read"},"rules":[{"id":"x","effect":"allow","resources":["workspace/*"],"resource":["workspace/*"]}]})
    with pytest.raises(PolicyError): Policy({"typo":True})

def test_conflicting_tool_patterns_fail_closed():
    with pytest.raises(PolicyError): Policy({"tools":{"fs.*":"read","fs.write*":"write"}})

def test_every_path_argument_is_checked():
    g=Guard("aegis.yaml")
    d=g.check("read_file",{"path":"workspace/ok.txt","destination":"C:/outside/secrets.txt"},"multi")
    assert d.outcome is Outcome.DENY
    d=g.check("read_multiple_files",{"paths":["workspace/a.txt","C:/outside/b.txt"]},"multi-paths")
    assert d.outcome is Outcome.DENY
    d=g.check("write_file",{"path":"workspace/ok.txt","destination":"/tmp/out.txt"},"multi-write")
    assert d.outcome is Outcome.DENY

def test_absolute_workspace_root_is_canonicalized():
    root=Path.cwd()
    g=Guard("aegis.yaml",workspace_roots=[str(root)])
    assert g.check("read_file",{"path":str(root/"README.md")},"abs").outcome is Outcome.ALLOW
    assert g.check("read_file",{"path":str(root.parent/"outside.txt")},"abs").outcome is Outcome.DENY

def test_secret_path_matching_is_case_insensitive():
    g=Guard("aegis.yaml")
    assert g.check("read_file",{"path":"workspace/.ENV.PRODUCTION"},"case").outcome is Outcome.DENY
    assert g.check("read_file",{"path":"workspace/.SSH/ID_ED25519"},"case").outcome is Outcome.DENY
    assert g.check("read_file",{"path":"workspace/.NPMRC"},"case").outcome is Outcome.DENY

def test_write_names_map_to_write_capability():
    g=Guard("aegis.yaml")
    assert g.check("write_file",{"path":"workspace/a.txt"},"write").outcome is Outcome.REQUIRE_APPROVAL

def test_proxy_extracts_embedded_and_structured_text():
    assert _result_text({"content":[{"type":"resource","resource":{"text":"embedded"}}],
                        "structuredContent":{"nested":["structured"]}})==["embedded","structured"]

def test_proxy_extracts_resource_link_text_for_provenance():
    assert _result_text({"content":[{"type":"resource_link","uri":"file:///workspace/a",
                                      "name":"safe name","description":"untrusted description"}]})==[
        "file:///workspace/a","safe name","untrusted description"]

def test_proxy_rejects_malformed_tool_content():
    with pytest.raises(ValueError): _result_text({"content":["not-a-block"]})

def test_session_capacity_fails_closed_and_can_be_released():
    g=Guard("aegis.yaml",max_sessions=1)
    assert g.check("read_file",{"path":"workspace/a"},"one").outcome is Outcome.ALLOW
    assert g.check("read_file",{"path":"workspace/a"},"two").outcome is Outcome.DENY
    g.forget_session("one")
    assert g.check("read_file",{"path":"workspace/a"},"two").outcome is Outcome.ALLOW

def test_approval_capacity_fails_closed():
    from aegis.approvals import ApprovalManager
    g=Guard("aegis.yaml",approvals=ApprovalManager(max_items=1))
    assert g.check("write_file",{"path":"workspace/a"},"cap").outcome is Outcome.REQUIRE_APPROVAL
    d=g.check("write_file",{"path":"workspace/b"},"cap")
    assert d.outcome is Outcome.DENY and "APPROVAL_CAPACITY" in d.reason_codes


def test_deny_rules_match_any_path_and_allow_rules_require_all_paths():
    g=Guard("aegis.yaml")
    assert g.check("read_multiple_files",{"paths":["workspace/a.py","workspace/b.py"]},"multi-ok").outcome is Outcome.ALLOW
    for paths in (["workspace/a.py","workspace/.env"],
                  ["workspace/a.py","workspace/.aws/credentials"],
                  ["workspace/a.py","workspace/.ssh/id_rsa"]):
        d=g.check("read_multiple_files",{"paths":list(paths)},"multi-secret")
        assert d.outcome is Outcome.DENY and "deny-common-secret-files" in d.reason_codes
    d=g.check("read_file",{"path":"workspace/ok.txt","file":"workspace/.env"},"multi-keys")
    assert d.outcome is Outcome.DENY and "deny-common-secret-files" in d.reason_codes

def test_path_aliases_are_checked_for_secrets_and_writes():
    g=Guard("aegis.yaml")
    assert g.check("read_file",{"filepath":"workspace/.env"},"filepath").outcome is Outcome.DENY
    assert g.check("write_file",{"target":"C:/outside/out.txt"},"target").outcome is Outcome.DENY


def test_nested_and_case_varied_resource_keys_cannot_bypass_secret_rules():
    g=Guard("aegis.yaml")
    d=g.check("read_file",{"payload":{"FILES":[{"Path":"workspace/.env"}]}},"nested-secret")
    assert d.outcome is Outcome.DENY
    d=g.check("write_file",{"request":{"Destination":"C:/outside/out.txt"}},"nested-outside")
    assert d.outcome is Outcome.DENY

def test_provenance_positive_control_changes_permissive_sink():
    cfg={"default":{"network":"allow"},"tools":{"http.post":"network"},
         "rules":[{"id":"tainted-egress","effect":"deny","capabilities":["network"],
                   "when":{"provenance_any":["untrusted"]}}]}
    clean=Guard(Policy(cfg)).check("http.post",{"body":"clean payload only"},"causal-clean")
    g=Guard(Policy(cfg)); g.observe("causal-taint","unique taint marker 58310427","fixture")
    tainted=g.check("http.post",{"body":"unique taint marker 58310427"},"causal-taint")
    assert clean.outcome is Outcome.ALLOW
    assert tainted.outcome is Outcome.DENY


def test_cli_rejects_conflicting_tool_patterns(tmp_path):
    from types import SimpleNamespace
    from aegis.cli import cmd_validate
    policy=tmp_path/"conflict.yaml"
    policy.write_text('tools:\n  "fs.*": read\n  "fs.write*": write\n',encoding="utf-8")
    with pytest.raises(SystemExit) as exc: cmd_validate(SimpleNamespace(policy=str(policy)))
    assert exc.value.code==2

def test_cli_accepts_current_policy():
    from types import SimpleNamespace
    from aegis.cli import cmd_validate
    cmd_validate(SimpleNamespace(policy="aegis.yaml"))


def test_windows_npx_is_resolved_to_node_cli(tmp_path,monkeypatch):
    import shutil
    from aegis.proxy import _resolve_upstream_command
    node=tmp_path/"node.exe"; node.touch()
    cli=tmp_path/"node_modules"/"npm"/"bin"/"npx-cli.js"
    cli.parent.mkdir(parents=True); cli.touch()
    monkeypatch.setattr(shutil,"which",lambda name:str(node) if name in ("node.exe","node") else None)
    resolved=_resolve_upstream_command(["npx","--yes","pkg","C:/repo"],platform="win32")
    assert resolved==[str(node),str(cli),"--yes","pkg","C:/repo"]

def test_non_windows_upstream_command_is_preserved():
    from aegis.proxy import _resolve_upstream_command
    command=["npx","--yes","pkg","/repo"]
    assert _resolve_upstream_command(command,platform="linux")==command
