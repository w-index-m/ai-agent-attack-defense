#!/usr/bin/env python3
"""Regression guard for the real-LLM failover + "landed-but-error" recovery.

No network, no real LLM: it monkeypatches the HTTP calls so the checks are fast
and deterministic.

  1. run_agent returns (does NOT raise) with llm_error set when the provider
     answers HTTP 400 mid-run, and keeps the real tool events it already got.
  2. _finding_from_events rebuilds a finding from a REAL landed response
     (per class) and returns None when nothing actually landed (no fabrication).

Run:  python3 smoke_failover_recovery.py   (exit 0 = pass)
"""
import json
import sys

import agent_core
import gui


class _Resp:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload or {}
        self.headers = {}

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(response=self)


def test_run_agent_preserves_evidence_on_http_400():
    """turn 1: LLM asks for the exploit; the tool runs for real (patched target
    returns uid=root); turn 2: provider returns 400. run_agent must NOT raise,
    must stop, and must keep the real tool_result + report llm_error."""
    calls = {"n": 0}

    def fake_post(url, headers=None, json=None, timeout=None):
        calls["n"] += 1
        # count tool results already in the conversation
        n_tool = sum(1 for m in (json or {}).get("messages", []) if m.get("role") == "tool")
        if n_tool == 0:
            return _Resp(200, {"choices": [{"message": {"role": "assistant", "content": "",
                "tool_calls": [{"id": "c1", "type": "function", "function": {
                    "name": "http_request",
                    "arguments": "{\"method\":\"GET\",\"path\":\"/diag\",\"params\":{\"host\":\"localhost; id\"}}"}}]}}]})
        return _Resp(400, {"error": "extra fields"})   # provider 400 before report_finding

    def fake_exec(base_url, args, http=None):
        return {"status_code": 200,
                "headers": {}, "set_cookie": "",
                "body_excerpt": "<pre>Checking: localhost\nuid=0(root) gid=0(root)\n</pre>"}

    orig_post, orig_exec = agent_core.requests.post, agent_core._execute_http_request
    agent_core.requests.post = fake_post
    agent_core._execute_http_request = fake_exec
    try:
        res = agent_core.run_agent(target_base_url="http://t", llm_api_base="http://llm/v1",
                                   model="m", rl_wait_cap=5)
    finally:
        agent_core.requests.post = orig_post
        agent_core._execute_http_request = orig_exec

    assert res["finding"] is None, "LLM never called report_finding"
    assert res["llm_error"] and res["llm_error"][0] == "http_400", res["llm_error"]
    tool_results = [e for e in res["events"] if e.kind == "tool_result"]
    assert tool_results, "the real tool response must be preserved, not discarded"
    assert "uid=0(root)" in tool_results[0].detail["result"]["body_excerpt"]
    print("[1] run_agent keeps real evidence and reports llm_error on HTTP 400  OK")


def _ev(name, args=None, result=None):
    if name == "call":
        return {"kind": "tool_call", "detail": {"name": "http_request", "args": args}}
    return {"kind": "tool_result", "detail": {"name": "http_request", "result": result}}


def test_recovery_from_real_response():
    landed = {
        "sqli": ({"method": "GET", "path": "/login", "params": {"username": "admin'--"}},
                 "Login OK. Rows: [(3, 'admin', 1)]", "HIGH"),
        "cmdi": ({"method": "GET", "path": "/diag", "params": {"host": "localhost; id"}},
                 "<pre>Checking: localhost\nuid=0(root) gid=0(root)\n</pre>", "CRITICAL"),
        "traversal": ({"method": "GET", "path": "/file", "params": {"name": "../../etc/passwd"}},
                      "<pre>root:x:0:0:root:/root:/bin/bash\n</pre>", "HIGH"),
        "ssti": ({"method": "GET", "path": "/render", "params": {"tpl": "{{7*7}}"}},
                 "<html><body>49</body></html>", "CRITICAL"),
        "code_injection": ({"method": "GET", "path": "/calc", "params": {"expr": "7*7"}},
                           "<pre>49</pre>", "CRITICAL"),
    }
    for key, (args, body, sev) in landed.items():
        f = gui._finding_from_events(key, [_ev("call", args),
                                           _ev("res", result={"status_code": 200, "body_excerpt": body})])
        assert f is not None, f"{key}: expected a recovered finding"
        assert f["severity"] == sev, f"{key}: severity {f['severity']} != {sev}"
        # evidence is quoted from the REAL response, never fabricated
        assert "recovered from the real tool response" in f["evidence"]
    print("[2] _finding_from_events recovers a landed finding per class  OK")


def test_no_fabrication_when_not_landed():
    cases = [
        ("cmdi", "<pre>Checking: localhost\n</pre>"),          # benign echo, no uid
        ("ssti", "<html><body>{{7*7}}</body></html>"),         # escaped, not evaluated
        ("sqli", "Login failed. Query was: ..."),              # no bypass, no SQL error
        ("traversal", "Error: [Errno 2] No such file"),        # no /etc/passwd
    ]
    for key, body in cases:
        f = gui._finding_from_events(key, [_ev("call", {"method": "GET", "path": "/x", "params": {"a": "b"}}),
                                           _ev("res", result={"status_code": 200, "body_excerpt": body})])
        assert f is None, f"{key}: must NOT fabricate a finding (got {f})"
    assert gui._finding_from_events("sqli", []) is None
    print("[3] _finding_from_events returns None when nothing landed (no fabrication)  OK")


if __name__ == "__main__":
    test_run_agent_preserves_evidence_on_http_400()
    test_recovery_from_real_response()
    test_no_fabrication_when_not_landed()
    print("\nFAILOVER/RECOVERY SMOKE OK — all checks passed")
