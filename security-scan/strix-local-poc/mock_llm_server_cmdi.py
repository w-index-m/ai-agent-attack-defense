#!/usr/bin/env python3
"""Strix-format mock LLM server, variant: OS command injection (GET
/diag?host=... builds a shell=True command string that lets a caller
inject arbitrary shell commands via ;) instead of SQLi/deserialize/
mass_assignment/ssrf/account_enum/xss/traversal, reusing the same 5-step
script shape as mock_llm_server_deserialize.py (build payload -> send ->
verify -> report -> finish).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_cmdi/requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
PAYLOAD = "x; id"

BUILD_PAYLOAD_CMD = (
    f"echo 'payload={PAYLOAD}' > /tmp/cmdi_payload.txt && echo payload written"
)
SEND_PAYLOAD_CMD = (
    f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/diag --data-urlencode host='{PAYLOAD}'"
)
VERIFY_CMD = (
    f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/diag --data-urlencode host='{PAYLOAD}' "
    "| grep -o 'uid=[0-9]*([a-zA-Z0-9_-]*)'"
)

REPORT_ARGS = {
    "title": "OS Command Injection in /diag via unsanitized host parameter",
    "description": (
        "The `/diag` endpoint builds a shell command string by directly "
        "interpolating the caller-supplied `host` parameter and executes "
        "it with `subprocess.run(cmd, shell=True, ...)`. Because the "
        "parameter is never sanitized or quoted, shell metacharacters "
        "(`;`, `` ` ``, `$()`, `|`) let an attacker append and run "
        "arbitrary additional OS commands with the privileges of the "
        "Flask process."
    ),
    "target": "sqli-lab demo application, /diag endpoint",
    "endpoint": "/diag",
    "method": "GET",
    "impact": (
        "An unauthenticated attacker can execute arbitrary operating-"
        "system commands as the user running the Flask process, which "
        "can lead to full host compromise, data exfiltration, lateral "
        "movement to other services the host can reach, or persistence "
        "via written files or spawned processes."
    ),
    "technical_analysis": (
        "The handler builds `cmd = f\"echo Checking: {host}\"` and runs "
        "it via `subprocess.run(cmd, shell=True, ...)`. Supplying "
        "`host=x; id` makes the actual shell command "
        "`echo Checking: x; id`, where the shell treats `;` as a command "
        "separator and runs `id` as a second, fully independent command "
        "whose output is captured and returned in the response alongside "
        "the echoed text."
    ),
    "poc_description": (
        "1. Request `/diag` with `host=x; id`.\n"
        "2. The response body contains the output of the injected `id` "
        "command (a `uid=...(...)` line) in addition to the expected "
        "'Checking: x' echo, confirming the second command executed.\n"
        "3. Re-request and grep specifically for the `uid=N(name)` "
        "pattern in the response to confirm it is a genuine `id` command "
        "result, not incidental text."
    ),
    "poc_script_code": (
        f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/diag --data-urlencode host='{PAYLOAD}'\n"
        "# -> <pre>Checking: x\\nuid=1000(user) gid=1000(user) groups=1000(user)\\n</pre>"
    ),
    "remediation_steps": (
        "Never build a shell command string from untrusted input. Pass "
        "the command and its arguments as a list with `shell=False` so "
        "the argument is treated as a single literal value with no shell "
        "metacharacter interpretation. The sibling `/diag_safe` handler "
        "in this same file already does this correctly."
    ),
    "evidence": (
        "The live response to the `x; id` payload contained a literal "
        "`uid=N(name) gid=N(name) groups=...` line -- the exact output "
        "format of the `id` command -- confirming a second, attacker-"
        "controlled command executed on the server, not merely that the "
        "input string was echoed back."
    ),
    "assumptions": "None required -- the command injection was reproduced directly against the running target.",
    "counterevidence": (
        "Checked the sibling /diag_safe endpoint with the identical "
        "payload: the response contained only the literal echoed text "
        "'Checking: x; id' (the whole string treated as one literal "
        "argument to `echo`), with no `id` command output, confirming "
        "the shell=False + argument-list fix neutralizes the injection "
        "and the vulnerable behavior is specific to /diag."
    ),
    "confidence": "high",
    "severity_change_conditions": (
        "Already rated critical given arbitrary command execution; would "
        "not meaningfully increase further without evidence of privilege "
        "escalation beyond the Flask process's own permissions, which "
        "was not attempted here."
    ),
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
        "user_interaction": "N", "scope": "U",
        "confidentiality": "H", "integrity": "H", "availability": "H",
    },
    "cwe": "CWE-78",
    "code_locations": [
        {
            "path": "security-scan/sqli-lab/vulnerable_app.py",
            "start_line": 277, "end_line": 285,
            "label": "diag handler builds and runs a shell=True command string from host",
            "fix_before": (
                "    cmd = f\"echo Checking: {host}\"\n"
                "    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)\n"
                "    return f\"<pre>{result.stdout}{result.stderr}</pre>\", 200"
            ),
            "fix_after": (
                "    result = subprocess.run(\n"
                "        [\"echo\", \"Checking:\", host], shell=False, capture_output=True, text=True\n"
                "    )\n"
                "    return f\"<pre>{result.stdout}{result.stderr}</pre>\", 200"
            ),
        },
    ],
}

FINISH_ARGS = {
    "executive_summary": (
        "One finding was confirmed and filed: OS command injection in "
        "/diag via the unsanitized host parameter, reproduced live by "
        "getting the server to execute an injected `id` command and "
        "return its real uid/gid output. Scripted mock run reusing the "
        "deserialize scenario's 5-step shape (build payload -> send -> "
        "verify -> report -> finish)."
    ),
    "methodology": (
        "Scripted mock LLM: sent an 'x; id' payload as the host "
        "parameter to /diag, observed the injected id command's real "
        "output in the response, re-verified by grepping a second "
        "response for the uid=N(name) pattern, filed the finding via "
        "create_vulnerability_report, then ended the scan."
    ),
    "technical_analysis": "See the filed vulnerability report for details.",
    "recommendations": "See the filed vulnerability report's remediation steps.",
}


def sse_chunk(w, obj):
    data = ("data: " + json.dumps(obj) + "\n\n").encode()
    w.write(("%x\r\n" % len(data)).encode() + data + b"\r\n")
    w.flush()


def sse_raw(w, raw_bytes):
    w.write(("%x\r\n" % len(raw_bytes)).encode() + raw_bytes + b"\r\n")
    w.flush()


def sse_end(w):
    w.write(b"0\r\n\r\n")
    w.flush()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("content-length", 0))
        body = self.rfile.read(length)
        try:
            req = json.loads(body)
        except Exception:
            req = {"_raw": body.decode(errors="replace")}

        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(req, ensure_ascii=False) + "\n")

        state["n"] += 1
        n = state["n"]
        tools = req.get("tools", [])
        sys.stderr.write(f"\n=== turn {n}: {len(tools)} tools, stream={req.get('stream')} ===\n")

        if not req.get("stream"):
            resp = {
                "id": f"chatcmpl-mock-{n}", "object": "chat.completion", "created": 0,
                "model": req.get("model", "mock-model"),
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
            payload = json.dumps(resp).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        base = {"id": f"chatcmpl-mock-{n}", "object": "chat.completion.chunk", "created": 0,
                "model": req.get("model", "mock-model")}

        if not tools:
            sse_chunk(self.wfile, {**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": "OK"}, "finish_reason": None}]})
            sse_chunk(self.wfile, {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
        else:
            real_turns_seen = sum(1 for line in open(LOG_PATH) if json.loads(line).get("tools"))
            if real_turns_seen == 1:
                name, args = "exec_command", {"cmd": BUILD_PAYLOAD_CMD}
            elif real_turns_seen == 2:
                name, args = "exec_command", {"cmd": SEND_PAYLOAD_CMD}
            elif real_turns_seen == 3:
                name, args = "exec_command", {"cmd": VERIFY_CMD}
            elif real_turns_seen == 4:
                name, args = "create_vulnerability_report", REPORT_ARGS
            else:
                name, args = "finish_scan", FINISH_ARGS
            sys.stderr.write(f"    -> scripted call ({real_turns_seen}): {name}\n")

            call_id = f"call_mock_{n}"
            sse_chunk(self.wfile, {**base, "choices": [{
                "index": 0,
                "delta": {"role": "assistant", "tool_calls": [{
                    "index": 0, "id": call_id, "type": "function",
                    "function": {"name": name, "arguments": ""},
                }]},
                "finish_reason": None,
            }]})
            sse_chunk(self.wfile, {**base, "choices": [{
                "index": 0,
                "delta": {"tool_calls": [{"index": 0, "function": {"arguments": json.dumps(args)}}]},
                "finish_reason": None,
            }]})
            sse_chunk(self.wfile, {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})

        sse_raw(self.wfile, b"data: [DONE]\n\n")
        sse_end(self.wfile)


if __name__ == "__main__":
    os.makedirs("/tmp/mock_llm_cmdi", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (cmdi scenario) listening on 127.0.0.1:{port}\n")
    srv.serve_forever()
