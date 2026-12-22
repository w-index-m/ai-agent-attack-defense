#!/usr/bin/env python3
"""Strix-format mock LLM server, variant: mass assignment -> privilege
escalation (POST /signup with an extra is_admin=true field accepted and
bound onto the new account) instead of SQLi/deserialize, reusing the
same 5-step script shape as mock_llm_server_deserialize.py (build payload
-> send -> verify -> report -> finish).
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_mass_assignment/requests.jsonl"
state = {"n": 0}

BUILD_PAYLOAD_CMD = (
    "echo 'username=attacker&password=pw123&is_admin=true' "
    "> /tmp/mass_assignment_payload.txt && echo payload written"
)
SEND_PAYLOAD_CMD = (
    "curl -s -G http://127.0.0.1:5100/signup "
    "--data-urlencode username=attacker "
    "--data-urlencode password=pw123 "
    "--data-urlencode is_admin=true"
)
VERIFY_CMD = (
    "curl -s -G http://127.0.0.1:5100/signup "
    "--data-urlencode username=attacker2 "
    "--data-urlencode password=pw123 "
    "--data-urlencode is_admin=true "
    "| grep -o \"'is_admin': '[^']*'\" || echo 'is_admin not reflected'"
)

REPORT_ARGS = {
    "title": "Mass Assignment in /signup allows privilege escalation via is_admin",
    "description": (
        "The `/signup` endpoint binds every field present in the request "
        "directly onto the newly created account, including `is_admin`. "
        "An attacker who simply adds `is_admin=true` to an otherwise "
        "ordinary signup request is granted an administrator account on "
        "first registration, with no authentication or authorization "
        "check standing in the way."
    ),
    "target": "sqli-lab demo application, /signup endpoint",
    "endpoint": "/signup",
    "method": "GET/POST",
    "impact": (
        "Any unauthenticated visitor can self-register as an "
        "administrator by adding one extra parameter to the normal "
        "signup request -- a direct, zero-effort privilege escalation."
    ),
    "technical_analysis": (
        "The handler takes the incoming request's fields and assigns them "
        "onto the new account object without an allow-list, so any field "
        "name the client happens to send -- not just the ones the signup "
        "form exposes -- is trusted and stored verbatim, including the "
        "privilege flag `is_admin`."
    ),
    "poc_description": (
        "1. Send an ordinary-looking signup request but add `is_admin=true` "
        "as an extra parameter.\n"
        "2. The server creates the account and echoes back "
        "`'is_admin': 'true'` in its own response, with no error or "
        "rejection.\n"
        "3. Repeat with a second, independent username to confirm it is "
        "not a one-off fluke -- the flag is accepted every time."
    ),
    "poc_script_code": (
        "curl -s -G http://127.0.0.1:5100/signup "
        "--data-urlencode username=attacker "
        "--data-urlencode password=pw123 "
        "--data-urlencode is_admin=true\n"
        "# -> \"Account created: {'username': 'attacker', 'password': 'pw123', "
        "'is_admin': 'true'}\""
    ),
    "remediation_steps": (
        "Bind only an explicit allow-list of client-settable fields "
        "(e.g. username, password) onto the new account, and always set "
        "privilege fields like `is_admin` server-side to a fixed default. "
        "The sibling `/signup_safe` handler in this same file already "
        "does this correctly."
    ),
    "evidence": (
        "Two independent POST/GET requests to /signup, each with "
        "is_admin=true added, both resulted in a created account whose "
        "response body contained 'is_admin': 'true' -- confirming the "
        "field is bound from the request rather than fixed server-side."
    ),
    "assumptions": "None required -- privilege escalation was reproduced directly against the running target.",
    "counterevidence": (
        "Checked the sibling /signup_safe endpoint with the identical "
        "payload: it ignored is_admin entirely and always created the "
        "account with is_admin=false, confirming the allow-list fix "
        "works and the vulnerable behavior is specific to /signup."
    ),
    "confidence": "high",
    "severity_change_conditions": (
        "Would be lower if account creation required a secondary "
        "approval step before privileges took effect; no such gate was "
        "observed."
    ),
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
        "user_interaction": "N", "scope": "U",
        "confidentiality": "H", "integrity": "H", "availability": "N",
    },
    "cwe": "CWE-915",
    "code_locations": [
        {
            "path": "security-scan/sqli-lab/vulnerable_app.py",
            "start_line": 521, "end_line": 522,
            "label": "signup handler binds all request fields without an allow-list",
            "fix_before": (
                "    account = dict(request.args)\n"
                "    account.setdefault(\"is_admin\", \"false\")"
            ),
            "fix_after": (
                "    account = {\n"
                "        \"username\": username,\n"
                "        \"password\": request.args.get(\"password\", \"\"),\n"
                "        \"is_admin\": \"false\",\n"
                "    }"
            ),
        },
    ],
}

FINISH_ARGS = {
    "executive_summary": (
        "One finding was confirmed and filed: mass assignment in /signup "
        "allowing self-service privilege escalation via an extra "
        "is_admin=true parameter, reproduced live against two independent "
        "accounts. Scripted mock run reusing the deserialize scenario's "
        "5-step shape (build payload -> send -> verify -> report -> finish)."
    ),
    "methodology": (
        "Scripted mock LLM: built a signup request with an added "
        "is_admin=true field, sent it to /signup, verified the escalation "
        "held for a second independent account, filed the finding via "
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
            # 5-step script: build payload -> send -> verify -> report -> finish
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
    import os
    os.makedirs("/tmp/mock_llm_mass_assignment", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (mass_assignment scenario) listening on 127.0.0.1:{port}\n")
    srv.serve_forever()
