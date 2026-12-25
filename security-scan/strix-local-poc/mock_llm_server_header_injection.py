#!/usr/bin/env python3
"""Strix-format mock LLM server, variant: HTTP header injection (GET
/header_inject?next=... goes straight into a raw WSGI header list, so a
CR/LF in the value splits the response into an extra attacker-chosen
header) instead of SQLi/deserialize/mass_assignment/ssrf/account_enum/
xss/traversal/cmdi, reusing the same 5-step script shape as
mock_llm_server_deserialize.py (build payload -> send -> verify -> report
-> finish).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_header_injection/requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
PAYLOAD = "/evil\r\nSet-Cookie: hdrinj=1"

BUILD_PAYLOAD_CMD = (
    f"printf 'payload=%s' '{PAYLOAD}' > /tmp/header_injection_payload.txt && echo payload written"
)
SEND_PAYLOAD_CMD = (
    f"curl -s -D - -o /dev/null -G http://127.0.0.1:{VULN_APP_PORT}/header_inject "
    f"--data-urlencode next='{PAYLOAD}'"
)
VERIFY_CMD = (
    f"curl -s -D - -o /dev/null -G http://127.0.0.1:{VULN_APP_PORT}/header_inject "
    f"--data-urlencode next='{PAYLOAD}' | grep -i '^Set-Cookie: hdrinj=1'"
)

REPORT_ARGS = {
    "title": "HTTP Response Header Injection (CRLF) in /header_inject via next parameter",
    "description": (
        "The `/header_inject` endpoint builds the `Location` response "
        "header directly from the caller-supplied `next` query parameter "
        "using the raw WSGI header-list interface, with no validation "
        "that the value is free of CR/LF characters. A `next` value "
        "containing `\\r\\n` terminates the `Location` header early and "
        "lets the attacker inject an arbitrary extra response header, "
        "such as `Set-Cookie`."
    ),
    "target": "sqli-lab demo application, /header_inject endpoint",
    "endpoint": "/header_inject",
    "method": "GET",
    "impact": (
        "An attacker who can get a victim to follow a crafted "
        "/header_inject?next=... link can inject arbitrary response "
        "headers into the victim's browser, including attacker-chosen "
        "cookies (session fixation), cache-control headers (response "
        "cache poisoning), or -- depending on the frontend/proxy stack -- "
        "a full HTTP response split that smuggles an entirely separate, "
        "attacker-controlled response to the victim or a shared cache."
    ),
    "technical_analysis": (
        "The handler is wired in as a raw WSGI middleware "
        "(`_header_injection_dispatch`), bypassing Flask's own "
        "`Response` object, whose header setters normally reject "
        "embedded CR/LF outright. It builds "
        "`headers = [(\"Content-Type\", \"text/plain\"), "
        "(\"Location\", nxt)]` directly from the unsanitized query "
        "parameter and passes it to `start_response`, so a `next` value "
        "of `/evil\\r\\nSet-Cookie: hdrinj=1` is emitted on the wire "
        "exactly as written -- the `\\r\\n` ends the `Location` header "
        "and the following text becomes a new, independent header line."
    ),
    "poc_description": (
        "1. Request `/header_inject` with "
        "`next=/evil\\r\\nSet-Cookie: hdrinj=1`.\n"
        "2. The raw response headers contain a literal, attacker-chosen "
        "`Set-Cookie: hdrinj=1` line that was never set by the "
        "application's own logic, confirming the CRLF split the response "
        "into an extra header.\n"
        "3. Re-request and grep specifically for that injected "
        "`Set-Cookie` header to confirm it is present and well-formed, "
        "not an artifact of the first request."
    ),
    "poc_script_code": (
        f"curl -s -D - -o /dev/null -G http://127.0.0.1:{VULN_APP_PORT}/header_inject "
        f"--data-urlencode next='{PAYLOAD}'\n"
        "# -> HTTP/1.1 302 Found\n"
        "# -> Location: /evil\n"
        "# -> Set-Cookie: hdrinj=1   <- injected, not sent by the app's own logic"
    ),
    "remediation_steps": (
        "Strip or reject CR/LF characters from any value placed into a "
        "response header before emitting it, e.g. "
        "`nxt.replace(\"\\r\", \"\").replace(\"\\n\", \"\")`. The sibling "
        "`/header_inject_safe` handler in this same file already does "
        "this, and additionally benefits from routing through Flask's "
        "normal `Response` object, which rejects embedded newlines as a "
        "second layer of defense."
    ),
    "evidence": (
        "The live raw response headers to the CRLF payload contained a "
        "literal `Set-Cookie: hdrinj=1` line that the application's own "
        "code never sets under normal operation, and a second, "
        "independent request reproduced the identical injected header -- "
        "confirming the behavior is deterministic and genuinely caused "
        "by the unsanitized next parameter, not a one-off artifact."
    ),
    "assumptions": "None required -- the header injection was reproduced directly against the running target.",
    "counterevidence": (
        "Checked the sibling /header_inject_safe endpoint with the "
        "identical CRLF payload: the response's Location header "
        "contained the CR/LF-stripped literal text instead of splitting "
        "into a second header, and no injected Set-Cookie header was "
        "present -- confirming the fix neutralizes the payload and the "
        "vulnerable behavior is specific to /header_inject."
    ),
    "confidence": "high",
    "severity_change_conditions": (
        "Would be higher if the deployment sits behind a reverse proxy "
        "or cache vulnerable to full HTTP response splitting/smuggling "
        "from this same primitive; here the confirmed impact is limited "
        "to single-header injection (Set-Cookie) in a direct client "
        "connection, which keeps severity at the confirmed single-header "
        "level rather than the higher response-splitting ceiling."
    ),
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
        "user_interaction": "R", "scope": "U",
        "confidentiality": "L", "integrity": "L", "availability": "N",
    },
    "cwe": "CWE-113",
    "code_locations": [
        {
            "path": "security-scan/sqli-lab/vulnerable_app.py",
            "start_line": 701, "end_line": 712,
            "label": "raw WSGI dispatch builds Location header from unsanitized next",
            "fix_before": (
                "        nxt = params.get(\"next\", [\"/\"])[0]\n"
                "        headers = [(\"Content-Type\", \"text/plain\"), (\"Location\", nxt)]\n"
                "        start_response(\"302 Found\", headers)\n"
                "        return [b\"\"]"
            ),
            "fix_after": (
                "        nxt = params.get(\"next\", [\"/\"])[0]\n"
                "        safe_next = nxt.replace(\"\\r\", \"\").replace(\"\\n\", \"\")\n"
                "        headers = [(\"Content-Type\", \"text/plain\"), (\"Location\", safe_next)]\n"
                "        start_response(\"302 Found\", headers)\n"
                "        return [b\"\"]"
            ),
        },
    ],
}

FINISH_ARGS = {
    "executive_summary": (
        "One finding was confirmed and filed: HTTP response header "
        "injection (CRLF) in /header_inject via the next parameter, "
        "reproduced live by injecting an unauthorized Set-Cookie header "
        "and confirming it on a repeat request. Scripted mock run "
        "reusing the deserialize scenario's 5-step shape (build payload "
        "-> send -> verify -> report -> finish)."
    ),
    "methodology": (
        "Scripted mock LLM: sent a CRLF payload "
        "(/evil\\r\\nSet-Cookie: hdrinj=1) as the next parameter to "
        "/header_inject, observed the injected Set-Cookie header appear "
        "in the raw response headers, re-verified by grepping a second "
        "response for that exact header line, filed the finding via "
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
    os.makedirs("/tmp/mock_llm_header_injection", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (header_injection scenario) listening on 127.0.0.1:{port}\n")
    srv.serve_forever()
