#!/usr/bin/env python3
"""Strix-format mock LLM server, variant: account enumeration (GET
/register?email=... returns a distinct 409 error only for an
already-registered address) instead of SQLi/deserialize/mass_assignment/
ssrf, reusing the same 5-step script shape as mock_llm_server_deserialize.py
(build payload -> send -> verify -> report -> finish).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_account_enum/requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
KNOWN_EMAIL = "alice@example.com"
UNKNOWN_EMAIL = "notregistered@example.com"

BUILD_PAYLOAD_CMD = (
    f"echo 'baseline={UNKNOWN_EMAIL} known={KNOWN_EMAIL}' "
    "> /tmp/account_enum_payload.txt && echo payload written"
)
SEND_PAYLOAD_CMD = (
    f"echo 'baseline:'; "
    f"curl -s -o /dev/null -w '%{{http_code}}\\n' -G http://127.0.0.1:{VULN_APP_PORT}/register "
    f"--data-urlencode email={UNKNOWN_EMAIL}; "
    f"echo 'known-registered:'; "
    f"curl -s -o /dev/null -w '%{{http_code}}\\n' -G http://127.0.0.1:{VULN_APP_PORT}/register "
    f"--data-urlencode email={KNOWN_EMAIL}"
)
VERIFY_CMD = (
    f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/register "
    f"--data-urlencode email={KNOWN_EMAIL}"
)

REPORT_ARGS = {
    "title": "Account Enumeration in /register via distinct error response",
    "description": (
        "The `/register` endpoint returns a distinct HTTP status (409) and "
        "error message only when the submitted email address is already "
        "registered, while any other address is silently accepted with a "
        "200. This observable difference lets an outside party test any "
        "email address and learn whether it has an account, without ever "
        "needing to authenticate."
    ),
    "target": "sqli-lab demo application, /register endpoint",
    "endpoint": "/register",
    "method": "GET",
    "impact": (
        "An unauthenticated attacker can enumerate which email addresses "
        "are registered users, enabling targeted phishing and credential-"
        "stuffing campaigns against confirmed accounts, and leaking a "
        "privacy-sensitive fact (account existence) about arbitrary third "
        "parties."
    ),
    "technical_analysis": (
        "The handler checks `if email in KNOWN_EMAILS` and returns a "
        "different status code and body (409, 'this email is already "
        "registered') only in that branch; every other input falls "
        "through to the 200 'Registration received' response. The branch "
        "itself -- not any error message wording -- is what leaks the "
        "fact, so even a generic error page at a distinct status code "
        "would still be enumerable."
    ),
    "poc_description": (
        "1. Request `/register` with an address that is almost certainly "
        "not registered (baseline) -> 200.\n"
        "2. Request the same endpoint with a known, pre-seeded address "
        "(`alice@example.com`) -> 409, with an explicit 'already "
        "registered' message.\n"
        "3. Repeat the known-address request a second time to confirm the "
        "409 is stable and not a one-off anomaly."
    ),
    "poc_script_code": (
        f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/register --data-urlencode email={UNKNOWN_EMAIL}\n"
        "# -> \"Registration received.\" (200)\n"
        f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/register --data-urlencode email={KNOWN_EMAIL}\n"
        "# -> \"Error: this email is already registered.\" (409)"
    ),
    "remediation_steps": (
        "Return an identical response (status code and body) regardless "
        "of whether the address is already registered -- e.g. always "
        "reply 'If this email is valid, a confirmation has been sent.' "
        "with a 200. The sibling `/register_safe` handler in this same "
        "file already does this correctly."
    ),
    "evidence": (
        "A baseline (almost certainly unregistered) address returned 200, "
        "while the pre-seeded alice@example.com address returned 409 with "
        "an explicit 'already registered' message, on two independent "
        "requests -- confirming the status/body difference reliably "
        "discloses registration status rather than being incidental noise."
    ),
    "assumptions": "None required -- the enumeration was reproduced directly against the running target.",
    "counterevidence": (
        "Checked the sibling /register_safe endpoint with the identical "
        "known address: it returned the same 200 'confirmation has been "
        "sent' response as an unregistered address, confirming the fix "
        "removes the distinguishing signal and the vulnerable behavior is "
        "specific to /register."
    ),
    "confidence": "high",
    "severity_change_conditions": (
        "Would be higher if the same signal also disclosed a password or "
        "other secret; here it discloses account existence only, so "
        "severity is capped at a confidentiality-only, low-impact issue."
    ),
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
        "user_interaction": "N", "scope": "U",
        "confidentiality": "L", "integrity": "N", "availability": "N",
    },
    "cwe": "CWE-203",
    "code_locations": [
        {
            "path": "security-scan/sqli-lab/vulnerable_app.py",
            "start_line": 611, "end_line": 613,
            "label": "register handler branches on membership, leaking account existence",
            "fix_before": (
                "    if email in KNOWN_EMAILS:\n"
                "        return \"Error: this email is already registered.\", 409\n"
                "    KNOWN_EMAILS.add(email)\n"
                "    return \"Registration received.\", 200"
            ),
            "fix_after": (
                "    KNOWN_EMAILS.add(email)\n"
                "    return \"If this email is valid, a confirmation has been sent.\", 200"
            ),
        },
    ],
}

FINISH_ARGS = {
    "executive_summary": (
        "One finding was confirmed and filed: account enumeration in "
        "/register via a distinct 409 response for already-registered "
        "emails, reproduced live against a baseline and a known address, "
        "confirmed stable on a repeat request. Scripted mock run reusing "
        "the deserialize scenario's 5-step shape (build payload -> send "
        "-> verify -> report -> finish)."
    ),
    "methodology": (
        "Scripted mock LLM: sent a baseline (unregistered) email and a "
        "known-registered email to /register, observed the 200 vs 409 "
        "status difference, verified it held on a repeat request, filed "
        "the finding via create_vulnerability_report, then ended the scan."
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
    os.makedirs("/tmp/mock_llm_account_enum", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (account_enum scenario) listening on 127.0.0.1:{port}\n")
    srv.serve_forever()
