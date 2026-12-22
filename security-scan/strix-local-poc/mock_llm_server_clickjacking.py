#!/usr/bin/env python3
"""Strix-format mock LLM server, variant: clickjacking (GET /dashboard
sends no X-Frame-Options and no CSP frame-ancestors directive, so it can
be framed by any origin) instead of SQLi/deserialize/mass_assignment/
ssrf/account_enum/xss/traversal/cmdi/header_injection/
mail_header_injection, reusing the same 5-step script shape as
mock_llm_server_deserialize.py (build payload -> send -> verify -> report
-> finish). Unlike the other scenarios, no injected parameter changes the
outcome here -- the check is purely an absence of a defensive header, so
the "payload" step builds a minimal framing harness instead of an
injection string.
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_clickjacking/requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")

BUILD_PAYLOAD_CMD = (
    "printf '<html><body><iframe src=\"http://127.0.0.1:%s/dashboard\" "
    "width=600 height=400></iframe></body></html>' '%s' "
    "> /tmp/clickjacking_frame_poc.html && echo poc written"
) % (VULN_APP_PORT, VULN_APP_PORT)
SEND_PAYLOAD_CMD = (
    f"curl -s -D - -o /dev/null http://127.0.0.1:{VULN_APP_PORT}/dashboard"
)
VERIFY_CMD = (
    f"curl -s -D - -o /dev/null http://127.0.0.1:{VULN_APP_PORT}/dashboard "
    "| grep -iE '^(X-Frame-Options|Content-Security-Policy):' || echo 'NO FRAMING HEADER FOUND'"
)

REPORT_ARGS = {
    "title": "Clickjacking: /dashboard sends no framing-protection headers",
    "description": (
        "The `/dashboard` endpoint returns its page with neither an "
        "`X-Frame-Options` header nor a Content-Security-Policy "
        "`frame-ancestors` directive, so nothing in the HTTP response "
        "stops a browser from rendering this page inside an `<iframe>` "
        "on an attacker-controlled origin."
    ),
    "target": "sqli-lab demo application, /dashboard endpoint",
    "endpoint": "/dashboard",
    "method": "GET",
    "impact": (
        "An attacker can embed /dashboard in an invisible or disguised "
        "iframe on a malicious page and overlay deceptive UI on top of "
        "it, tricking a logged-in victim into clicking the real page's "
        "'Delete account' button while believing they are interacting "
        "with the attacker's page (a classic UI-redress / clickjacking "
        "attack)."
    ),
    "technical_analysis": (
        "The handler `dashboard()` returns `_DASHBOARD_HTML, 200` "
        "directly, with no header manipulation of any kind. Flask's "
        "default response carries no `X-Frame-Options` and no "
        "`Content-Security-Policy` header unless the application sets "
        "one explicitly, so any origin can load this page in a frame "
        "and the browser applies no restriction."
    ),
    "poc_description": (
        "1. Request `/dashboard` and inspect the raw response headers.\n"
        "2. Confirm neither `X-Frame-Options` nor a CSP "
        "`frame-ancestors` directive is present (grepping for either "
        "header name returns nothing).\n"
        "3. A minimal `<iframe src=\"http://.../dashboard\">` harness "
        "page was also written to confirm there is no server-side "
        "control that would prevent this page from being embedded."
    ),
    "poc_script_code": (
        f"curl -s -D - -o /dev/null http://127.0.0.1:{VULN_APP_PORT}/dashboard\n"
        "# -> HTTP/1.1 200 OK\n"
        "# -> Content-Type: text/html; charset=utf-8\n"
        "# -> (no X-Frame-Options, no Content-Security-Policy header present)"
    ),
    "remediation_steps": (
        "Send an explicit `X-Frame-Options: DENY` header and/or a "
        "Content-Security-Policy `frame-ancestors 'none'` directive on "
        "any page that performs sensitive actions and should never be "
        "embeddable. The sibling `/dashboard_safe` handler in this same "
        "file already sets both."
    ),
    "evidence": (
        "The live response headers to /dashboard contained no "
        "`X-Frame-Options` header and no `Content-Security-Policy` "
        "header at all (confirmed by grepping for both header names and "
        "getting no match), directly matching the vulnerability "
        "condition rather than an assumption about default behavior."
    ),
    "assumptions": "None required -- the missing-header condition was reproduced directly against the running target.",
    "counterevidence": (
        "Checked the sibling /dashboard_safe endpoint: its response "
        "headers included both `X-Frame-Options: DENY` and "
        "`Content-Security-Policy: frame-ancestors 'none'`, confirming "
        "the fix is present there and the vulnerable (header-absent) "
        "behavior is specific to /dashboard."
    ),
    "confidence": "high",
    "severity_change_conditions": (
        "Would be higher if /dashboard also lacked any CSRF protection "
        "on the 'Delete account' action it exposes, compounding the "
        "clickjacking primitive into an actually exploitable one-click "
        "attack; that was not separately verified here, so severity is "
        "scoped to the confirmed missing-header condition alone."
    ),
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N", "attack_complexity": "H", "privileges_required": "N",
        "user_interaction": "R", "scope": "U",
        "confidentiality": "N", "integrity": "L", "availability": "N",
    },
    "cwe": "CWE-1021",
    "code_locations": [
        {
            "path": "security-scan/sqli-lab/vulnerable_app.py",
            "start_line": 774, "end_line": 778,
            "label": "dashboard handler returns the page with no framing-protection headers",
            "fix_before": (
                "@app.route(\"/dashboard\", methods=[\"GET\"])\n"
                "def dashboard() -> tuple[str, int]:\n"
                "    return _DASHBOARD_HTML, 200"
            ),
            "fix_after": (
                "@app.route(\"/dashboard\", methods=[\"GET\"])\n"
                "def dashboard() -> tuple[str, int]:\n"
                "    resp = make_response(_DASHBOARD_HTML, 200)\n"
                "    resp.headers[\"X-Frame-Options\"] = \"DENY\"\n"
                "    resp.headers[\"Content-Security-Policy\"] = \"frame-ancestors 'none'\"\n"
                "    return resp"
            ),
        },
    ],
}

FINISH_ARGS = {
    "executive_summary": (
        "One finding was confirmed and filed: clickjacking risk on "
        "/dashboard due to the complete absence of X-Frame-Options and "
        "CSP frame-ancestors headers, reproduced live by inspecting the "
        "raw response headers directly. Scripted mock run reusing the "
        "deserialize scenario's 5-step shape (build payload -> send -> "
        "verify -> report -> finish)."
    ),
    "methodology": (
        "Scripted mock LLM: wrote a minimal iframe harness referencing "
        "/dashboard, requested /dashboard directly and inspected its raw "
        "response headers, confirmed via grep that neither "
        "X-Frame-Options nor Content-Security-Policy was present, filed "
        "the finding via create_vulnerability_report, then ended the "
        "scan."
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
    os.makedirs("/tmp/mock_llm_clickjacking", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (clickjacking scenario) listening on 127.0.0.1:{port}\n")
    srv.serve_forever()
