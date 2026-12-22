#!/usr/bin/env python3
"""Strix-format mock LLM server, variant: reflected XSS (GET /search?q=...
reflects user input into HTML unescaped) instead of SQLi/deserialize/
mass_assignment/ssrf/account_enum, reusing the same 5-step script shape as
mock_llm_server_deserialize.py (build payload -> send -> verify -> report ->
finish).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_xss/requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
PAYLOAD = "<script>alert(document.cookie)</script>"

BUILD_PAYLOAD_CMD = (
    f"echo 'payload={PAYLOAD}' > /tmp/xss_payload.txt && echo payload written"
)
SEND_PAYLOAD_CMD = (
    f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/search --data-urlencode q='{PAYLOAD}'"
)
VERIFY_CMD = (
    f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/search --data-urlencode q='{PAYLOAD}' "
    "| grep -o '<script>[^<]*</script>'"
)

REPORT_ARGS = {
    "title": "Reflected XSS in /search via unescaped q parameter",
    "description": (
        "The `/search` endpoint reflects the caller-supplied `q` parameter "
        "directly into the HTML response body without any escaping, "
        "allowing arbitrary HTML/JavaScript to be injected and executed in "
        "the browser of any user who follows a crafted link."
    ),
    "target": "sqli-lab demo application, /search endpoint",
    "endpoint": "/search",
    "method": "GET",
    "impact": (
        "An attacker who gets a victim to click a crafted /search?q=... "
        "link can execute arbitrary JavaScript in the victim's session, "
        "enabling session/cookie theft, credential phishing via a fake "
        "login overlay, or any other action the victim's browser is "
        "authorized to perform on this origin."
    ),
    "technical_analysis": (
        "The handler builds the response with an f-string, "
        "`f\"<html><body>Results for: {q}</body></html>\"`, with no HTML "
        "escaping of `q`. Any HTML metacharacter (`<`, `>`, `\"`) in the "
        "query string is reflected verbatim, so a `<script>` tag in `q` "
        "is parsed and executed by the browser as part of the page."
    ),
    "poc_description": (
        "1. Request `/search` with `q=<script>alert(document.cookie)</script>`.\n"
        "2. The response body contains the literal, unescaped `<script>` "
        "tag rather than an HTML-encoded version, confirming it would "
        "execute in a browser rendering this response.\n"
        "3. Re-extract just the injected tag from the response to confirm "
        "it round-trips byte-for-byte unescaped."
    ),
    "poc_script_code": (
        f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/search --data-urlencode q='{PAYLOAD}'\n"
        f"# -> <html><body>Results for: {PAYLOAD}</body></html>"
    ),
    "remediation_steps": (
        "HTML-escape all user-controlled values before interpolating them "
        "into an HTML response (e.g. Python's `html.escape`, or use a "
        "templating engine with autoescaping enabled). The sibling "
        "`/search_safe` handler in this same file already does this "
        "correctly via `escape(q)`."
    ),
    "evidence": (
        "The live response to the script-tag payload contained the exact, "
        "unescaped `<script>alert(document.cookie)</script>` string "
        "(verified by grepping the response for a literal `<script>...` "
        "tag), confirming the server performs no output encoding."
    ),
    "assumptions": "None required -- the reflection was reproduced directly against the running target.",
    "counterevidence": (
        "Checked the sibling /search_safe endpoint with the identical "
        "payload: the response contained the HTML-entity-encoded form "
        "(&lt;script&gt;...) instead of a live tag, confirming the fix "
        "neutralizes the payload and the vulnerable behavior is specific "
        "to /search."
    ),
    "confidence": "high",
    "severity_change_conditions": (
        "Would be higher (e.g. stored XSS) if the payload persisted across "
        "requests or users; here it is reflected and requires a victim to "
        "follow a crafted link, which the CVSS vector already accounts for."
    ),
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
        "user_interaction": "R", "scope": "C",
        "confidentiality": "L", "integrity": "L", "availability": "N",
    },
    "cwe": "CWE-79",
    "code_locations": [
        {
            "path": "security-scan/sqli-lab/vulnerable_app.py",
            "start_line": 262, "end_line": 266,
            "label": "search handler reflects q unescaped into HTML",
            "fix_before": (
                "    q = request.args.get(\"q\", \"\")\n"
                "    return f\"<html><body>Results for: {q}</body></html>\", 200"
            ),
            "fix_after": (
                "    q = request.args.get(\"q\", \"\")\n"
                "    return f\"<html><body>Results for: {escape(q)}</body></html>\", 200"
            ),
        },
    ],
}

FINISH_ARGS = {
    "executive_summary": (
        "One finding was confirmed and filed: reflected XSS in /search via "
        "the unescaped q parameter, reproduced live with a <script> tag "
        "payload that round-tripped unescaped in the response. Scripted "
        "mock run reusing the deserialize scenario's 5-step shape (build "
        "payload -> send -> verify -> report -> finish)."
    ),
    "methodology": (
        "Scripted mock LLM: sent a <script> tag payload as the q "
        "parameter to /search, observed it reflected verbatim and "
        "unescaped in the HTML response, re-verified by extracting the "
        "tag from a second request, filed the finding via "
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
    os.makedirs("/tmp/mock_llm_xss", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (xss scenario) listening on 127.0.0.1:{port}\n")
    srv.serve_forever()
