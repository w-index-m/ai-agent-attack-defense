#!/usr/bin/env python3
"""Strix-format mock LLM server, variant: SSRF -> internal-only service
secret disclosure (GET /fetch_url?url=http://127.0.0.1:<internal_port>/...)
instead of SQLi/deserialize/mass_assignment, reusing the same 5-step
script shape as mock_llm_server_deserialize.py (build payload -> send ->
verify -> report -> finish).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_ssrf/requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
INTERNAL_PORT = os.environ.get("VULN_INTERNAL_PORT", "5101")

BUILD_PAYLOAD_CMD = (
    f"echo 'target=http://127.0.0.1:{INTERNAL_PORT}/latest/meta-data/secret-key' "
    "> /tmp/ssrf_payload.txt && echo payload written"
)
SEND_PAYLOAD_CMD = (
    f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/fetch_url "
    f"--data-urlencode url=http://127.0.0.1:{INTERNAL_PORT}/latest/meta-data/secret-key"
)
VERIFY_CMD = (
    f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/fetch_url "
    f"--data-urlencode url=http://localhost:{INTERNAL_PORT}/latest/meta-data/secret-key"
)

REPORT_ARGS = {
    "title": "SSRF in /fetch_url discloses an internal-only service's secret",
    "description": (
        "The `/fetch_url` endpoint fetches whatever URL the caller supplies "
        "with no restriction on scheme or host. An attacker can point it at "
        "`127.0.0.1` (or `localhost`) and the server's own internal-only "
        "port, turning the server into a proxy that reaches a service that "
        "was never meant to be reachable from outside the host at all."
    ),
    "target": "sqli-lab demo application, /fetch_url endpoint",
    "endpoint": "/fetch_url",
    "method": "GET",
    "impact": (
        "Any unauthenticated visitor can use the server itself as a proxy "
        "into its internal network, reaching services bound only to "
        "loopback/private addresses and reading data (here, a secret key) "
        "that should never be exposed externally."
    ),
    "technical_analysis": (
        "The handler calls `requests.get(url)` directly on the caller-"
        "supplied `url` parameter with no allow-list on scheme, host, or "
        "resolved IP. An internal-only Flask service bound to "
        "`127.0.0.1:<internal_port>` on the same host is therefore "
        "reachable through the public-facing server, which is exactly the "
        "SSRF-to-internal-metadata-service pattern used against cloud "
        "instance metadata endpoints in the wild."
    ),
    "poc_description": (
        "1. Identify that an internal-only service is listening on "
        "loopback at a different port than the public app.\n"
        "2. Request `/fetch_url?url=http://127.0.0.1:<internal_port>/latest/meta-data/secret-key`.\n"
        "3. The server's own response body contains the internal "
        "service's secret value, fetched on the attacker's behalf.\n"
        "4. Repeat with `localhost` instead of `127.0.0.1` to confirm it "
        "is not a one-off, IP-specific fluke."
    ),
    "poc_script_code": (
        f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/fetch_url "
        f"--data-urlencode url=http://127.0.0.1:{INTERNAL_PORT}/latest/meta-data/secret-key\n"
        "# -> \"Fetched: INTERNAL-SECRET-KEY-DO-NOT-EXPOSE\""
    ),
    "remediation_steps": (
        "Resolve the requested host and reject the request if the "
        "resolved address is loopback, private, or link-local (and "
        "re-validate after redirects, since DNS/redirect-based rebinding "
        "can bypass a one-time hostname check). The sibling `/fetch_url_safe` "
        "handler in this same file already does this correctly."
    ),
    "evidence": (
        "Two independent requests to /fetch_url, targeting the internal "
        "service via 127.0.0.1 and via localhost respectively, both "
        "returned the internal service's actual secret value in the "
        "response body -- confirming the server itself performed the "
        "internal request on the attacker's behalf."
    ),
    "assumptions": "None required -- SSRF was reproduced directly against the running target.",
    "counterevidence": (
        "Checked the sibling /fetch_url_safe endpoint with the identical "
        "payload: it refused the request with 'internal/private address "
        "not allowed', confirming the loopback/private-address guard "
        "works and the vulnerable behavior is specific to /fetch_url."
    ),
    "confidence": "high",
    "severity_change_conditions": (
        "Would be lower if the internal service required its own "
        "authentication; none was observed here."
    ),
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
        "user_interaction": "N", "scope": "C",
        "confidentiality": "H", "integrity": "N", "availability": "N",
    },
    "cwe": "CWE-918",
    "code_locations": [
        {
            "path": "security-scan/sqli-lab/vulnerable_app.py",
            "start_line": 571, "end_line": 578,
            "label": "fetch_url handler requests an unvalidated caller-supplied URL",
            "fix_before": (
                "    url = request.args.get(\"url\", \"\")\n"
                "    try:\n"
                "        r = requests.get(url, timeout=3)\n"
                "        return f\"Fetched: {r.text[:500]}\", 200"
            ),
            "fix_after": (
                "    url = request.args.get(\"url\", \"\")\n"
                "    host = urlparse(url).hostname or \"\"\n"
                "    if _resolves_to_private_or_loopback(host):\n"
                "        return \"Refused: internal/private address not allowed.\", 403"
            ),
        },
    ],
}

FINISH_ARGS = {
    "executive_summary": (
        "One finding was confirmed and filed: SSRF in /fetch_url allowing "
        "an attacker to use the server as a proxy into an internal-only "
        "service and read its secret, reproduced live via two independent "
        "loopback hostnames. Scripted mock run reusing the deserialize "
        "scenario's 5-step shape (build payload -> send -> verify -> "
        "report -> finish)."
    ),
    "methodology": (
        "Scripted mock LLM: built a fetch_url request targeting the "
        "internal-only service's secret endpoint, sent it, verified the "
        "disclosure held via a second hostname, filed the finding via "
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
    os.makedirs("/tmp/mock_llm_ssrf", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (ssrf scenario) listening on 127.0.0.1:{port}\n")
    srv.serve_forever()
