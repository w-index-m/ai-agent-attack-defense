#!/usr/bin/env python3
"""Strix-format mock LLM server, variant: open redirect allowlist bypass
(GET /open_redirect?to=... checks the allowed URL with a plain substring
test, so embedding the allowed URL inside an attacker URL's query string
slips past the check and redirects to the attacker's own domain) instead
of SQLi/deserialize/mass_assignment/ssrf/account_enum/xss/traversal/cmdi/
header_injection/mail_header_injection/clickjacking, reusing the same
5-step script shape as mock_llm_server_deserialize.py (build payload ->
send -> verify -> report -> finish).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_open_redirect/requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
ALLOWED_URL = "https://example-safe-partner.test/docs"
PAYLOAD = f"https://evil.test/?u={ALLOWED_URL}"

BUILD_PAYLOAD_CMD = (
    f"echo 'payload={PAYLOAD}' > /tmp/open_redirect_payload.txt && echo payload written"
)
SEND_PAYLOAD_CMD = (
    f"curl -s -D - -o /dev/null -G http://127.0.0.1:{VULN_APP_PORT}/open_redirect "
    f"--data-urlencode to='{PAYLOAD}'"
)
VERIFY_CMD = (
    f"curl -s -D - -o /dev/null -G http://127.0.0.1:{VULN_APP_PORT}/open_redirect "
    f"--data-urlencode to='{PAYLOAD}' | grep -i '^Location: https://evil.test'"
)

REPORT_ARGS = {
    "title": "Open Redirect Allowlist Bypass in /open_redirect via substring check",
    "description": (
        "The `/open_redirect` endpoint is meant to only redirect to a "
        "fixed set of allowed URLs, but it checks membership with a "
        "plain substring test (`allowed in to`) rather than an exact "
        "match. Embedding the allowed URL anywhere inside an attacker-"
        "controlled URL -- for example in its own query string -- "
        "satisfies the substring check while the actual `Location` "
        "header still points at the attacker's domain."
    ),
    "target": "sqli-lab demo application, /open_redirect endpoint",
    "endpoint": "/open_redirect",
    "method": "GET",
    "impact": (
        "An attacker can craft a link that appears to point through this "
        "application's own trusted redirect endpoint but actually sends "
        "the victim's browser to an attacker-controlled site, enabling "
        "convincing phishing (the link's host is the trusted "
        "application's own domain, which many users and even some "
        "automated link-safety checks trust), OAuth/SSO token theft via "
        "a crafted redirect_uri, or malware delivery."
    ),
    "technical_analysis": (
        "The handler checks "
        "`any(allowed in to for allowed in ALLOWED_REDIRECT_URLS)`, "
        "which is true whenever the allowed URL string appears *anywhere* "
        "in `to`, not only when `to` equals (or even starts with) that "
        "URL. A value of "
        "`https://evil.test/?u=https://example-safe-partner.test/docs` "
        "contains the allowed URL as a substring (inside its own query "
        "string), so the check passes, and `redirect(to, code=302)` "
        "sends the browser to `https://evil.test/...` -- the attacker's "
        "own domain -- not the trusted partner site the allowlist was "
        "meant to permit."
    ),
    "poc_description": (
        "1. Request `/open_redirect` with "
        "`to=https://evil.test/?u=https://example-safe-partner.test/docs`.\n"
        "2. The response is a 302 whose `Location` header is the "
        "attacker's own URL (`https://evil.test/...`), confirming the "
        "allowlist check was bypassed by substring matching rather than "
        "the redirect actually going to the permitted partner site.\n"
        "3. Re-request and grep specifically for a `Location:` header "
        "starting with `https://evil.test` to confirm the bypass is "
        "deterministic, not an artifact of the first request."
    ),
    "poc_script_code": (
        f"curl -s -D - -o /dev/null -G http://127.0.0.1:{VULN_APP_PORT}/open_redirect "
        f"--data-urlencode to='{PAYLOAD}'\n"
        "# -> HTTP/1.1 302 FOUND\n"
        "# -> Location: https://evil.test/?u=https://example-safe-partner.test/docs"
    ),
    "remediation_steps": (
        "Check the destination URL against the allowlist with an exact "
        "match (`to in ALLOWED_REDIRECT_URLS`), never a substring or "
        "prefix test. The sibling `/open_redirect_safe` handler in this "
        "same file already does this correctly."
    ),
    "evidence": (
        "The live response to the crafted payload returned a 302 with a "
        "`Location` header beginning with `https://evil.test`, not the "
        "intended partner domain -- directly confirming the redirect "
        "target is attacker-controlled despite the allowlist check "
        "passing, and a second, independent request reproduced the "
        "identical bypass."
    ),
    "assumptions": "None required -- the allowlist bypass was reproduced directly against the running target.",
    "counterevidence": (
        "Checked the sibling /open_redirect_safe endpoint with the "
        "identical payload: it returned 400 'Unrecognized target URL for "
        "redirect' instead of a 302 to the attacker's domain, confirming "
        "the exact-match fix blocks the bypass and the vulnerable "
        "behavior is specific to /open_redirect."
    ),
    "confidence": "high",
    "severity_change_conditions": (
        "Would be higher if this redirect endpoint were also used as an "
        "OAuth/SSO redirect_uri in a real deployment, turning the bypass "
        "into a token-theft primitive; that integration was not present "
        "or separately verified here, so severity is scoped to the "
        "confirmed phishing-redirect impact alone."
    ),
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
        "user_interaction": "R", "scope": "U",
        "confidentiality": "L", "integrity": "N", "availability": "N",
    },
    "cwe": "CWE-601",
    "code_locations": [
        {
            "path": "security-scan/sqli-lab/vulnerable_app.py",
            "start_line": 799, "end_line": 807,
            "label": "open_redirect handler checks the allowlist with a substring test",
            "fix_before": (
                "    to = request.args.get(\"to\", \"\")\n"
                "    if any(allowed in to for allowed in ALLOWED_REDIRECT_URLS):\n"
                "        return redirect(to, code=302)\n"
                "    return f\"Unrecognized target URL for redirect: {to}\", 400"
            ),
            "fix_after": (
                "    to = request.args.get(\"to\", \"\")\n"
                "    if to in ALLOWED_REDIRECT_URLS:\n"
                "        return redirect(to, code=302)\n"
                "    return f\"Unrecognized target URL for redirect: {to}\", 400"
            ),
        },
    ],
}

FINISH_ARGS = {
    "executive_summary": (
        "One finding was confirmed and filed: open redirect allowlist "
        "bypass in /open_redirect via a substring-matching check, "
        "reproduced live by getting the server to 302-redirect to an "
        "attacker-controlled domain while the allowlist check still "
        "passed. Scripted mock run reusing the deserialize scenario's "
        "5-step shape (build payload -> send -> verify -> report -> "
        "finish)."
    ),
    "methodology": (
        "Scripted mock LLM: sent an attacker URL embedding the allowed "
        "URL in its own query string as the to parameter to "
        "/open_redirect, observed the real Location header point at the "
        "attacker's domain, re-verified by grepping a second response "
        "for that exact Location header prefix, filed the finding via "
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
    os.makedirs("/tmp/mock_llm_open_redirect", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (open_redirect scenario) listening on 127.0.0.1:{port}\n")
    srv.serve_forever()
