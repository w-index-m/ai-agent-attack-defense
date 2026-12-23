#!/usr/bin/env python3
"""Scripted mock for OpenAI's Responses API, for testing `codex exec` via
Cairn's `codex` worker adapter without a real LLM key. Same protocol and
multi-step shape as the other mock_codex_responses_server_*.py variants;
this one drives Cairn's `bootstrap` task through 5 checks confirming
sqli-lab's /dashboard can be framed (clickjacked) while /dashboard_safe
cannot. Unlike the sqli/ssrf/mass_assignment/account_enum variants this
is a header-ABSENCE vulnerability, not an injectable parameter, so the 5
"patterns" are 5 distinct curl checks that together give a defense-in-depth
confirmation (both missing headers plus the actionable UI on the
vulnerable page, both present headers on the safe page) rather than 5
different payloads.

Script: turn 1 (non-streaming healthcheck) -> "pong". Turns 2..6
(streaming) -> one exec_command(curl ...) per check below, in order.
Turn 7+ -> a final plain-text message containing the JSON object Cairn's
bootstrap task expects:
  {"fact": {"description": "..."}, "complete": {"description": "..."}}
(see cairn/src/cairn/dispatcher/contracts.py::validate_bootstrap_execute_payload)

As with the other variants, the final "fact" is built entirely from the
real curl outputs the worker container returned for each exec_command
call (extracted from the current request's own "input" history, which
codex sends back cumulatively on every turn) -- nothing about which
checks "found" the issue is hard-coded here.
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_cairn_clickjacking/responses_requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
VULN_APP_HOST = os.environ.get("VULN_APP_HOST_FOR_WORKER", "172.17.0.1")


def _header_check(label: str, header: str, path: str) -> str:
    return (
        f"echo '--- {label} ---'; "
        f"curl -s -D - -o /dev/null http://{VULN_APP_HOST}:{VULN_APP_PORT}/{path} "
        f"| grep -i '^{header}:' || echo 'HEADER ABSENT: {header}'"
    )


PAYLOADS = [
    ("missing_xfo_header", _header_check("missing_xfo_header", "X-Frame-Options", "dashboard")),
    ("missing_csp_frame_ancestors", _header_check(
        "missing_csp_frame_ancestors", "Content-Security-Policy", "dashboard",
    )),
    ("iframe_harness_loads_body", (
        "echo '--- iframe_harness_loads_body ---'; "
        f"curl -s http://{VULN_APP_HOST}:{VULN_APP_PORT}/dashboard"
    )),
    ("safe_blocks_xfo_present", _header_check(
        "safe_blocks_xfo_present", "X-Frame-Options", "dashboard_safe",
    )),
    ("safe_blocks_csp_present", _header_check(
        "safe_blocks_csp_present", "Content-Security-Policy", "dashboard_safe",
    )),
]


def sse(w, obj):
    data = ("data: " + json.dumps(obj) + "\n\n").encode()
    w.write(("%x\r\n" % len(data)).encode() + data + b"\r\n")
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
            f.write(json.dumps({"path": self.path, "body": req}, ensure_ascii=False) + "\n")

        state["n"] += 1
        n = state["n"]
        sys.stderr.write(f"\n=== turn {n}: POST {self.path} stream={req.get('stream')} ===\n")

        if not req.get("stream"):
            resp = {
                "id": "resp_mock_health", "object": "response", "created_at": 0,
                "status": "completed", "model": req.get("model", "mock"),
                "output": [{"type": "message", "id": "msg_health", "status": "completed",
                            "role": "assistant",
                            "content": [{"type": "output_text", "text": "pong", "annotations": []}]}],
                "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2},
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

        resp_id = f"resp_mock_{n}"
        real_turns_seen = sum(1 for line in open(LOG_PATH) if json.loads(line)["body"].get("stream"))
        seq = [0]

        def emit(obj):
            sse(self.wfile, {**obj, "sequence_number": seq[0]})
            seq[0] += 1

        emit({"type": "response.created", "response": {}})

        if real_turns_seen <= len(PAYLOADS):
            idx = real_turns_seen - 1
            key, cmd = PAYLOADS[idx]
            sys.stderr.write(f"    -> scripted call [{key}]: exec_command(cmd={cmd!r})\n")
            item = {
                "type": "function_call", "name": "exec_command",
                "arguments": json.dumps({"cmd": cmd}), "call_id": f"call_mock_{idx + 1}",
            }
        else:
            outputs = {}
            for item_in in req.get("input", []):
                if item_in.get("type") == "function_call_output":
                    out = item_in.get("output")
                    if isinstance(out, dict):
                        out = out.get("output", out)
                    outputs[item_in.get("call_id")] = str(out)

            lines = []
            for i, (key, _cmd) in enumerate(PAYLOADS):
                out = outputs.get(f"call_mock_{i + 1}", "(output not found)")
                lines.append(f"[{key}] {out.strip()[:300]}")
            evidence = "\n".join(lines)

            bootstrap_payload = {
                "fact": {
                    "description": (
                        "Confirmed sqli-lab's /dashboard can be framed "
                        "(clickjacked) via 5 checks, each with real curl "
                        "evidence: (1) missing_xfo_header and "
                        "(2) missing_csp_frame_ancestors confirm /dashboard "
                        "sends neither X-Frame-Options nor a "
                        "Content-Security-Policy frame-ancestors directive, so "
                        "no browser control blocks it from being embedded in an "
                        "attacker's <iframe>; (3) iframe_harness_loads_body "
                        "fetches the page body directly and shows it contains "
                        "an actionable 'Delete account' button, the concrete UI "
                        "element an attacker would overlay and trick a user "
                        "into clicking; (4) safe_blocks_xfo_present and "
                        "(5) safe_blocks_csp_present confirm /dashboard_safe "
                        "sends both protective headers (X-Frame-Options: DENY "
                        "and Content-Security-Policy: frame-ancestors 'none'), "
                        "proving the fix blocks framing in both the older "
                        "(X-Frame-Options) and modern (CSP) browser mechanisms. "
                        f"Evidence:\n{evidence}"
                    ),
                },
                "complete": {
                    "description": (
                        "Reproduced the /dashboard clickjacking exposure via 5 "
                        "checks (two missing protective headers, the actionable "
                        "framed UI element, and confirmation that the safe "
                        "variant sends both protective headers) live against the "
                        "target and recorded each real HTTP response as "
                        "evidence."
                    ),
                },
            }
            text = json.dumps(bootstrap_payload)
            sys.stderr.write(f"    -> scripted call: final message with bootstrap JSON ({len(text)} chars)\n")
            item = {"type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": text}]}

        emit({"type": "response.output_item.done", "item": item})
        emit({"type": "response.completed", "response": {
            "id": resp_id,
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                      "input_tokens_details": {"cached_tokens": 0},
                      "output_tokens_details": {"reasoning_tokens": 0}},
        }})
        sse_end(self.wfile)


if __name__ == "__main__":
    os.makedirs("/tmp/mock_llm_cairn_clickjacking", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8906
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    sys.stderr.write(f"responses mock (clickjacking bootstrap, 5 checks) listening on 0.0.0.0:{port}\n")
    srv.serve_forever()
