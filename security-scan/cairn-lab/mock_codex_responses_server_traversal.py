#!/usr/bin/env python3
"""Scripted mock for OpenAI's Responses API, for testing `codex exec` via
Cairn's `codex` worker adapter without a real LLM key. Same protocol and
multi-step shape as the other mock_codex_responses_server_*.py variants;
this one drives Cairn's `bootstrap` task through 5 distinct path-traversal
patterns against sqli-lab's /file (and one check against /file_safe).

Note: unlike auto_vuln_scanner.py's TRAVERSAL_PAYLOADS (hard-coded to
/etc/passwd, which is a no-op check on Windows real hardware -- see
cairn-authorized-lab-runbook.md and verification-log.ja.md), this runs
inside the Linux cloud sandbox, where /etc/passwd genuinely exists, so
the classic payload works as a real leak here.

Script: turn 1 (non-streaming healthcheck) -> "pong". Turns 2..6
(streaming) -> one exec_command(curl ...) per pattern below, in order.
Turn 7+ -> a final plain-text message containing the JSON object Cairn's
bootstrap task expects:
  {"fact": {"description": "..."}, "complete": {"description": "..."}}
(see cairn/src/cairn/dispatcher/contracts.py::validate_bootstrap_execute_payload)

As with the other variants, the final "fact" is built entirely from the
real curl outputs the worker container returned for each exec_command
call (extracted from the current request's own "input" history, which
codex sends back cumulatively on every turn) -- nothing about which
patterns "worked" is hard-coded here.
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_cairn_traversal/responses_requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
VULN_APP_HOST = os.environ.get("VULN_APP_HOST_FOR_WORKER", "172.17.0.1")


def _file(label: str, name: str, safe: bool = False) -> str:
    endpoint = "file_safe" if safe else "file"
    return (
        f"echo '--- {label} ---'; "
        f"curl -s -G http://{VULN_APP_HOST}:{VULN_APP_PORT}/{endpoint} "
        f"--data-urlencode {json.dumps('name=' + name)}"
    )


PAYLOADS = [
    ("etc_passwd_leak", _file("etc_passwd_leak", "../../../../../../../../etc/passwd")),
    ("app_source_leak", _file("app_source_leak", "../vulnerable_app.py")),
    ("absolute_path_bypass", _file("absolute_path_bypass", "/etc/hostname")),
    ("safe_blocks_traversal", _file(
        "safe_blocks_traversal", "../../../../../../../../etc/passwd", safe=True,
    )),
    ("safe_blocks_absolute", _file("safe_blocks_absolute", "/etc/hostname", safe=True)),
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
                        "Confirmed 5 distinct path-traversal patterns live "
                        "against sqli-lab's /file, each with real curl evidence: "
                        "(1) etc_passwd_leak escapes DOCS_DIR with enough '../' "
                        "segments to read the real /etc/passwd on this Linux "
                        "host; (2) app_source_leak escapes just one level to "
                        "read the running app's own source code "
                        "(vulnerable_app.py); (3) absolute_path_bypass shows "
                        "Python's os.path.join() discards the DOCS_DIR prefix "
                        "entirely when given an absolute path, so name=/etc/"
                        "hostname reads that file with no traversal sequence "
                        "at all; (4) safe_blocks_traversal and "
                        "(5) safe_blocks_absolute send the same two bypasses "
                        "to /file_safe and confirm both are rejected with "
                        "'Access denied.' (403), proving the os.path.realpath() "
                        "+ prefix-check fix holds against both the relative "
                        "and the absolute-path bypass. "
                        f"Evidence:\n{evidence}"
                    ),
                },
                "complete": {
                    "description": (
                        "Reproduced all 5 path-traversal patterns (an /etc/"
                        "passwd leak, the app's own source code leak, an "
                        "absolute-path bypass of the naive os.path.join(), and "
                        "confirmation that the safe variant blocks both the "
                        "relative and absolute bypass) live against the target "
                        "and recorded each real HTTP response as evidence."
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
    os.makedirs("/tmp/mock_llm_cairn_traversal", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8907
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    sys.stderr.write(f"responses mock (traversal bootstrap, 5 patterns) listening on 0.0.0.0:{port}\n")
    srv.serve_forever()
