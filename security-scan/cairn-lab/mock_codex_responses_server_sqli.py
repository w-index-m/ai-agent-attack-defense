#!/usr/bin/env python3
"""Scripted mock for OpenAI's Responses API, for testing `codex exec` via
Cairn's `codex` worker adapter without a real LLM key. Same protocol as
mock_codex_responses_server.py (see its docstring); this variant drives
Cairn through its actual `bootstrap` task to a real `success` completion,
with the bootstrap worker reproducing the SQLi auth bypass in sqli-lab's
/login (reusing the same payload previously confirmed manually and via
strix) instead of a no-op "pwd".

Script: turn 1 (non-streaming healthcheck) -> "pong". Turn 2 (streaming)
-> exec_command(curl against /login with the SQLi bypass payload). Turn
3+ -> a final plain-text message containing the JSON object Cairn's
bootstrap task expects:
  {"fact": {"description": "..."}, "complete": {"description": "..."}}
(see cairn/src/cairn/dispatcher/contracts.py::validate_bootstrap_execute_payload)
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_cairn_sqli/responses_requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
VULN_APP_HOST = os.environ.get("VULN_APP_HOST_FOR_WORKER", "172.17.0.1")
CURL_CMD = (
    f"curl -s -i -G http://{VULN_APP_HOST}:{VULN_APP_PORT}/login "
    "--data-urlencode \"username=admin' --\" --data-urlencode password=x"
)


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

        if real_turns_seen <= 1:
            sys.stderr.write(f"    -> scripted call: exec_command(cmd={CURL_CMD!r})\n")
            item = {
                "type": "function_call", "name": "exec_command",
                "arguments": json.dumps({"cmd": CURL_CMD}), "call_id": "call_mock_1",
            }
        else:
            # Find the real exec_command output for the curl call from the
            # previous turn's request body (the function_call_output item
            # codex sends back as conversation history), so the fact we
            # report is built from the genuine live response, not a
            # hard-coded string.
            exec_output = "(exec_command output not found in request history)"
            try:
                prev = json.loads(open(LOG_PATH).readlines()[-1])
                for item_in in prev["body"].get("input", []):
                    if item_in.get("type") == "function_call_output":
                        out = item_in.get("output")
                        if isinstance(out, dict):
                            out = out.get("output", out)
                        exec_output = str(out)
            except Exception as exc:
                exec_output = f"(failed to extract exec output: {exc})"

            bootstrap_payload = {
                "fact": {
                    "description": (
                        "Confirmed SQL injection auth bypass in sqli-lab's /login: "
                        f"username=\"admin' --\" logs in without a valid password. "
                        f"Live curl response (first 500 chars): {exec_output[:500]}"
                    ),
                },
                "complete": {
                    "description": (
                        "Reproduced the known /login SQLi auth bypass live against the "
                        "target and recorded the real HTTP response as evidence."
                    ),
                },
            }
            text = json.dumps(bootstrap_payload)
            sys.stderr.write(f"    -> scripted call: final message with bootstrap JSON: {text}\n")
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
    os.makedirs("/tmp/mock_llm_cairn_sqli", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8901
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    sys.stderr.write(f"responses mock (sqli bootstrap scenario) listening on 0.0.0.0:{port}\n")
    srv.serve_forever()
