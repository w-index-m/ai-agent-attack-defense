#!/usr/bin/env python3
"""Scripted mock for OpenAI's Responses API, for testing `codex exec` via
Cairn's `codex` worker adapter without a real LLM key. Same protocol and
multi-step shape as the other mock_codex_responses_server_*.py variants;
this one drives Cairn's `bootstrap` task through 5 distinct OS
command-injection patterns against sqli-lab's /diag (and one check
against /diag_safe).

Note: unlike strix-local-poc's and auto_vuln_scanner.py's cmdi
payloads/detection (hard-coded to Linux's `id`/uid=, a no-op on Windows
real hardware -- see verification-log.ja.md), this runs inside the Linux
cloud sandbox, so the classic shell-metacharacter payloads genuinely
execute a second command here.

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

LOG_PATH = "/tmp/mock_llm_cairn_cmdi/responses_requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
VULN_APP_HOST = os.environ.get("VULN_APP_HOST_FOR_WORKER", "172.17.0.1")


def _diag(label: str, host_value: str, safe: bool = False) -> str:
    endpoint = "diag_safe" if safe else "diag"
    return (
        f"echo '--- {label} ---'; "
        f"curl -s -G http://{VULN_APP_HOST}:{VULN_APP_PORT}/{endpoint} "
        f"--data-urlencode {json.dumps('host=' + host_value)}"
    )


PAYLOADS = [
    ("semicolon_chain", _diag("semicolon_chain", "localhost; whoami")),
    ("command_substitution", _diag("command_substitution", "$(whoami)")),
    ("pipe_chain", _diag("pipe_chain", "localhost | whoami")),
    ("chained_file_read", _diag("chained_file_read", "localhost; cat /etc/hostname")),
    ("safe_blocks_chain", _diag("safe_blocks_chain", "localhost; whoami", safe=True)),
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
                        "Confirmed 5 distinct OS command-injection patterns "
                        "live against sqli-lab's /diag, each with real curl "
                        "evidence: (1) semicolon_chain appends '; whoami' to "
                        "the host= value and gets a second command's real "
                        "output (the container's user, 'root') back in the "
                        "response; (2) command_substitution replaces the "
                        "whole value with '$(whoami)', showing shell "
                        "expansion syntax works too, not just chaining; "
                        "(3) pipe_chain uses a pipe instead of a semicolon, "
                        "showing the injection isn't limited to one "
                        "metacharacter; (4) chained_file_read chains in "
                        "'cat /etc/hostname' to read an arbitrary file via the "
                        "injected command, not just run a harmless probe "
                        "command; (5) safe_blocks_chain sends the same "
                        "semicolon payload to /diag_safe and confirms the "
                        "entire string, metacharacters included, comes back "
                        "literally as the echoed argument with no second "
                        "command executed, proving the shell=False + argv-"
                        "list fix holds. "
                        f"Evidence:\n{evidence}"
                    ),
                },
                "complete": {
                    "description": (
                        "Reproduced all 5 OS command-injection patterns (a "
                        "semicolon chain, command substitution, a pipe chain, "
                        "a chained arbitrary file read, and confirmation that "
                        "the safe variant treats the whole payload as a "
                        "literal argument) live against the target and "
                        "recorded each real HTTP response as evidence."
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
    os.makedirs("/tmp/mock_llm_cairn_cmdi", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8908
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    sys.stderr.write(f"responses mock (cmdi bootstrap, 5 patterns) listening on 0.0.0.0:{port}\n")
    srv.serve_forever()
