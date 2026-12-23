#!/usr/bin/env python3
"""Scripted mock for OpenAI's Responses API, for testing `codex exec` via
Cairn's `codex` worker adapter without a real LLM key. Same protocol and
multi-step shape as mock_codex_responses_server_sqli.py / _ssrf.py /
_mass_assignment.py; this variant drives Cairn's `bootstrap` task through
5 distinct account-enumeration patterns against sqli-lab's /register (and
one check against /register_safe).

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

LOG_PATH = "/tmp/mock_llm_cairn_account_enum/responses_requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
VULN_APP_HOST = os.environ.get("VULN_APP_HOST_FOR_WORKER", "172.17.0.1")


def _register(label: str, email: str, safe: bool = False) -> str:
    endpoint = "register_safe" if safe else "register"
    return (
        f"echo '--- {label} ---'; "
        f"curl -s -w ' STATUS:%{{http_code}}\\n' -G "
        f"http://{VULN_APP_HOST}:{VULN_APP_PORT}/{endpoint} "
        f"--data-urlencode {json.dumps('email=' + email)}"
    )


_MULTI_PROBE_CMD = (
    "echo '--- multi_probe_enumeration ---'; "
    "for e in alice@example.com bob@example.com eve_unique_probe@example.com; do "
    f"curl -s -w \" STATUS:%{{http_code}}\\n\" -G "
    f"http://{VULN_APP_HOST}:{VULN_APP_PORT}/register "
    "--data-urlencode \"email=$e\"; done"
)

PAYLOADS = [
    ("known_email_409", _register("known_email_409", "alice@example.com")),
    ("unknown_email_200", _register("unknown_email_200", "charlie_unique_probe@example.com")),
    ("same_email_now_409", _register("same_email_now_409", "charlie_unique_probe@example.com")),
    ("safe_always_200", _register("safe_always_200", "alice@example.com", safe=True)),
    ("multi_probe_enumeration", _MULTI_PROBE_CMD),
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
                        "Confirmed 5 distinct account-enumeration patterns live "
                        "against sqli-lab's /register, each with real curl "
                        "evidence: (1) known_email_409 probes the preset known "
                        "address alice@example.com and gets a distinct 409 "
                        "'already registered' error; (2) unknown_email_200 probes "
                        "a fresh address and gets 200 'Registration received', a "
                        "different status/body that lets an attacker distinguish "
                        "registered from unregistered emails; (3) same_email_now_409 "
                        "re-probes that same address and now gets 409, proving the "
                        "oracle is stateful and consistent, not a fluke; "
                        "(4) safe_always_200 sends the known address to "
                        "/register_safe and gets the SAME 200 response regardless "
                        "of registration status, proving the fix removes the "
                        "oracle entirely; (5) multi_probe_enumeration feeds 3 "
                        "candidate emails through /register in one batch, showing "
                        "a realistic attacker workflow of harvesting which emails "
                        "exist from a candidate list. "
                        f"Evidence:\n{evidence}"
                    ),
                },
                "complete": {
                    "description": (
                        "Reproduced all 5 account-enumeration patterns (a known-vs-"
                        "unknown status oracle, its stateful consistency, a batch "
                        "probe of multiple candidates, and confirmation that the "
                        "safe variant removes the oracle) live against the target "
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
    os.makedirs("/tmp/mock_llm_cairn_account_enum", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8904
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    sys.stderr.write(f"responses mock (account_enum bootstrap, 5 patterns) listening on 0.0.0.0:{port}\n")
    srv.serve_forever()
