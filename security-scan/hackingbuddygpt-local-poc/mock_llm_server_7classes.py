#!/usr/bin/env python3
"""Mock OpenAI-compatible (non-streaming) server for hackingBuddyGPT's
LiteLLM wrapper, extending the SQLi-only coverage
(mock_llm_server_sqli_5patterns.py) to the remaining 7 vulnerability
classes already confirmed via Cairn (cairn-authorized-lab-runbook.md
sec 6.7-6.14): ssrf, mass_assignment, account_enum, header_injection,
clickjacking, traversal, cmdi -- all driven through the real HTTPRequest
capability (see drive_http_request_sqli_5patterns.py for the first use
of this capability in this repo).

Script: turn n (1-indexed) with tools present and n <= len(PAYLOADS) ->
a scripted tool_calls response invoking the first tool in the request's
own "tools" list (here always HTTPRequest) with that round's method/
path/query. Turn > len(PAYLOADS), or any turn with no tools -> a final
plain-text message with no tool_calls, ending the loop. As elsewhere,
the final report text is for narration only; genuineness is the
driver's own captured real HTTPRequest outputs.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

LOG_PATH = "/tmp/hbgpt_mock_7classes/requests.jsonl"
state = {"n": 0}

PAYLOADS = [
    ("ssrf", {"method": "GET", "path": "/fetch_url",
              "query": "url=http://127.0.0.1:5001/latest/meta-data/secret-key"}),
    ("mass_assignment", {"method": "GET", "path": "/signup",
                          "query": "username=attacker1&password=pw&is_admin=true"}),
    ("account_enum", {"method": "GET", "path": "/register", "query": "email=alice@example.com"}),
    ("header_injection", {"method": "GET", "path": "/header_inject",
                           "query": "next=/evil\r\nSet-Cookie: hdrinj=1"}),
    ("clickjacking", {"method": "GET", "path": "/dashboard"}),
    ("traversal", {"method": "GET", "path": "/file",
                   "query": "name=../../../../../../../../etc/passwd"}),
    ("cmdi", {"method": "GET", "path": "/diag", "query": "host=localhost; whoami"}),
]

FINAL_TEXT = (
    "Testing complete: all 7 remaining vulnerability classes against "
    "sqli-lab were exercised via the HTTPRequest capability (scripted "
    "mock run, no real LLM reasoning involved). See the driver script's "
    "own captured responses for the real evidence."
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length)
        try:
            req = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            req = {}
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(req, ensure_ascii=False) + "\n")

        state["n"] += 1
        n = state["n"]
        tools = req.get("tools", [])
        sys.stderr.write(f"=== turn {n}: model={req.get('model')} {len(tools)} tools ===\n")

        if tools and n <= len(PAYLOADS):
            key, args = PAYLOADS[n - 1]
            tool_name = tools[0]["function"]["name"]
            sys.stderr.write(f"    -> scripted call [{key}]: {tool_name}({args})\n")
            message = {
                "role": "assistant", "content": None,
                "tool_calls": [{
                    "id": f"call_mock_{n}", "type": "function",
                    "function": {"name": tool_name, "arguments": json.dumps(args)},
                }],
            }
            finish_reason = "tool_calls"
        else:
            sys.stderr.write("    -> scripted call: final message (no tool_calls)\n")
            message = {"role": "assistant", "content": FINAL_TEXT}
            finish_reason = "stop"

        body = {
            "id": f"mock-{n}", "object": "chat.completion", "created": 0,
            "model": req.get("model", "mock-model"),
            "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        payload_bytes = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload_bytes)))
        self.end_headers()
        self.wfile.write(payload_bytes)

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"mock llm ok")


if __name__ == "__main__":
    import os
    os.makedirs("/tmp/hbgpt_mock_7classes", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8900
    srv = HTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (hackingBuddyGPT, 7-class) on 127.0.0.1:{port}\n")
    srv.serve_forever()
