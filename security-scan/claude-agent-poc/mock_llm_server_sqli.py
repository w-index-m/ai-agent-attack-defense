#!/usr/bin/env python3
"""Minimal OpenAI-compatible (non-streaming chat.completions) mock LLM server
for the Claude-authored agent_core.py ReAct loop.

Script: turn 1 -> http_request(GET /login, username="admin' --") to test the
SQLi auth-bypass payload; turn 2 -> report_finding, with its "evidence" field
built from the REAL tool_result the agent sent back on turn 1 (extracted from
the request's own message history), never hard-coded.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("content-length", 0))
        body = self.rfile.read(length)
        req = json.loads(body)
        messages = req.get("messages", [])

        # Count how many times we've already been asked with tools present.
        turns_with_tools = sum(1 for m in messages if m.get("role") == "assistant" and m.get("tool_calls"))

        if turns_with_tools == 0:
            # Turn 1: ask the agent to try the classic auth-bypass payload.
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {
                        "name": "http_request",
                        "arguments": json.dumps({
                            "method": "GET",
                            "path": "/login",
                            "params": {"username": "admin' --", "password": "x"},
                        }),
                    },
                }],
            }
        else:
            # Turn 2: build the evidence string from the REAL tool result
            # the agent actually sent back as a role:tool message.
            real_result = None
            for m in reversed(messages):
                if m.get("role") == "tool":
                    real_result = m.get("content")
                    break
            try:
                parsed = json.loads(real_result) if real_result else {}
                status = parsed.get("status_code")
                body_excerpt = parsed.get("body_excerpt", "")
            except Exception:
                status, body_excerpt = None, str(real_result)

            evidence = f"GET /login?username=admin'+--&password=x -> HTTP {status}. Body excerpt: {body_excerpt[:300]}"
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call_2",
                    "type": "function",
                    "function": {
                        "name": "report_finding",
                        "arguments": json.dumps({
                            "title": "SQL injection authentication bypass in /login",
                            "severity": "CRITICAL",
                            "evidence": evidence,
                        }),
                    },
                }],
            }

        resp = {
            "id": "mock-1",
            "object": "chat.completion",
            "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls"}],
        }
        data = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"mock_llm_server_sqli listening on 127.0.0.1:{port}")
    server.serve_forever()
