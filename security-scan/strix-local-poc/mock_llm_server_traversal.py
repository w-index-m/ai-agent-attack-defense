#!/usr/bin/env python3
"""Strix-format mock LLM server, variant: path traversal (GET
/file?name=../vulnerable_app.py escapes DOCS_DIR and discloses the
application's own source code) instead of SQLi/deserialize/
mass_assignment/ssrf/account_enum/xss, reusing the same 5-step script
shape as mock_llm_server_deserialize.py (build payload -> send -> verify
-> report -> finish).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = "/tmp/mock_llm_traversal/requests.jsonl"
state = {"n": 0}

VULN_APP_PORT = os.environ.get("VULN_APP_PORT", "5100")
PAYLOAD = "../vulnerable_app.py"

BUILD_PAYLOAD_CMD = (
    f"echo 'payload={PAYLOAD}' > /tmp/traversal_payload.txt && echo payload written"
)
SEND_PAYLOAD_CMD = (
    f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/file --data-urlencode name='{PAYLOAD}' | head -c 300"
)
VERIFY_CMD = (
    f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/file --data-urlencode name='{PAYLOAD}' "
    "| grep -o 'VULNERABLE: naive path concatenation'"
)

REPORT_ARGS = {
    "title": "Path Traversal in /file discloses application source code",
    "description": (
        "The `/file` endpoint joins the caller-supplied `name` parameter "
        "onto a fixed base directory (`DOCS_DIR`) with naive string "
        "concatenation and opens the result without validating that it "
        "stays inside that directory. A `name` value containing `../` "
        "escapes `DOCS_DIR` and reads any file the server process can "
        "access, including the application's own source file one "
        "directory above."
    ),
    "target": "sqli-lab demo application, /file endpoint",
    "endpoint": "/file",
    "method": "GET",
    "impact": (
        "An unauthenticated attacker can read arbitrary files readable by "
        "the server process, including application source code (which "
        "may reveal other vulnerabilities, hardcoded secrets, or internal "
        "logic), configuration files, or other sensitive data on the "
        "host filesystem."
    ),
    "technical_analysis": (
        "The handler builds `path = os.path.join(DOCS_DIR, name)` and "
        "opens it directly with no check that `path` resolves to "
        "somewhere inside `DOCS_DIR`. `os.path.join` does not strip `../` "
        "segments, so `name=../vulnerable_app.py` resolves to the "
        "sqli-lab directory itself (one level above `DOCS_DIR`), "
        "disclosing the running application's own source code."
    ),
    "poc_description": (
        "1. Request `/file` with `name=../vulnerable_app.py`.\n"
        "2. The response body contains the first bytes of the "
        "application's actual source file, confirming the traversal "
        "escaped `DOCS_DIR`.\n"
        "3. Re-request and grep for a line known to exist only in "
        "`vulnerable_app.py`'s source (an inline comment) to confirm the "
        "disclosed content is the real file, not an artifact of the test."
    ),
    "poc_script_code": (
        f"curl -s -G http://127.0.0.1:{VULN_APP_PORT}/file --data-urlencode name='{PAYLOAD}'\n"
        "# -> <pre>#!/usr/bin/env python3\\n\"\"\"Flask demo app ... (actual source of vulnerable_app.py)"
    ),
    "remediation_steps": (
        "Resolve the real, absolute path of the requested file and "
        "reject it unless it is still inside `DOCS_DIR` (e.g. "
        "`os.path.realpath(...)` plus a `startswith(DOCS_DIR + os.sep)` "
        "check), returning 403 otherwise. The sibling `/file_safe` "
        "handler in this same file already does this correctly."
    ),
    "evidence": (
        "The live response to the `../vulnerable_app.py` payload "
        "contained the literal start of the Flask application's own "
        "source file, and a second request's response contained an "
        "inline comment string that exists only in that source file -- "
        "confirming the disclosed content is the real file, not "
        "incidental or templated text."
    ),
    "assumptions": "None required -- the traversal was reproduced directly against the running target.",
    "counterevidence": (
        "Checked the sibling /file_safe endpoint with the identical "
        "payload: it returned 'Access denied.' (403) instead of file "
        "contents, confirming the realpath-based containment check "
        "blocks the escape and the vulnerable behavior is specific to "
        "/file."
    ),
    "confidence": "high",
    "severity_change_conditions": (
        "Would be higher if a world-readable secrets file or credential "
        "store were reachable from this filesystem location; here the "
        "confirmed disclosure is limited to the application's own "
        "non-secret source code, which still caps impact below a direct "
        "credential leak."
    ),
    "fix_effort": "low",
    "cvss_breakdown": {
        "attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
        "user_interaction": "N", "scope": "U",
        "confidentiality": "H", "integrity": "N", "availability": "N",
    },
    "cwe": "CWE-22",
    "code_locations": [
        {
            "path": "security-scan/sqli-lab/vulnerable_app.py",
            "start_line": 300, "end_line": 310,
            "label": "file_view handler joins name onto DOCS_DIR without containment check",
            "fix_before": (
                "    path = os.path.join(DOCS_DIR, name)\n"
                "    try:\n"
                "        with open(path, encoding=\"utf-8\", errors=\"replace\") as f:\n"
                "            return f\"<pre>{escape(f.read())}</pre>\", 200\n"
                "    except OSError as exc:\n"
                "        return f\"Error: {exc}\", 404"
            ),
            "fix_after": (
                "    candidate = os.path.realpath(os.path.join(DOCS_DIR, name))\n"
                "    if not candidate.startswith(os.path.realpath(DOCS_DIR) + os.sep):\n"
                "        return \"Access denied.\", 403\n"
                "    try:\n"
                "        with open(candidate, encoding=\"utf-8\", errors=\"replace\") as f:\n"
                "            return f\"<pre>{escape(f.read())}</pre>\", 200\n"
                "    except OSError as exc:\n"
                "        return f\"Error: {exc}\", 404"
            ),
        },
    ],
}

FINISH_ARGS = {
    "executive_summary": (
        "One finding was confirmed and filed: path traversal in /file "
        "allowing disclosure of the application's own source code via "
        "../vulnerable_app.py, reproduced live and verified by matching "
        "an inline comment unique to that source file. Scripted mock run "
        "reusing the deserialize scenario's 5-step shape (build payload "
        "-> send -> verify -> report -> finish)."
    ),
    "methodology": (
        "Scripted mock LLM: sent a ../vulnerable_app.py payload as the "
        "name parameter to /file, observed the application's own source "
        "reflected in the response, re-verified by grepping a second "
        "response for an inline comment unique to that file, filed the "
        "finding via create_vulnerability_report, then ended the scan."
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
    os.makedirs("/tmp/mock_llm_traversal", exist_ok=True)
    open(LOG_PATH, "w").close()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    sys.stderr.write(f"mock LLM server (traversal scenario) listening on 127.0.0.1:{port}\n")
    srv.serve_forever()
