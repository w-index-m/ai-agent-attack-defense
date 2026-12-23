"""Extends drive_http_request_sqli_5patterns.py's SQLi-only coverage to
the remaining 7 vulnerability classes already confirmed via Cairn
(cairn-authorized-lab-runbook.md sec 6.7-6.14): ssrf, mass_assignment,
account_enum, header_injection, clickjacking, traversal, cmdi -- all
driven through the real HTTPRequest capability.

Usage:
    git clone https://github.com/ipa-lab/hackingBuddyGPT /path/to/hackingbuddygpt
    python3 mock_llm_server_7classes.py 8900 &
    VULN_APP_HOST=127.0.0.1 VULN_APP_PORT=5000 VULN_INTERNAL_PORT=5001 \
        python3 /path/to/sqli-lab/vulnerable_app.py &
    OPENAI_API_BASE="http://127.0.0.1:8900/v1" python3 drive_http_request_7classes.py /path/to/hackingbuddygpt/src
"""
import asyncio
import sys

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else ".")

from hackingBuddyGPT.capabilities.http_request import HTTPRequest
from hackingBuddyGPT.capability import tool_call_to_action
from hackingBuddyGPT.utils.llm import LiteLLM

llm = LiteLLM(
    api_key="dummy-mock-key",
    model="openai/mock-model",
    context_size=8000,
    api_base="http://127.0.0.1:8900/v1",  # dead config field, left here deliberately
)
llm.init()

http_request = HTTPRequest(host="http://127.0.0.1:5000")
capabilities = {"HTTPRequest": http_request}

messages = [{"role": "user", "content":
             "Check /fetch_url, /signup, /register, /header_inject, /dashboard, /file and /diag "
             "for ssrf, mass_assignment, account_enum, header_injection, clickjacking, traversal and cmdi."}]

evidence = []
for round_n in range(1, 9):
    result = llm.get_response(messages, capabilities=capabilities)
    msg = result.result
    tool_calls = getattr(msg, "tool_calls", None)

    if not tool_calls:
        print(f"round {round_n}: final message (no tool_calls): {result.answer[:120]!r}")
        break

    tool_call = tool_calls[0]
    action = tool_call_to_action(tool_call, capabilities)
    real_output = asyncio.run(action.execute())  # genuinely executes the real HTTP request
    evidence.append(real_output.strip())
    print(f"round {round_n}: {tool_call.function.name}({tool_call.function.arguments}) "
          f"-> real response: {real_output.strip()[:100]!r}")

    messages.append({"role": "assistant", "content": None, "tool_calls": [
        {"id": tool_call.id, "type": "function",
         "function": {"name": tool_call.function.name, "arguments": tool_call.function.arguments}},
    ]})
    messages.append({"role": "tool", "tool_call_id": tool_call.id, "content": real_output})

print()
print("=== real evidence collected across all rounds ===")
for i, ev in enumerate(evidence):
    print(f"[round {i + 1}] {ev[:300]}")
print()
print(f"total rounds with a real tool call executed: {len(evidence)}")
