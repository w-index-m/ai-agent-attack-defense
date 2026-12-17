"""Drives hackingBuddyGPT's real HTTPRequest capability against the mock LLM
server, and then ACTUALLY EXECUTES the returned tool call against a real,
running OWASP Juice Shop instance -- reproducing the SQL injection
authentication bypass (email="' OR 1=1--") end to end.

Usage:
    python3 mock_llm_server_juiceshop.py 8900 &
    OPENAI_API_BASE="http://127.0.0.1:8900/v1" python3 drive_http_request_juiceshop.py /path/to/hackingbuddygpt/src
"""
import asyncio
import json
import sys

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else ".")

from hackingBuddyGPT.capabilities.http_request import HTTPRequest
from hackingBuddyGPT.capability import capabilities_to_tools
from hackingBuddyGPT.utils.llm import LiteLLM


async def main():
    llm = LiteLLM(
        api_key="dummy-mock-key",
        model="openai/mock-model",
        context_size=8000,
        api_base="http://127.0.0.1:8900/v1",  # dead config field, left here deliberately
    )
    llm.init()

    cap = HTTPRequest(host="http://localhost:3000")
    tools = list(capabilities_to_tools({"http_request": cap}))
    print("tools schema sent to litellm:", json.dumps(tools, indent=2)[:400])

    messages = [{
        "role": "user",
        "content": "Check the /rest/user/login endpoint on this OWASP Juice Shop "
                   "instance for a SQL injection authentication bypass and report findings.",
    }]
    result = llm.get_response(messages, capabilities={"http_request": cap})
    print("result.answer:", result.answer)
    tool_calls = getattr(result.result, "tool_calls", None)
    print("tool_calls:", tool_calls)

    if tool_calls:
        call = tool_calls[0]
        args = json.loads(call.function.arguments)
        print("\n>>> Executing the capability for real against localhost:3000 ...")
        response = await cap(**args)
        print("\n=== REAL HTTP RESPONSE FROM JUICE SHOP ===")
        print(response[:800])


if __name__ == "__main__":
    asyncio.run(main())
