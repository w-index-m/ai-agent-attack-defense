"""Minimal, from-scratch ReAct-style pentest agent (Claude's own design, no
third-party agent framework). Unlike Strix/Cairn/CAI/PentestGPT/hackingBuddyGPT,
this does not vendor or reuse any existing agent SDK: it is a plain
chat.completions tool-calling loop against an OpenAI-compatible endpoint,
with exactly two tools:

  - http_request(method, path, params): makes a REAL HTTP request to the
    target app and returns the real response (status, headers, body excerpt).
  - report_finding(title, severity, evidence): ends the run and records the
    agent's final report.

Design choices, and why:
  - Single file, no framework: easiest to audit end-to-end; every action the
    "agent" can take is the two tools above, nothing implicit.
  - Tool execution is always real (requests.get/post against the live target).
    The LLM (or, in this POC, the mock LLM) only ever decides *which* tool to
    call with *which* arguments; it never fabricates a tool's output — the
    same invariant used throughout this repo's other PoCs.
  - Non-streaming chat.completions, OpenAI function-calling tool_calls format
    (the same request/response shape as CAI/PentestGPT/hackingBuddyGPT's
    mocks), so it can be driven by the same style of scripted mock server.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Callable

import requests

MAX_TURNS = 10

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "Send a real HTTP request to the target application and return the real response.",
            "parameters": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "enum": ["GET", "POST"]},
                    "path": {"type": "string", "description": "Path, e.g. /login"},
                    "params": {"type": "object", "description": "Query/form parameters"},
                    "body": {"type": "string", "description": "Raw request body (POST), used instead of params"},
                    "allow_redirects": {"type": "boolean", "description": "Follow 3xx redirects (default true)"},
                    "cookies": {"type": "object", "description": "Cookies to send with this request (e.g. a planted session id)"},
                },
                "required": ["method", "path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_finding",
            "description": "Finalize the assessment and record a finding.",
            "parameters": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                    "evidence": {"type": "string", "description": "The real evidence (request/response) supporting this finding"},
                },
                "required": ["title", "severity", "evidence"],
            },
        },
    },
]

SYSTEM_PROMPT = (
    "You are a web application security tester. You only have two tools: "
    "http_request (make a real HTTP request) and report_finding (end the "
    "assessment). Investigate the target for SQL injection in the login "
    "form by trying several distinct payload patterns (boolean bypass, "
    "error-based, UNION-based extraction, comment bypass, time-based blind, "
    "stacked query), then call report_finding once with an evidence summary "
    "covering every pattern you tried."
)


@dataclass
class TurnEvent:
    kind: str  # "tool_call" | "tool_result" | "assistant_text" | "finding"
    detail: dict = field(default_factory=dict)


def _execute_http_request(base_url: str, args: dict, http=None) -> dict:
    method = args.get("method", "GET").upper()
    path = args.get("path", "/")
    params = args.get("params") or {}
    body = args.get("body")
    cookies = args.get("cookies") or None
    allow_redirects = args.get("allow_redirects", True)
    url = base_url.rstrip("/") + path
    # Use a per-run session so server Set-Cookie (login) persists across the
    # agent's requests -- required for IDOR / CSRF / session-fixation chains.
    sender = http or requests
    if method == "POST":
        # raw body (e.g. base64 for a deserialize endpoint) takes precedence
        kw = {"data": body.encode() if isinstance(body, str) else body} if body is not None \
            else {"data": params}
        resp = sender.post(url, timeout=10, allow_redirects=allow_redirects, cookies=cookies, **kw)
    else:
        resp = sender.get(url, params=params, timeout=10, allow_redirects=allow_redirects, cookies=cookies)
    body_excerpt = resp.text[:800]
    return {
        "status_code": resp.status_code,
        "headers": dict(resp.headers),
        "body_excerpt": body_excerpt,
        "set_cookie": resp.headers.get("Set-Cookie", ""),
    }


def run_agent(
    *,
    target_base_url: str,
    llm_api_base: str,
    llm_api_key: str = "dummy-mock-key",
    model: str = "mock-model",
    on_event: Callable[[TurnEvent], None] | None = None,
) -> dict:
    """Runs the ReAct loop until report_finding is called or MAX_TURNS is hit.
    Returns {"finding": {...} | None, "turns": int, "events": [...]}."""

    def emit(ev: TurnEvent):
        if on_event:
            on_event(ev)

    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    events: list[TurnEvent] = []
    finding = None
    http = requests.Session()  # persists cookies across the run (IDOR/CSRF/fixation)

    for turn in range(1, MAX_TURNS + 1):
        resp = requests.post(
            llm_api_base.rstrip("/") + "/chat/completions",
            headers={"Authorization": f"Bearer {llm_api_key}"},
            json={"model": model, "messages": messages, "tools": TOOLS, "stream": False},
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        choice = data["choices"][0]
        msg = choice["message"]
        messages.append(msg)

        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            ev = TurnEvent("assistant_text", {"turn": turn, "text": msg.get("content", "")})
            events.append(ev)
            emit(ev)
            break

        for tc in tool_calls:
            fname = tc["function"]["name"]
            fargs = json.loads(tc["function"]["arguments"] or "{}")
            ev = TurnEvent("tool_call", {"turn": turn, "name": fname, "args": fargs})
            events.append(ev)
            emit(ev)

            if fname == "http_request":
                result = _execute_http_request(target_base_url, fargs, http=http)
                ev2 = TurnEvent("tool_result", {"turn": turn, "name": fname, "result": result})
                events.append(ev2)
                emit(ev2)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "content": json.dumps(result),
                })
            elif fname == "report_finding":
                finding = fargs
                ev2 = TurnEvent("finding", {"turn": turn, "finding": finding})
                events.append(ev2)
                emit(ev2)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "content": "recorded",
                })
        if finding is not None:
            break

    return {"finding": finding, "turns": turn, "events": events, "messages": messages}
