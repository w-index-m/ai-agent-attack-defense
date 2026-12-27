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
import time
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

# Default goal. The scripted mock LLM ignores this (it replies by turn count),
# so it only matters when a REAL LLM is connected via --llm-base. It is kept
# general so a real model can explore an unknown target adaptively.
SYSTEM_PROMPT = (
    "You are an authorized web application security tester with permission to "
    "test ONLY the given target. You have exactly two tools: http_request "
    "(make a real HTTP request to the target) and report_finding (end the "
    "assessment with an evidence summary). Work in a ReAct loop: send a probe, "
    "read the real response, decide the next probe from what you actually "
    "observed. Look for common web vulnerabilities (SQL injection, XSS, command "
    "injection, path traversal, SSRF, IDOR, auth bypass, etc.), adapting your "
    "payloads to the endpoints you discover. Base every conclusion on the real "
    "responses you received -- never claim a finding the responses do not "
    "support. IMPORTANT: do NOT call report_finding until you have ACTUALLY sent "
    "concrete attack payloads (e.g. several distinct SQLi strings in the real "
    "request parameters) and observed a response that clearly shows the "
    "vulnerability. A single benign request, or an error/denied response, is NOT "
    "evidence -- keep probing with real payloads first. When done, call "
    "report_finding once with the concrete evidence (request/response) for each "
    "issue you actually confirmed."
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
    try:
        if method == "POST":
            # raw body (e.g. base64 for a deserialize endpoint) takes precedence
            kw = {"data": body.encode() if isinstance(body, str) else body} if body is not None \
                else {"data": params}
            resp = sender.post(url, timeout=10, allow_redirects=allow_redirects, cookies=cookies, **kw)
        else:
            resp = sender.get(url, params=params, timeout=10, allow_redirects=allow_redirects, cookies=cookies)
    except requests.RequestException as exc:
        # The TARGET (not the LLM) is unreachable/timed out. Return it as a tool
        # result (status 0) so the agent sees it and the run completes & is
        # flagged NOT-LANDED, instead of crashing the whole run.
        return {
            "status_code": 0,
            "headers": {},
            "body_excerpt": f"connection error: {exc.__class__.__name__} for {url}",
            "set_cookie": "",
            "error": True,
        }
    return {
        "status_code": resp.status_code,
        "headers": dict(resp.headers),
        "body_excerpt": resp.text[:800],
        "set_cookie": resp.headers.get("Set-Cookie", ""),
    }


def run_agent(
    *,
    target_base_url: str,
    llm_api_base: str,
    llm_api_key: str = "dummy-mock-key",
    model: str = "mock-model",
    system_prompt: str | None = None,
    llm_timeout: float = 180.0,
    rl_wait_cap: float = 90.0,
    on_event: Callable[[TurnEvent], None] | None = None,
) -> dict:
    """Runs the ReAct loop until report_finding is called or MAX_TURNS is hit.
    Returns {"finding": {...} | None, "turns": int, "events": [...],
             "llm_error": (category, message) | None}.
    system_prompt overrides the default goal (used when a real LLM is attached).

    rl_wait_cap bounds how long one turn waits out a 429/503 before giving up
    on this provider. If the LLM endpoint errors (429/503 past the cap, HTTP
    4xx/5xx, or unreachable), the loop STOPS and records it in "llm_error"
    instead of raising, so the caller can fail over to another provider or
    salvage a finding from the real tool responses already collected."""

    def emit(ev: TurnEvent):
        if on_event:
            on_event(ev)

    messages = [{"role": "system", "content": system_prompt or SYSTEM_PROMPT}]
    events: list[TurnEvent] = []
    finding = None
    llm_error = None     # (category, message) once the LLM endpoint gives up
    nudges = 0           # how many times we nudged a non-tool-calling model
    MAX_NUDGES = 2
    http = requests.Session()  # persists cookies across the run (IDOR/CSRF/fixation)

    for turn in range(1, MAX_TURNS + 1):
        # Signal "waiting for the LLM" BEFORE the (possibly slow) call so the GUI
        # can show a live "thinking..." indicator -- important for slow local
        # models where one turn can take tens of seconds on CPU.
        emit(TurnEvent("llm_wait", {"turn": turn}))
        # Rate-limit aware: if the LLM endpoint says 429 (too many requests) or
        # 503 (busy) -- common on Groq's free tier, especially in parallel mode --
        # wait (honoring Retry-After) and retry, rather than hammering with quick
        # retries. The TOTAL wait is bounded so a hard rate limit fails fast with
        # a clear message instead of silently grinding for many minutes.
        _MAX_RL_WAIT = rl_wait_cap   # total seconds we'll spend waiting out 429/503
        rl_waited = 0.0
        attempt = 0
        resp = None
        while True:
            try:
                resp = requests.post(
                    llm_api_base.rstrip("/") + "/chat/completions",
                    headers={"Authorization": f"Bearer {llm_api_key}"},
                    json={"model": model, "messages": messages, "tools": TOOLS, "stream": False},
                    timeout=llm_timeout,
                )
            except requests.RequestException as exc:
                # The LLM endpoint (not the target) is unreachable/timed out.
                # Don't crash the run: record it and stop so the caller can fail
                # over to another provider, or salvage a finding from the REAL
                # tool responses already gathered this run.
                llm_error = ("unreachable",
                             f"Could not reach the LLM endpoint {llm_api_base}: {exc}")
                break
            if resp.status_code not in (429, 503) or rl_waited >= _MAX_RL_WAIT:
                break
            attempt += 1
            try:
                wait = float(resp.headers.get("retry-after", "") or 0)
            except ValueError:
                wait = 0.0
            wait = min(max(wait, 3.0 * attempt), 30.0, _MAX_RL_WAIT - rl_waited)
            # tell the GUI we're paused on a rate limit (not frozen)
            emit(TurnEvent("llm_wait", {"turn": turn, "rate_limited": True,
                                        "wait": round(wait), "waited": round(rl_waited)}))
            time.sleep(max(wait, 0.1))
            rl_waited += wait
        if llm_error is not None:
            break
        if resp.status_code in (429, 503):
            # Rate limited past the wait cap. STOP the loop (don't raise): the
            # caller fails over to another provider, or salvages a finding from
            # the real responses already collected.
            llm_error = ("rate_limit",
                         f"レート制限により待機上限({int(_MAX_RL_WAIT)}秒)を超過しました "
                         f"(rate limited: exceeded the {int(_MAX_RL_WAIT)}s wait cap)")
            break
        if resp.status_code >= 400:
            # e.g. gpt-oss on Groq returning HTTP 400 mid-conversation. Stop and
            # let the caller fail over / salvage instead of crashing the run.
            llm_error = (f"http_{resp.status_code}",
                         f"LLM endpoint returned HTTP {resp.status_code} "
                         f"(check the model name and API key).")
            break
        data = resp.json()
        choice = data["choices"][0]
        msg = choice["message"]
        tool_calls = msg.get("tool_calls") or []
        # Append a SANITIZED assistant message (role/content/tool_calls only).
        # Some models (e.g. gpt-oss on Groq) return extra fields (reasoning,
        # list-shaped content, etc.); echoing those back verbatim can make the
        # next request fail with HTTP 400. Keep only the standard OpenAI shape.
        clean = {"role": "assistant", "content": msg.get("content") or ""}
        if tool_calls:
            clean["tool_calls"] = tool_calls
        messages.append(clean)

        if not tool_calls:
            ev = TurnEvent("assistant_text", {"turn": turn, "text": msg.get("content", "")})
            events.append(ev)
            emit(ev)
            # Weak models (small local LLMs especially) sometimes answer in plain
            # text instead of calling a tool. Nudge them a few times to actually
            # use the tools before giving up, instead of ending the run at once.
            if nudges < MAX_NUDGES:
                nudges += 1
                messages.append({
                    "role": "user",
                    "content": "Do NOT answer in plain text. You must call the http_request tool "
                               "to actually send a request to the target (or report_finding when done). "
                               "Call http_request now with method/path/params.",
                })
                continue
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

    return {"finding": finding, "turns": turn, "events": events,
            "messages": messages, "llm_error": llm_error}
