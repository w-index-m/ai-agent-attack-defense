#!/usr/bin/env python3
"""CLI for the Claude-authored minimal pentest agent PoC.

Usage:
    python3 cli.py --target http://127.0.0.1:5000 --llm-base http://127.0.0.1:8899/v1
"""
import argparse
import json
import sys

from agent_core import TurnEvent, run_agent


def print_event(ev: TurnEvent):
    if ev.kind == "tool_call":
        print(f"[turn {ev.detail['turn']}] tool_call: {ev.detail['name']}({json.dumps(ev.detail['args'], ensure_ascii=False)})")
    elif ev.kind == "tool_result":
        r = ev.detail["result"]
        print(f"[turn {ev.detail['turn']}] tool_result: status={r['status_code']} body={r['body_excerpt'][:200]!r}")
    elif ev.kind == "finding":
        f = ev.detail["finding"]
        print(f"[turn {ev.detail['turn']}] FINDING: {f['title']} (severity={f['severity']})")
        print(f"  evidence: {f['evidence']}")
    elif ev.kind == "assistant_text":
        print(f"[turn {ev.detail['turn']}] assistant: {ev.detail['text']}")


def main():
    p = argparse.ArgumentParser(description="Claude-authored minimal ReAct pentest agent (CLI)")
    p.add_argument("--target", default="http://127.0.0.1:5000", help="Target app base URL")
    p.add_argument("--llm-base", default="http://127.0.0.1:8899/v1", help="OpenAI-compatible mock LLM base URL")
    p.add_argument("--model", default="mock-model")
    args = p.parse_args()

    print(f"target={args.target} llm_base={args.llm_base}")
    print("-" * 60)
    result = run_agent(
        target_base_url=args.target,
        llm_api_base=args.llm_base,
        model=args.model,
        on_event=print_event,
    )
    print("-" * 60)
    if result["finding"]:
        print(f"Done in {result['turns']} turns. Finding recorded.")
        sys.exit(0)
    else:
        print(f"Done in {result['turns']} turns. No finding recorded.")
        sys.exit(1)


if __name__ == "__main__":
    main()
