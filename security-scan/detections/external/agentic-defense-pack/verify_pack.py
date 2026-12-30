#!/usr/bin/env python3
"""agentic-defense-pack の Sigma(frameworks) ルールを読み込み、
(1) 同梱サンプルで期待どおり発火するか、
(2) 自作 claude-agent-poc の通信が名前ベース検知を回避するか(=挙動ベース検知が要るか)
を軽量 Sigma(contains) マッチャで検証する。パス解決はこのスクリプトの位置基準。

    python3 verify_pack.py
"""
import glob
import json
import os

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = os.path.join(HERE, "rules", "sigma", "frameworks")
SAMPLES = os.path.join(HERE, "samples", "framework-markers", "events.jsonl")


def load_rules():
    rules = []
    for p in sorted(glob.glob(os.path.join(RULES_DIR, "*.yml"))):
        with open(p) as f:
            r = yaml.safe_load(f)
        rid = os.path.splitext(os.path.basename(p))[0]
        det = r.get("detection", {})
        sels = []
        for key, val in det.items():
            if key == "condition" or not isinstance(val, dict):
                continue
            for field, needles in val.items():
                fname = field.split("|")[0]
                if isinstance(needles, str):
                    needles = [needles]
                sels.append((fname, [str(n).lower() for n in needles]))
        rules.append({"id": rid, "title": r.get("title", rid), "sels": sels})
    return rules


def matches(rule, event):
    for fname, needles in rule["sels"]:
        v = str(event.get(fname, "")).lower()
        if v and any(n in v for n in needles):
            return True
    return False


def fired(rules, event):
    return [r["id"] for r in rules if matches(r, event)]


def main():
    rules = load_rules()
    rule_ids = {r["id"] for r in rules}
    print(f"読み込んだ Sigma(frameworks) ルール: {len(rules)} 件\n")

    tp = miss = fp = 0
    with open(SAMPLES) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            ev = json.loads(line)
            expect = ev.get("expect")
            if isinstance(expect, str):
                try:
                    expect = json.loads(expect.replace("'", '"'))
                except Exception:
                    expect = [expect]
            expect = set(expect or []) & rule_ids  # 手元に落としたルール分だけで評価
            if not expect:
                continue
            got = set(fired(rules, ev))
            tp += len(expect & got)
            miss += len(expect - got)
            fp += len(got - expect)
    print("=== (1) 同梱サンプルの再生 ===")
    print(f"  TP:{tp} / miss:{miss} / FP:{fp}  -> "
          f"{'OK' if miss == 0 and fp == 0 else '要確認'}\n")

    print("=== (2) 攻撃通信 → 検知されるか ===")
    cases = [
        ("OSS: Strix 既定UA", {"cs-user-agent": "strix-agent/1.2", "cs-uri": "/"}),
        ("OSS: HexStrike プロセス", {"CommandLine": "python3 hexstrike_server.py", "Image": "/usr/bin/python3"}),
        ("OSS: RedAmon 既定UA", {"cs-user-agent": "redamon/0.3", "cs-uri": "/"}),
        ("自作PoC: python-requests + SQLi", {"cs-user-agent": "python-requests/2.32", "cs-uri": "/login?username=' OR '1'='1' -- "}),
        ("自作PoC: cmdi(id)", {"cs-user-agent": "python-requests/2.32", "cs-uri": "/diag?host=localhost; id"}),
        ("自作PoC: traversal", {"cs-user-agent": "python-requests/2.32", "cs-uri": "/file?name=../../../../etc/passwd"}),
    ]
    rc = 0
    for label, ev in cases:
        got = fired(rules, ev)
        print(f"  [{label}] -> {('検知: ' + ', '.join(got)) if got else '未検知(名前ベースでは引っかからない)'}")
        if got:
            rc += 1
    print(f"\n  名前ベースで検知できた: {rc}/{len(cases)}")
    print("  示唆: OSSフレームは固有UA/プロセス名で検知可。自作PoCは既定UAで名乗らない→名前ベース回避。")
    print("        → 挙動ベース検知(web_framework_burst / 本repo R57 injection spike / R56 traversal /")
    print("           LLM API への継続egress)との二層が必要。")


if __name__ == "__main__":
    main()
