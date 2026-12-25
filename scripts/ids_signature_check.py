#!/usr/bin/env python3
"""ids_signature_check: IDS/IPS的な「シグネチャ」で通信ログを照合する(確認専用・読み取りのみ)。

位置づけ: 既存の proxy_egress_check 等が「振る舞い(宛先の種類・頻度)」で通信を見るのに対し、
本スクリプトは「既知の悪性通信パターン(シグネチャ)」——スキャナのUser-Agent、OAST/C2受け皿の
ドメイン、Log4Shell/JNDIやWebシェルのURI、悪性JA3 など——をログに当てて検知する。Suricata/Snort の
公開ルールと同じ考え方を、軽量なJSONシグネチャ + 標準ライブラリだけで行う。

入力(--log-path): プロキシ/接続ログの JSON Lines(1行1イベント)。フィールドは複数の別名を受け付ける:
    user_agent(ua, http_user_agent) / domain(host, dst, dst_host, sni) /
    uri(url, path, request) / ja3(ja3_hash) / src_ip(src, client_ip) / time(ts, @timestamp)
シグネチャ: --sigs(既定 security-scan/detections/signatures/egress-signatures.json)。

確認専用: ログとシグネチャを読むだけ。攻撃・通信・設定変更は一切しない。

使い方:
    python3 scripts/ids_signature_check.py --log-path proxy.jsonl
    python3 scripts/ids_signature_check.py --log-path proxy.jsonl --out sig.sarif

終了コード: 1件でも一致があれば 1、無ければ 0、入力エラーは 2。
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json"
DRIVER = "ids-signature-check"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SIGS = os.path.join(REPO_ROOT, "security-scan", "detections", "signatures", "egress-signatures.json")

FIELD_ALIASES = {
    "user_agent": ("user_agent", "ua", "http_user_agent", "useragent"),
    "domain": ("domain", "host", "dst_host", "dst", "sni", "server_name", "dest"),
    "uri": ("uri", "url", "path", "request", "request_uri"),
    "ja3": ("ja3", "ja3_hash", "ja3hash"),
}


def get_field(ev, name):
    for k in FIELD_ALIASES.get(name, (name,)):
        v = ev.get(k)
        if v is not None:
            return str(v)
    return ""


def match(sig, ev):
    val = get_field(ev, sig["field"])
    if not val:
        return False
    v = val.lower()
    t = sig.get("type")
    target = sig.get("value")
    if t == "contains":
        return str(target).lower() in v
    if t == "equals":
        return v == str(target).lower()
    if t == "in":
        # ドメインはサブドメインも一致扱い
        for x in target:
            x = str(x).lower()
            if v == x or (sig["field"] == "domain" and v.endswith("." + x)):
                return True
        return False
    if t == "regex":
        try:
            return re.search(target, val, re.IGNORECASE) is not None
        except re.error:
            return False
    return False


def load_sigs(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data.get("signatures", [])


def scan(lines, sigs):
    findings = []
    for i, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        for sig in sigs:
            if match(sig, ev):
                src = ev.get("src_ip") or ev.get("src") or ev.get("client_ip") or "?"
                matched = get_field(ev, sig["field"])[:120]
                findings.append((i, sig, src, matched))
    return findings


def to_sarif(findings):
    results = []
    for lineno, sig, src, matched in findings:
        sev = sig.get("severity", "medium")
        level = {"high": "error", "medium": "warning", "low": "note"}.get(sev, "warning")
        rtag = (" [%s]" % sig["rtag"]) if sig.get("rtag") else ""
        impact = sig.get("impact", "")
        results.append({
            "ruleId": sig["id"], "level": level,
            "message": {"text": "[%s]%s %s (src=%s, %s=%s)%s" % (
                sig["id"], rtag, sig["name"], src, sig["field"], matched,
                (" / 影響: " + impact) if impact else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "net:log"}, "region": {"startLine": lineno}}}],
            "properties": {"severityLabel": sev, "title": "[%s] %s" % (sig["id"], sig["name"]),
                           "impact": impact},
        })
    return {
        "version": "2.1.0", "$schema": SARIF_SCHEMA,
        "runs": [{
            "tool": {"driver": {"name": DRIVER,
                                "informationUri": "https://github.com/w-index-m/ai-agent-attack-defense"}},
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": datetime.now(timezone.utc).isoformat(timespec="seconds")}],
            "results": results,
        }],
    }


def main():
    ap = argparse.ArgumentParser(description="シグネチャで通信ログを照合する(確認専用)")
    ap.add_argument("--log-path", required=True, help="プロキシ/接続ログの JSON Lines")
    ap.add_argument("--sigs", default=DEFAULT_SIGS, help="シグネチャJSON(既定はリポジトリ同梱)")
    ap.add_argument("--out", default="", help="SARIF の出力先(省略時は標準出力に要約)")
    args = ap.parse_args()

    try:
        sigs = load_sigs(args.sigs)
    except (OSError, ValueError) as e:
        print("シグネチャを読めません: %s" % e, file=sys.stderr)
        return 2
    try:
        with open(args.log_path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError as e:
        print("ログを読めません: %s" % e, file=sys.stderr)
        return 2

    findings = scan(lines, sigs)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(to_sarif(findings), f, ensure_ascii=False, indent=2)
    else:
        if findings:
            for lineno, sig, src, matched in findings:
                rtag = (" %s" % sig["rtag"]) if sig.get("rtag") else ""
                print("[%s]%s (行%d) %s  src=%s  %s=%s" % (
                    sig["id"], rtag, lineno, sig["name"], src, sig["field"], matched))
                if sig.get("impact"):
                    print("    影響: %s" % sig["impact"])
        else:
            print("シグネチャに一致する通信は見つかりませんでした。")

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
