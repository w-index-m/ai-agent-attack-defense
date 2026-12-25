#!/usr/bin/env python3
"""threat_intel_lookup: 検知したIPアドレスを、公開の脅威情報サービス(AbuseIPDB)に照会し、
返ってきたフィールドをそのまま転記する(確認専用・読み取りのみ)。

目的: ids_signature_check.py 等のシグネチャ一致は「その振る舞いが見えた」ことしか示さない。
本スクリプトは、一致した通信元/宛先のIPについて、公開の評判データベース(AbuseIPDB)に
「このIPは過去に報告があるか」を問い合わせ、判断の裏付けにする。

重要な方針(ghsa_lookup.pyと同じ):
- 相手(検知されたIP)そのものには一切接続しない。問い合わせる先は常に api.abuseipdb.com
  (第三者が運営する公開の評判データベース)で、攻撃者のインフラへの能動的な接続
  (いわゆる「反撃」「ハックバック」)は行わない。
- 要約・解釈は行わない。APIが返したフィールド(abuseConfidenceScore・totalReports・
  countryCode 等)をそのまま転記する。

確認専用:
- IPアドレスを渡すと、公開情報を読み取るだけ。攻撃・悪用は行わない。

依存は標準ライブラリのみ(urllib.request)。

使い方:
    export ABUSEIPDB_API_KEY=...
    python3 scripts/threat_intel_lookup.py --ip 203.0.113.9 --out report.md
    python3 scripts/threat_intel_lookup.py --ip 203.0.113.9 --ip 198.51.100.4 --json-out raw.json
    python3 scripts/threat_intel_lookup.py --from-sarif results/ids_signature.sarif --out report.md

--from-sarif は、ids_signature_check.py の SARIF に出てくる src IP(メッセージ中の
"src=<ip>" パターン)をまとめて調べる。--max で件数を制限する。

検証状況: 正直に書く。AbuseIPDB API(https://api.abuseipdb.com/api/v2/check)への実通信は、
このセッションでは API キーの登録が見送られたため未検証。JSON のパースと Markdown への
整形は、想定されるレスポンス形状(data.ipAddress / abuseConfidenceScore / totalReports /
countryCode / isp / lastReportedAt 等、AbuseIPDB公式ドキュメント記載のフィールド)を
モックした入力で動作確認済み(scripts/threat_intel_lookup.pyの自己テストは別途)。
実際のAPIレスポンスとの突き合わせは未実施。
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

API_URL = "https://api.abuseipdb.com/api/v2/check"
TIMEOUT = 10.0
UA = "ai-agent-attack-defense/threat_intel_lookup"

SRC_RE = re.compile(r"\bsrc=([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b")


def _get(ip, api_key, max_age_days, timeout):
    url = "%s?ipAddress=%s&maxAgeInDays=%d" % (API_URL, ip, max_age_days)
    req = urllib.request.Request(url, headers={
        "Key": api_key, "Accept": "application/json", "User-Agent": UA,
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8")), r.status


def lookup_ip(ip, api_key, max_age_days=90, timeout=TIMEOUT):
    """1件のIPを照会する。(data_dict, error_text) を返す。失敗時は data_dict=None。"""
    try:
        data, status = _get(ip, api_key, max_age_days, timeout)
    except urllib.error.HTTPError as e:
        return None, "HTTP Error %d: %s" % (e.code, e.reason)
    except urllib.error.URLError as e:
        return None, "接続できなかった(%s)" % e.reason
    except TimeoutError:
        return None, "タイムアウトしました(%.0f秒)" % timeout
    return data.get("data"), None


def ips_from_sarif(path):
    try:
        with open(path, encoding="utf-8") as f:
            sarif = json.load(f)
    except (OSError, ValueError):
        return []
    ips, seen = [], set()
    for run in sarif.get("runs", []):
        for res in run.get("results", []):
            text = ((res.get("message") or {}).get("text") or "")
            m = SRC_RE.search(text)
            if m and m.group(1) not in seen:
                seen.add(m.group(1))
                ips.append(m.group(1))
    return ips


def to_markdown(found, failed):
    lines = ["# 脅威情報照会結果(AbuseIPDB)", "",
             "公開の評判データベースから、フィールドをそのまま転記したもの(要約・解釈はしていない)。", ""]
    if found:
        lines.append("## 取得できたもの")
        lines.append("")
        lines.append("| IP | abuseConfidenceScore | totalReports | countryCode | isp | lastReportedAt |")
        lines.append("|---|---|---|---|---|---|")
        for d in found:
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                d.get("ipAddress", ""), d.get("abuseConfidenceScore", ""),
                d.get("totalReports", ""), d.get("countryCode", ""),
                d.get("isp", ""), d.get("lastReportedAt", "")))
        lines.append("")
    if failed:
        lines.append("## 取得できなかったもの")
        lines.append("")
        for ip, reason in failed:
            lines.append("- %s: 接続できなかった(%s)" % (ip, reason))
        lines.append("")
    if not found and not failed:
        lines.append("調べるIPがありませんでした。")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="検知IPをAbuseIPDBに照会する(確認専用)")
    ap.add_argument("--ip", action="append", default=[], help="調べるIPアドレス(繰り返し指定可)")
    ap.add_argument("--from-sarif", action="append", default=[], metavar="FILE",
                    help="ids_signature_check.py のSARIFからsrc IPをまとめて調べる")
    ap.add_argument("--max", type=int, default=20, metavar="N", help="調べる件数の上限(既定20)")
    ap.add_argument("--max-age-days", type=int, default=90, help="報告の遡り日数(既定90)")
    ap.add_argument("--out", default="report.md", help="Markdown の出力先")
    ap.add_argument("--json-out", help="生のレスポンスをJSONでも保存する場合の出力先")
    ap.add_argument("--timeout", type=float, default=TIMEOUT)
    ap.add_argument("--delay", type=float, default=1.0, help="API呼び出しの間隔(秒)")
    args = ap.parse_args()

    api_key = os.environ.get("ABUSEIPDB_API_KEY") or os.environ.get("ABUSEIPDB_KEY")
    if not api_key:
        print("ABUSEIPDB_API_KEY(または ABUSEIPDB_KEY)が設定されていません。", file=sys.stderr)
        return 2

    ips, seen = [], set()
    for ip in args.ip:
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    for path in args.from_sarif:
        for ip in ips_from_sarif(path):
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)

    if not ips:
        print("調べるIPがありません(--ip または --from-sarif を指定してください)。", file=sys.stderr)
        return 1

    truncated = ips[args.max:]
    ips = ips[:args.max]

    found, failed, raw = [], [], []
    for i, ip in enumerate(ips):
        if i:
            time.sleep(args.delay)
        data, err = lookup_ip(ip, api_key, args.max_age_days, args.timeout)
        if data is not None:
            found.append(data)
            raw.append({"ip": ip, "data": data})
        else:
            failed.append((ip, err))
            print("  \u26a0 %s: %s" % (ip, err), file=sys.stderr)

    md = to_markdown(found, failed)
    if truncated:
        md += "\n## 件数の上限のため、調べなかったもの\n\n" + "\n".join("- %s" % x for x in truncated) + "\n"
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(md)
    print("取得: %d件 / 失敗: %d件" % (len(found), len(failed)), file=sys.stderr)
    print("出力: %s" % args.out, file=sys.stderr)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(raw, f, ensure_ascii=False, indent=2)

    return 0


if __name__ == "__main__":
    sys.exit(main())
