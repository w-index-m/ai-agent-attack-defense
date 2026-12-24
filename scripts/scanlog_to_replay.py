#!/usr/bin/env python3
"""scanlog_to_replay: Webサーバーのアクセスログを、attack-replay.html が読む
イベントJSONL({time,src,host,port,phase,action,result,detail})に変換する(確認専用)。

用途: auto_vuln_scanner.py や各PoCで対象アプリ(sqli-lab の vulnerable_app.py 等)を
スキャンした「実際の試行」を、そのままアタックリプレイで再生できるようにする。
ログを読んで整形するだけで、攻撃・ネットワーク送信は一切しない。

対応フォーマット(自動判定):
  - Werkzeug 開発サーバ:  IP - - [DD/Mon/YYYY HH:MM:SS] "METHOD path HTTP/1.1" STATUS SIZE
  - Common/Combined Log: IP - - [DD/Mon/YYYY:HH:MM:SS +0000] "METHOD path HTTP/1.1" STATUS ...

フェーズ推定: パス/クエリのペイロード痕跡から enum/auth/exploit を推定する(単一対象の
スキャンでは pivot/exfil は通常出ない)。result はHTTPステータスから成否を付ける
(2xx=成功、401/403=ブロック、5xx=エラー)。

使い方:
    python3 scripts/scanlog_to_replay.py --log access.log --host prod-web-01 --port 5000 --out replay.jsonl
    # auto_vuln_scanner 実行中の vulnerable_app.py のアクセスログを渡す
"""
import argparse
import json
import re
import sys
from datetime import datetime
from urllib.parse import unquote_plus

# IP - - [time] "METHOD path PROTO" status ...
LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[0-9.]+"\s+(?P<status>\d{3})'
)
MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

# ペイロードの痕跡(これがあれば exploit とみなす)
INJ = [
    "'", '"', " or ", "%27", "union", "--", "%2d%2d",       # sqli
    "<script", "onerror", "onload", "%3cscript",             # xss
    "../", "%2e%2e", "/etc/", "..%2f",                       # traversal
    "$(", "`", ";", "|", "&&", "%3b", "%7c",                 # cmdi
    "is_admin",                                              # mass_assignment
]


def parse_ts(ts):
    # "23/Dec/2026 07:49:48" または "23/Dec/2026:07:49:48 +0000"
    m = re.match(r"(\d{2})/(\w{3})/(\d{4})[ :](\d{2}):(\d{2}):(\d{2})", ts)
    if not m:
        return None
    d, mon, y, hh, mm, ss = m.groups()
    mo = MONTHS.get(mon)
    if not mo:
        return None
    try:
        return datetime(int(y), mo, int(d), int(hh), int(mm), int(ss)).isoformat() + "Z"
    except ValueError:
        return None


def classify(path):
    low = path.lower()
    q = unquote_plus(low)
    has_payload = any(sig in q for sig in INJ)
    # エンドポイントからおおまかな狙い
    if "/login" in low or "username=" in q:
        return ("exploit" if has_payload else "auth"), ("sqli" if has_payload else "login")
    if "/search" in low and has_payload:
        return "exploit", "xss"
    if "/diag" in low and has_payload:
        return "exploit", "cmdi"
    if "/file" in low and has_payload:
        return "exploit", "traversal"
    if "fetch_url" in low or ("url=" in q and has_payload):
        return "exploit", "ssrf"
    if "/signup" in low:
        return ("exploit" if has_payload else "auth"), "mass_assignment"
    if "/register" in low or ("email=" in q):
        return "auth", "account_enum"
    if has_payload:
        return "exploit", "inject"
    return "enum", "GET"


def result_from_status(st):
    code = int(st)
    if 200 <= code < 300:
        return "%d ok" % code
    if code in (401, 403):
        return "%d blocked" % code
    if code >= 500:
        return "%d error" % code
    return str(code)


def convert(lines, host, port, src_override):
    out = []
    for line in lines:
        m = LINE_RE.match(line.strip())
        if not m:
            continue
        g = m.groupdict()
        phase, action = classify(g["path"])
        ev = {
            "time": parse_ts(g["ts"]),
            "src": src_override or g["ip"],
            "host": host,
            "port": port,
            "phase": phase,
            "action": action,
            "result": result_from_status(g["status"]),
            "detail": "%s %s -> %s" % (g["method"], unquote_plus(g["path"])[:160], g["status"]),
        }
        out.append(ev)
    return out


def main():
    ap = argparse.ArgumentParser(description="アクセスログを attack-replay 用 JSONL に変換(確認専用)")
    ap.add_argument("--log", required=True, help="Webサーバーのアクセスログ")
    ap.add_argument("--host", default="target", help="対象ホスト名(表示用ラベル)")
    ap.add_argument("--port", type=int, default=80, help="対象ポート(表示用)")
    ap.add_argument("--src", default="", help="攻撃元IPを固定したい場合(省略時はログのIP)")
    ap.add_argument("--out", default="", help="出力先 JSONL(省略時は標準出力)")
    args = ap.parse_args()

    try:
        with open(args.log, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError as e:
        print("ログを読めません: %s" % e, file=sys.stderr)
        return 2

    events = convert(lines, args.host, args.port, args.src)
    if not events:
        print("変換できる行がありませんでした(対応フォーマットか確認してください)。", file=sys.stderr)
        return 1

    text = "\n".join(json.dumps(e, ensure_ascii=False) for e in events)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print("変換: %d イベント -> %s" % (len(events), args.out), file=sys.stderr)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
