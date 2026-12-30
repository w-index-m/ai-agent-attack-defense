#!/usr/bin/env python3
"""web_headless_sweep_check: Webサーバーのアクセスログ(JSON Lines)を読み、R58
(非ブラウザHTTPクライアントによる一斉パス探索バースト)相当のパターンを確認する
(確認専用、読み取りのみ)。

何を見るか:
  名前ベース検知(フレーム固有のUser-Agentやプロセス名)を回避する「無名・未知の
  自作エージェント」は、既定のHTTPクライアントUA(python-requests / curl / go-http /
  okhttp など、または空UA)のまま、短い時間に多数の“異なるパス”を次々に叩いて偵察する。
  1件ずつならAPIクライアントと見分けがつかないが、「1つの送信元・1分窓で、異なるパスが
  12以上」が重なると、人やブラウザではなくエージェントの一斉探索の形になる。

  - 非ブラウザ判定のUAの印は r58_headless_agent_path_sweep.yml の selection_headless_ua /
    selection_empty_ua と同じ考え方(唯一の定義はSigma側。ここはその確認用の写し)。
  - 認可したスキャナ・監視・CIの送信元は --allow-src(IP か CIDR、何度でも)で除外する
    (R3/R51 と同じ考え方。監視プローブも非ブラウザなので、ここで送信元IPで外す)。

他のルールとの関係(重ならないように):
  - R3(web_recon_burst_check.py)は機微パスへの401/403/404の多さを見る(パス依存)。
  - R51(web_fuzz_burst_check.py)はペイロードの印を見る(ペイロード必須)。
  - R35(port_scan_burst_check.py)は宛先ポートの広がりを見る(L4)。
  - 外部pack web_framework_burst はフレーム固有UAに依存する。
  R58はそれらが取りこぼす「非ブラウザUA × 多数の異なるパス」を、応答コードにも
  ペイロードにもフレーム名にもよらず、挙動だけで見る。

対応するログ形式(JSON Lines):
  src_ip/client_ip/c-ip、path/uri_path/cs-uri-stem/url/cs-uri、user_agent/cs-user-agent、
  ts/timestamp/time(epoch秒、無ければ全件を同一窓として扱う)。

安全のための制限: **ログファイルを読むだけ**。ネットワーク通信もログ改変もしない。

終了コード: 0=相当パターン無し / 1=相当パターンを検知 / 2=ログ読み取り失敗。

使い方:
  python3 scripts/web_headless_sweep_check.py --log-path access.jsonl --format jsonl
  python3 scripts/web_headless_sweep_check.py --log-path access.jsonl --threshold 12 --window-seconds 60
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass

# r58_headless_agent_path_sweep.yml の selection_headless_ua と同じ印(非ブラウザHTTPクライアント)。
HEADLESS_UA_RE = re.compile(
    r"python-requests|httpx|aiohttp|urllib|curl/|^curl\b|wget|go-http-client|okhttp|"
    r"java/\d|libwww-perl|node-fetch|axios|scrapy",
    re.I,
)


@dataclass
class ParsedReq:
    src_ip: str
    path: str
    window: int
    headless: bool


def _first(d: dict, *keys):
    for k in keys:
        if k in d and d[k] not in (None, ""):
            return d[k]
    return ""


def _is_headless(ua: str) -> bool:
    ua = (ua or "").strip()
    if ua in ("", "-"):
        return True  # selection_empty_ua
    return bool(HEADLESS_UA_RE.search(ua))


def parse_jsonl_line(line: str, window_seconds: int) -> ParsedReq | None:
    line = line.strip()
    if not line:
        return None
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(d, dict):
        return None
    src_ip = str(_first(d, "src_ip", "client_ip", "c-ip", "remote_addr"))
    path = str(_first(d, "cs-uri-stem", "uri_path", "path", "url", "cs-uri"))
    if not src_ip or not path:
        return None
    # path は正規化のためクエリを落とす(同一エンドポイントの別クエリは1パスと数える)
    path = path.split("?", 1)[0]
    ua = str(_first(d, "cs-user-agent", "user_agent", "useragent"))
    ts_raw = _first(d, "ts", "timestamp", "time", "epoch")
    window = 0
    try:
        if ts_raw != "":
            window = int(float(ts_raw)) // window_seconds
    except (TypeError, ValueError):
        window = 0
    return ParsedReq(src_ip, path, window, _is_headless(ua))


def _in_allowlist(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def scan_log(log_path, window_seconds, allow_src):
    nets = []
    for c in allow_src or []:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            pass
    paths_by_bucket = defaultdict(set)  # (src_ip, window) -> set(path)  (headless only)
    total = 0
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                total += 1
                p = parse_jsonl_line(line, window_seconds)
                if p is None or not p.headless:
                    continue
                if _in_allowlist(p.src_ip, nets):
                    continue
                paths_by_bucket[(p.src_ip, p.window)].add(p.path)
    except OSError as exc:
        return None, 0, str(exc)
    return paths_by_bucket, total, None


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--log-path", required=True, help="Webアクセスログ(JSON Lines)")
    parser.add_argument("--format", default="jsonl", choices=["jsonl"],
                        help="ログ形式(現状 jsonl のみ)")
    parser.add_argument("--window-seconds", type=int, default=60,
                        help="集計の時間窓(秒、既定60=Sigmaのtimespan 1m)")
    parser.add_argument("--threshold", type=int, default=12,
                        help="同一送信元・同一窓で“異なるパス”がこの数以上でR58(既定12=Sigmaのgte)")
    parser.add_argument("--allow-src", action="append", default=[],
                        help="除外する送信元(IP か CIDR、何度でも)")
    args = parser.parse_args()

    paths_by_bucket, total_lines, err = scan_log(
        args.log_path, args.window_seconds, args.allow_src)
    if err is not None:
        print("ログ読み取り失敗: %s" % err, file=sys.stderr)
        return 2
    hits = [(s, w, paths) for (s, w), paths in paths_by_bucket.items()
            if len(paths) >= args.threshold]
    print("対象ログ: %s (形式: %s、%d行)" % (args.log_path, args.format, total_lines))
    print("-" * 60)
    if not hits:
        print("R58(非ブラウザの一斉パス探索バースト)相当のパターンは見つかりませんでした。")
        return 0
    print("%d 件の(送信元IP, 時間窓)でR58相当のパターンが見つかりました:\n" % len(hits))
    for src_ip, window, paths in sorted(hits, key=lambda h: -len(h[2])):
        print("  [R58] %s (時間窓#%d): 非ブラウザUAで異なるパスを %d 件探索" %
              (src_ip, window, len(paths)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
