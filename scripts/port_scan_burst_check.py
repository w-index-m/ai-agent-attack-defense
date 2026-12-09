#!/usr/bin/env python3
"""port_scan_burst_check: ファイアウォール/接続ログを読み、R35(単一送信元IPから短時間に多数の
異なる宛先ポートへ接続するポートスキャン)相当のパターンを確認する(確認専用、読み取りのみ)。

背景:
  - `security-scan/detections/sigma/r35_port_scan_burst.yml`は、「同一送信元IPから、短時間
    (既定60秒)に多数(既定50件超)の異なる宛先ポートへの接続」というパターンを検知対象にして
    いる(nmap/masscan等によるポートスキャンの、ネットワーク上の挙動そのもの)。
  - R7(`scripts/process_tool_check.py`)は、攻撃者が既に足場を得たホストでスキャンツールが
    「起動」されたことをプロセステレメトリで見る間接シグネチャで、スキャン対象側で観測される
    接続トラフィックそのものは見ていない。`netcheck/netcheck.py`は防御側が自社資産を自己点検
    する読み取り専用ツールで、外部からの非authorizedなスキャンを検知するものではない。
  - `security-scan/glossary.ja.md`のnmapの行に明記されている通り、「ポートスキャンそのものの
    検知ルールは、現状は無い」というギャップを埋めるために追加したルール(2026-12-09)。

対応するログ形式:
  - JSON Lines形式。各行は1つの接続/ファイアウォールイベント。`src_ip`/`client_ip`のいずれかと、
    `dst_port`/`dest_port`/`port`のいずれか、`dst_ip`/`dest_ip`(任意)、`ts`/`timestamp`(任意)
    を認識する。

集計方法(Sigmaルールの`timeframe`/`distinct_dst_port_count`をそのまま実装):
  - タイムスタンプを時間窓(既定60秒)の単位に丸め、(src_ip, 時間窓)ごとに「異なる宛先ポート」の
    集合を集計(同じポートへの複数回接続は1件として数える)。
  - 閾値(既定50)を超えた(src_ip, 時間窓)を検知として報告。

安全のための制限:
  - **ログファイルを読むだけ**。ネットワーク通信は一切しない。ログの改変もしない。

使用例:
  python3 scripts/port_scan_burst_check.py --log-path conn.jsonl
  python3 scripts/port_scan_burst_check.py --log-path conn.jsonl --threshold 20 --window-seconds 30
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass


@dataclass
class ParsedConn:
    src_ip: str
    dst_port: int
    window: int  # 時間窓の単位に丸めたバケット番号(タイムスタンプが無ければ常に0)


_SRC_KEYS = ("src_ip", "client_ip", "source_ip")
_PORT_KEYS = ("dst_port", "dest_port", "port", "destination_port")
_TS_KEYS = ("ts", "timestamp", "time")


def parse_jsonl_line(line: str, window_seconds: int) -> ParsedConn | None:
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    src_ip = next((obj[k] for k in _SRC_KEYS if isinstance(obj.get(k), str)), None)
    port_raw = next((obj[k] for k in _PORT_KEYS if isinstance(obj.get(k), (int, str))), None)
    if not src_ip or port_raw is None:
        return None
    try:
        dst_port = int(port_raw)
    except (TypeError, ValueError):
        return None

    ts_raw = next((obj[k] for k in _TS_KEYS if k in obj), None)
    window = 0
    if isinstance(ts_raw, (int, float)):
        window = int(ts_raw) // window_seconds

    return ParsedConn(src_ip, dst_port, window)


def scan_log(
    log_path: str,
    window_seconds: int,
) -> tuple[dict[tuple[str, int], set], int, str | None]:
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError as exc:
        return {}, 0, "%s の読み取りに失敗しました: %s" % (log_path, exc)

    ports_by_bucket: dict[tuple[str, int], set] = defaultdict(set)
    for line in lines:
        parsed = parse_jsonl_line(line, window_seconds)
        if not parsed:
            continue
        ports_by_bucket[(parsed.src_ip, parsed.window)].add(parsed.dst_port)

    return dict(ports_by_bucket), len(lines), None


def print_report(
    ports_by_bucket: dict[tuple[str, int], set],
    total_lines: int,
    log_path: str,
    threshold: int,
) -> list:
    print("対象ログ: %s (%d行)" % (log_path, total_lines))
    print("-" * 60)

    hits = [(src_ip, window, ports) for (src_ip, window), ports in ports_by_bucket.items() if len(ports) > threshold]
    if not hits:
        print("R35(ポートスキャン)相当のパターンは見つかりませんでした。")
        return hits

    print("%d 件の(送信元IP, 時間窓)でR35相当のパターンが見つかりました:\n" % len(hits))
    for src_ip, window, ports in sorted(hits, key=lambda h: -len(h[2])):
        print("  [R35] %s (時間窓#%d): 異なる宛先ポートへの接続が %d 件" % (src_ip, window, len(ports)))
    return hits


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--log-path", required=True, help="ファイアウォール/接続ログ(JSON Lines)")
    parser.add_argument(
        "--window-seconds", type=int, default=60,
        help="集計の時間窓(秒、既定60秒、Datadogルールのevaluation windowと同じ)",
    )
    parser.add_argument(
        "--threshold", type=int, default=50,
        help="時間窓あたりの異なる宛先ポート数の閾値(既定50、Datadogルールのcondition `> 50`と同じ)",
    )
    args = parser.parse_args()

    ports_by_bucket, total_lines, err = scan_log(args.log_path, args.window_seconds)
    if err:
        print(err, file=sys.stderr)
        return 2

    hits = print_report(ports_by_bucket, total_lines, args.log_path, args.threshold)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
