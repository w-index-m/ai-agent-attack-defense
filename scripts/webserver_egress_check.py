#!/usr/bin/env python3
"""webserver_egress_check: ネットワーク接続ログを読み、R37(Webサーバ/PHPプロセスから外部への
外向きコールバック。PHPリバースシェル等の兆候)相当のパターンを確認する(確認専用、読み取りのみ)。

背景:
  - `security-scan/detections/sigma/r37_webserver_php_outbound_callback.yml`と同じ判定を、
    SIEMなしで接続ログに直接当てる版。考え方はR29(`jndi_rce_check.py`、Java/Tomcatの外向き
    LDAP/RMI)と同じで、対象をPHPを動かすWeb層(php-fpm・php・Apache(mod_php)・lighttpd)にしたもの。
  - pentestmonkey の php-reverse-shell は、PHPワーカーの中から fsockopen() で接続し返す。
    pcntl_fork() はするが exec() はしないので、接続元プロセスのイメージ名は php-fpm/apache2 等の
    ままになる(だからプロセス名で拾える)。nginx は PHP を実行しないので対象外(notes参照)。

判定(Sigmaルールと同じ):
  - プロセスイメージが R37_PROCESS_SUFFIXES のいずれかで終わる
  - 宛先IPがプライベート/ループバック/リンクローカルではない(--include-private で含める)
  - 宛先ポートが通常のアプリ用ポート(R37_COMMON_APP_PORTS)ではない(--all-ports で含める)
  - initiated/Initiated が明示的に false の行(受信側の記録)は除外
  - --allowlist-suffix / --allowlist-ip で既知の正規宛先を除外

対応するログ形式:
  JSON Lines。各行が1接続。`image`/`Image`/`process_name`、`dest_ip`/`DestinationIp`、
  `dest_port`/`DestinationPort`、任意で `dest_host`/`DestinationHostname`、`initiated`/`Initiated`。

安全のための制限: ログファイルを読むだけ。ネットワーク通信は一切しない。

使用例:
  python3 scripts/webserver_egress_check.py --log-path connections.jsonl
  python3 scripts/webserver_egress_check.py --log-path connections.jsonl --allowlist-suffix api.payment.example

終了コード: 0(ヒット無し) / 1(ヒット有り) / 2(読み取り失敗)。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import dataclass

# r37_webserver_php_outbound_callback.yml の selection_process.Image|endswith と同じ。
R37_PROCESS_SUFFIXES = (
    "/php-fpm", "/php-fpm7", "/php-fpm8", "/php", "/php-cgi", "/httpd", "/apache2", "/lighttpd",
)

# r37 の filter_common_app_ports と同じ。
R37_COMMON_APP_PORTS = {53, 80, 443, 25, 465, 587, 3306, 5432, 6379, 11211}

# r37_webserver_php_outbound_callback.yml の filter_private と同じ範囲。Pythonの is_private は
# 文書用アドレス(203.0.113.0/24等)まで含むので使わず、Sigmaと同じ一覧で判定する。
PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
))


def _in_private(addr) -> bool:
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr.version == n.version and addr in n for n in PRIVATE_NETS)


@dataclass
class ConnEvent:
    image: str
    dest_ip: str
    dest_host: str
    dest_port: int | None
    initiated: bool | None
    line_no: int


def _first(obj: dict, *keys):
    for k in keys:
        v = obj.get(k)
        if v not in (None, ""):
            return v
    return None


def _as_bool(v) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        if v.lower() in ("true", "1", "yes"):
            return True
        if v.lower() in ("false", "0", "no"):
            return False
    return None


def parse_jsonl_line(line: str, line_no: int) -> ConnEvent | None:
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    image = _first(obj, "image", "Image", "process_name")
    if not isinstance(image, str):
        return None
    port_raw = _first(obj, "dest_port", "DestinationPort")
    try:
        port = int(port_raw) if port_raw is not None else None
    except (TypeError, ValueError):
        port = None
    return ConnEvent(
        image=image,
        dest_ip=str(_first(obj, "dest_ip", "DestinationIp") or ""),
        dest_host=str(_first(obj, "dest_host", "DestinationHostname") or ""),
        dest_port=port,
        initiated=_as_bool(_first(obj, "initiated", "Initiated")),
        line_no=line_no,
    )


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False  # IPが無い/不正な行は「外部扱い」にせず、ホスト名だけで判断する
    return _in_private(addr)


def matches_r37(ev: ConnEvent, *, allow_suffixes: list[str], allow_ips: set[str],
                all_ports: bool, include_private: bool) -> bool:
    if not ev.image.endswith(R37_PROCESS_SUFFIXES):
        return False
    if ev.initiated is False:
        return False
    if not ev.dest_ip and not ev.dest_host:
        return False
    if ev.dest_ip and not include_private and _is_private(ev.dest_ip):
        return False
    if not all_ports and ev.dest_port in R37_COMMON_APP_PORTS:
        return False
    if ev.dest_ip in allow_ips:
        return False
    host = ev.dest_host.lower().rstrip(".")
    if host and any(host.endswith(s.lower()) for s in allow_suffixes):
        return False
    return True


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--log-path", required=True, help="ネットワーク接続イベントのログ(JSON Lines)")
    p.add_argument("--allowlist-suffix", action="append", default=[], metavar="SUFFIX",
                   help="この宛先ホスト名サフィックスは正規の外部連携先として除外(repeatable)")
    p.add_argument("--allowlist-ip", action="append", default=[], metavar="IP",
                   help="この宛先IPは除外(repeatable)")
    p.add_argument("--all-ports", action="store_true",
                   help="80/443等の通常ポートも対象にする(ノイズは増えるが、443へのコールバックも拾う)")
    p.add_argument("--include-private", action="store_true",
                   help="プライベート/ループバック宛ても対象にする(ラボの合成ログ確認用)")
    args = p.parse_args()

    try:
        with open(args.log_path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError as exc:
        print("%s の読み取りに失敗しました: %s" % (args.log_path, exc), file=sys.stderr)
        return 2

    hits = []
    for i, line in enumerate(lines, start=1):
        ev = parse_jsonl_line(line, i)
        if ev and matches_r37(ev, allow_suffixes=args.allowlist_suffix, allow_ips=set(args.allowlist_ip),
                              all_ports=args.all_ports, include_private=args.include_private):
            hits.append(ev)

    print("対象ログ: %s (%d行)" % (args.log_path, len(lines)))
    print("-" * 60)
    if not hits:
        print("R37(Webサーバ/PHPプロセスから外部への外向きコールバック)相当のパターンは見つかりませんでした。")
        return 0
    print("%d 件の接続でR37相当のパターンが見つかりました:\n" % len(hits))
    for ev in hits:
        print("  [R37] %s -> %s:%s (行 %d)" % (
            ev.image, ev.dest_ip or ev.dest_host or "(不明)", ev.dest_port, ev.line_no))
    print("\n次に見るもの: 同じホストでR38(対話シェル)・R39(Webルートの不審な.php)・R8(spawn)が出ていないか。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
