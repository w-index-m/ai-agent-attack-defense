#!/usr/bin/env python3
"""meterpreter_c2_check: 外向き通信のログ(ファイアウォール・フローログ・Zeek conn.log)を読み、R52
(Metasploit の Meterpreter 型の C2・ステージング)相当の形を確認する(確認専用、読み取りのみ)。

何を見るか(防御側から観測できる「通信の形」だけ):
  侵入された Web/アプリサーバが、外の待受(ハンドラ)へつなぎ返し、そこから本体を受け取り、
  その後も同じ相手と通信を続ける。ペイロードの中身ではなく、フローの大きさと時間の並びで見る。

  サブシグネチャ:
    - stage_two_step: 同じ外部の相手に、まず小さな通信(ステージャの取得・最初の接続)があり、
      既定300秒以内に、受信が大きい通信(既定 200KB 以上、かつ受信が送信の3倍以上)が続く。
    - stage_inline: 1本の接続で大きく受信し(同上)、そのまま既定300秒以上つながり続ける
      (reverse_tcp 型で、本体を受け取った接続がそのままセッションになる形)。
    - stage_inline_small: stage_inline と同じ形で、受信が小さめ(既定 24KiB 以上)。PHP・Python 版の
      Meterpreter はステージがスクリプトで小さい(Python は圧縮して約30KB)ため、200KB の基準に届かない。
    - beacon: 同じ相手への小さな通信が、ほぼ一定の間隔(既定: 8回以上・10分以上・
      間隔のばらつき(変動係数)0.25以下)で繰り返される(HTTP 系の問い合わせや再接続の形)。
    - beacon_backoff: 同じ相手への小さな通信の間隔が、ほぼ一定の幅ずつ伸びていく(既定: 15回以上
      続けて、伸びる幅 0.02〜1秒)。Meterpreter の HTTP(S) 版は、待つものが無いと問い合わせの間隔を
      0.1秒ずつ伸ばし、10秒で止める(公開ソースで確認)。間隔は合計1秒以上伸びること。秒未満の時刻が
      記録されたログ(Zeek・ミリ秒つきのプロキシログ)が必要。最初の数分や操作中(コマンドのたびに最初に戻る)は
      間隔が一定にならないので、beacon ではなくこちらで拾う。指数的な再試行(1,2,4,8秒…)は幅が一定でないので数えない。
    - stage_small: 同じ相手に beacon か beacon_backoff があるときだけ、受信 24KiB 以上(受信が送信の3倍以上)
      の通信をステージングとして数える(HTTP 版のステージ取得は1回の応答なので、単独では普通の取得と区別できない)。
  stage_* は既定で、よく使うポート(80/443 など、一覧は JSON)では単独では出さない
  (OS の更新・パッケージ取得が「小さな取得→大きな取得」の形になるため)。ただし同じ相手に
  beacon もあれば、ポートによらず合わせて high にする。

  判定の強さ:
    - サブシグネチャ1つ = medium
    - stage_* と beacon(または beacon_backoff)が同じ送信元→宛先でそろう = high
    - medium に確度ブースターが重なる = high。ブースターは
        * 宛先ポートが Metasploit のよく知られた既定値(4444)
        * 同じ宛先(IP かホスト名)を含む、ステージャ取得に典型的なコマンド(certutil -urlcache・
          bitsadmin /transfer・PowerShell のダウンロード・mshta/regsvr32 に URL・wget/curl で
          /tmp へ保存やシェルへ渡す)が、プロセス実行ログに既定1時間以内にある
    - ブースターだけ(4444 への接続だけ、ステージャ型のコマンドだけ)は [R52-booster-only] info
      と参考表示し、ヒットに数えない(既定値は簡単に変えられ、正規の利用もあるため)。

他のルールとの関係(重ならないように):
  - R1/R4/R31/R33: 宛先の「種類」(LLM API・チャット・取引所・webhook)を見る。R52 は宛先の種類によらず、
    通信の形(2段の取得・定期的な呼び戻し)を見る。
  - R37: PHP/Web サーバのプロセスが外へつなぐこと自体を見る。R38: ソケットにつながった対話シェル。
    R39: Web ルートの不審な .php。R52 はプロセス名に頼らず、フローの大きさと時間の並びを見る
    (どのプロセスから出た通信かが分からないファイアウォールのログでも使える)。
  - R7(1つの親から多数のツール)、R8(Web ルートの実行ファイル)、R40/R41(権限昇格)とは見るログが別。

対応するログ形式:
  - JSON Lines(1行1フロー)。ts/timestamp/start_time(epoch 秒か ISO 8601)、src_ip、dst_ip/dest_ip、
    dst_port/dest_port、dst_host/dest_host(任意)、bytes_in(送信元が受け取った量)/bytes_out、
    duration(秒)、src_network_zone(任意)、image(任意)。Zeek の JSON(id.orig_h・id.resp_h・
    id.resp_p・orig_bytes・resp_bytes)もそのまま読める。
    同じファイルに、プロセス実行の行(command_line/CommandLine と host_ip/src_ip)を混ぜてよい
    (ブースター用)。
  - Zeek の conn.log(タブ区切り、#fields 行つき)。resp_bytes を bytes_in として読む。

除外(誤検知対策):
  - 宛先がプライベート/ループバック/リンクローカル(--include-private で含める)。
  - src_network_zone があり、server/production/dmz/backend 以外(--any-zone で含める)。
  - --allow-dest(IP/CIDR)、--allow-dest-host(ホスト名の末尾一致)、--allow-src(IP/CIDR)、
    --allow-process(イメージの末尾一致)。監視エージェント・テレメトリ・更新サーバ・バックアップの
    宛先を入れる。

安全のための制限: ログファイルを読むだけ。ネットワーク通信は一切しない。ログの改変もしない。

使用例:
  python3 scripts/meterpreter_c2_check.py --log-path flows.jsonl
  python3 scripts/meterpreter_c2_check.py --log-path conn.log --allow-dest-host monitoring.example --allow-dest 192.0.2.0/24

終了コード: 0=該当なし、1=R52 あり、2=読み取り失敗。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import statistics
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_INDICATORS = REPO / "security-scan" / "meterpreter-c2-indicators.json"

# r52_meterpreter_c2_staging.yml の filter_private と同じ範囲。Python の is_private は文書用
# アドレス(203.0.113.0/24 等)まで含むので使わず、Sigma と同じ一覧で判定する。
PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
))


@dataclass
class Flow:
    ts: float
    src: str
    dst_ip: str
    dst_host: str
    dst_port: int | None
    bytes_in: int
    bytes_out: int
    duration: float
    zone: str
    image: str
    line_no: int


@dataclass
class ProcEvent:
    ts: float | None
    host: str
    command_line: str
    line_no: int


@dataclass
class Finding:
    src: str
    dest: str
    port: int | None
    subs: dict = field(default_factory=dict)   # サブシグネチャ名 -> 説明
    boosters: list = field(default_factory=list)
    first_ts: float | None = None
    last_ts: float | None = None
    level: str = "medium"


# ---------------------------------------------------------------------------
# 読み込み
# ---------------------------------------------------------------------------

def _parse_ts(raw) -> float | None:
    if raw in (None, ""):
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    s = str(raw).strip()
    try:
        return float(s)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _num(raw, default=0):
    if raw in (None, "", "-"):
        return default
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


def _first(obj: dict, *keys):
    for k in keys:
        v = obj.get(k)
        if v not in (None, "", "-"):
            return v
    return None


def _flow_from_dict(obj: dict, line_no: int):
    """1行の dict を Flow か ProcEvent にする。どちらでもなければ None。"""
    cmd = _first(obj, "command_line", "CommandLine", "cmdline", "process.command_line")
    ts = _parse_ts(_first(obj, "ts", "timestamp", "start_time", "@timestamp", "time", "UtcTime"))
    if cmd is not None:
        host = _first(obj, "host_ip", "HostIp", "host.ip", "src_ip", "host", "Computer") or ""
        return ProcEvent(ts=ts, host=str(host), command_line=str(cmd), line_no=line_no)
    src = _first(obj, "src_ip", "SourceIp", "id.orig_h", "source.ip", "client_ip")
    dst_ip = _first(obj, "dst_ip", "dest_ip", "DestinationIp", "id.resp_h", "destination.ip")
    dst_host = _first(obj, "dst_host", "dest_host", "DestinationHostname", "destination.domain", "server_name")
    if src is None or (dst_ip is None and dst_host is None) or ts is None:
        return None
    port = _first(obj, "dst_port", "dest_port", "DestinationPort", "id.resp_p", "destination.port")
    try:
        port = int(port) if port is not None else None
    except (TypeError, ValueError):
        port = None
    return Flow(
        ts=ts,
        src=str(src),
        dst_ip=str(dst_ip or ""),
        dst_host=str(dst_host or "").lower().rstrip("."),
        dst_port=port,
        bytes_in=int(_num(_first(obj, "bytes_in", "rcvd_bytes", "bytes_received", "resp_bytes", "destination.bytes"))),
        bytes_out=int(_num(_first(obj, "bytes_out", "sent_bytes", "bytes_sent", "orig_bytes", "source.bytes"))),
        duration=_num(_first(obj, "duration", "duration_s", "elapsed")),
        zone=str(_first(obj, "src_network_zone", "src_zone", "zone") or "").lower(),
        image=str(_first(obj, "image", "Image", "process_name") or ""),
        line_no=line_no,
    )


def read_log(path: str, fmt: str):
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    if fmt == "auto":
        head = next((ln for ln in lines if ln.strip()), "")
        fmt = "zeek" if head.startswith("#") else "jsonl"
    flows, procs, skipped = [], [], 0
    if fmt == "zeek":
        fields_ = None
        for i, ln in enumerate(lines, 1):
            if not ln.strip():
                continue
            if ln.startswith("#"):
                if ln.startswith("#fields"):
                    fields_ = ln.split("\t")[1:]
                continue
            if not fields_:
                skipped += 1
                continue
            vals = ln.split("\t")
            item = _flow_from_dict(dict(zip(fields_, vals)), i)
            if isinstance(item, Flow):
                flows.append(item)
            else:
                skipped += 1
    else:
        for i, ln in enumerate(lines, 1):
            if not ln.strip():
                continue
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                skipped += 1
                continue
            if not isinstance(obj, dict):
                skipped += 1
                continue
            item = _flow_from_dict(obj, i)
            if isinstance(item, Flow):
                flows.append(item)
            elif isinstance(item, ProcEvent):
                procs.append(item)
            else:
                skipped += 1
    return flows, procs, skipped, fmt, len(lines)


def load_indicators(path: Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------
# 判定
# ---------------------------------------------------------------------------

def _ip(s: str):
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a


def _in_nets(addr, nets) -> bool:
    return addr is not None and any(addr.version == n.version and addr in n for n in nets)


def _host_allowed(host: str, suffixes: list[str]) -> bool:
    host = host.lower()
    for s in suffixes:
        s = s.lower().lstrip(".")
        if host == s or host.endswith("." + s):
            return True
    return False


def in_scope(fl: Flow, ind: dict, args, allow_dest, allow_src) -> bool:
    if fl.zone and not args.any_zone and fl.zone not in ind["server_zones"]:
        return False
    if _in_nets(_ip(fl.src), allow_src):
        return False
    dip = _ip(fl.dst_ip) if fl.dst_ip else None
    if dip is not None and not args.include_private and _in_nets(dip, PRIVATE_NETS):
        return False
    if _in_nets(dip, allow_dest):
        return False
    if fl.dst_host and _host_allowed(fl.dst_host, args.allow_dest_host):
        return False
    if fl.image and any(fl.image.endswith(s) for s in args.allow_process):
        return False
    return True


def _dest_key(fl: Flow) -> str:
    return fl.dst_ip or fl.dst_host


def _is_large(fl: Flow, th: dict, key: str = "stage_min_bytes_in") -> bool:
    return (fl.bytes_in >= th[key]
            and fl.bytes_in >= th["stage_min_in_out_ratio"] * max(fl.bytes_out, 1))


def _backoff(series: list[Flow], th: dict):
    """小さな通信の間隔が、ほぼ一定の幅ずつ伸びていく並びがあれば説明の文字列、なければ None。

    Meterpreter の HTTP(S) 版は、問い合わせて何も無いと、次の問い合わせまでの待ちを
    100ミリ秒 × 空振りの回数 だけ伸ばす(上限10秒)。だから隣り合う間隔の差(伸びる幅)がほぼ
    一定の区間が続く。幅の許容は max(幅 × backoff_step_tolerance, backoff_min_abs_tolerance_seconds)。
    """
    small = [f for f in series if f.bytes_in <= th["small_flow_max_bytes_in"]]
    ts = sorted(f.ts for f in small)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    diffs = [b - a for a, b in zip(gaps, gaps[1:])]
    lo, hi = th["backoff_min_step_seconds"], th["backoff_max_step_seconds"]
    best = None
    i = 0
    while i < len(diffs):
        if not (lo <= diffs[i] <= hi):
            i += 1
            continue
        run = [diffs[i]]
        j = i + 1
        while j < len(diffs):
            step = statistics.median(run)
            tol = max(step * th["backoff_step_tolerance"], th["backoff_min_abs_tolerance_seconds"])
            if abs(diffs[j] - step) <= tol:
                run.append(diffs[j])
                j += 1
            else:
                break
        if best is None or len(run) > best[0]:
            best = (len(run), statistics.median(run), gaps[i], gaps[j])
        i = j if j > i + 1 else i + 1
    if best is None or best[0] < th["backoff_min_steps"]:
        return None
    n, step, g0, g1 = best
    if g1 - g0 < th["backoff_min_total_growth_seconds"]:
        return None  # ほぼ一定の間隔のゆらぎ(伸びる幅が小さい)は数えない
    return ("%d gaps growing ~%dms each (%.2fs -> %.2fs)" % (n + 1, round(step * 1000), g0, g1))


def _beacon(series: list[Flow], th: dict):
    """小さな通信の時刻が、ほぼ一定の間隔で並ぶかを見る。並べば説明の文字列、そうでなければ None。"""
    small = [f for f in series if f.bytes_in <= th["small_flow_max_bytes_in"]]
    if len(small) < th["beacon_min_flows"]:
        return None
    ts = sorted(f.ts for f in small)
    gaps = [b - a for a, b in zip(ts, ts[1:]) if b > a]
    if len(gaps) < th["beacon_min_flows"] - 1:
        return None
    med = statistics.median(gaps)
    if not (th["beacon_min_interval_seconds"] <= med <= th["beacon_max_interval_seconds"]):
        return None
    # 止まって再開した区間などの外れた間隔を除いてから、ばらつきを見る
    regular = [g for g in gaps if med / 3 <= g <= med * 3]
    if len(regular) / len(gaps) < th["beacon_min_regular_fraction"]:
        return None
    if len(regular) + 1 < th["beacon_min_flows"]:
        return None
    mean = statistics.fmean(regular)
    cv = statistics.pstdev(regular) / mean if mean > 0 else 99.0
    span = ts[-1] - ts[0]
    if cv > th["beacon_max_cv"] or span < th["beacon_min_span_seconds"]:
        return None
    med_in = int(statistics.median(f.bytes_in for f in small))
    return ("%d flows, every ~%.0fs (CV %.2f), span %dm, median in %dB"
            % (len(small), mean, cv, span // 60, med_in))


def find(flows, procs, ind: dict, args):
    th = dict(ind["thresholds"])
    if args.window_seconds is not None:
        th["two_step_window_seconds"] = args.window_seconds
    if args.min_stage_bytes is not None:
        th["stage_min_bytes_in"] = args.min_stage_bytes
    if args.min_beacons is not None:
        th["beacon_min_flows"] = args.min_beacons
    if args.max_cv is not None:
        th["beacon_max_cv"] = args.max_cv
    common = set(ind["common_egress_ports"])
    default_ports = {p["port"]: p for p in ind["default_handler_ports"]}
    cradles = [(c["id"], re.compile(c["pattern"], re.I)) for c in ind["stager_cradles"]]
    try:
        allow_dest = [ipaddress.ip_network(x, strict=False) for x in args.allow_dest]
        allow_src = [ipaddress.ip_network(x, strict=False) for x in args.allow_src]
    except ValueError as e:
        raise SystemExit("許可リストの値が IP/CIDR として読めません: %s" % e)

    scoped = [f for f in flows if in_scope(f, ind, args, allow_dest, allow_src)]
    pairs: dict[tuple[str, str], list[Flow]] = {}
    for f in sorted(scoped, key=lambda x: x.ts):
        pairs.setdefault((f.src, _dest_key(f)), []).append(f)

    findings: list[Finding] = []
    used_pairs = set()
    for (src, dest), series in pairs.items():
        stage = {}
        for i, f in enumerate(series):
            if not _is_large(f, th):
                if (_is_large(f, th, "stage_small_min_bytes_in")
                        and f.duration >= th["inline_min_duration_seconds"]):
                    stage.setdefault("stage_inline_small", (
                        f, "1 flow in=%dB out=%dB stayed open %ds (script-sized stage)"
                        % (f.bytes_in, f.bytes_out, f.duration)))
                continue
            if f.duration >= th["inline_min_duration_seconds"]:
                stage.setdefault("stage_inline", (
                    f, "1 flow in=%dB out=%dB stayed open %ds" % (f.bytes_in, f.bytes_out, f.duration)))
            prev = [p for p in series[:i]
                    if p.bytes_in <= th["small_flow_max_bytes_in"]
                    and 0 <= f.ts - p.ts <= th["two_step_window_seconds"]]
            if prev:
                stage.setdefault("stage_two_step", (
                    f, "small first contact (in=%dB) then in=%dB %ds later"
                    % (prev[-1].bytes_in, f.bytes_in, f.ts - prev[-1].ts)))
        beacon = _beacon(series, th)
        backoff = _backoff(series, th)
        polling = bool(beacon or backoff)
        if polling and not stage:
            sm = [f for f in series if _is_large(f, th, "stage_small_min_bytes_in")]
            if sm:
                stage["stage_small"] = (sm[0], "in=%dB out=%dB from the address that is also polled"
                                        % (sm[0].bytes_in, sm[0].bytes_out))
        port = series[-1].dst_port
        subs = {}
        if beacon:
            subs["beacon"] = beacon
        if backoff:
            subs["beacon_backoff"] = backoff
        for name, (f, desc) in stage.items():
            if f.dst_port in common and not polling and not args.include_common_ports:
                continue  # よく使うポートでは、ステージだけでは出さない(更新・パッケージ取得の形)
            subs[name] = desc
            port = f.dst_port
        if not subs:
            continue
        fd = Finding(src=src, dest=dest, port=port, subs=subs,
                     first_ts=series[0].ts, last_ts=series[-1].ts)
        ports = {f.dst_port for f in series}
        for p in sorted(x for x in ports if x in default_ports):
            fd.boosters.append("default port %d" % p)
        lo = fd.first_ts - th["booster_lookback_seconds"]
        for pe in procs:
            if pe.ts is not None and not (lo <= pe.ts <= fd.last_ts):
                continue
            if pe.host and _ip(pe.host) is not None and pe.host != src:
                continue
            names = {dest} | {f.dst_host for f in series if f.dst_host} | {f.dst_ip for f in series if f.dst_ip}
            if not any(n and n.lower() in pe.command_line.lower() for n in names):
                continue
            for cid, rx in cradles:
                if rx.search(pe.command_line):
                    fd.boosters.append("stager fetch (%s, line %d)" % (cid, pe.line_no))
                    break
        has_stage = any(k.startswith("stage_") for k in subs)
        if (has_stage and polling) or fd.boosters:
            fd.level = "high"
        findings.append(fd)
        used_pairs.add((src, dest))

    # ブースターだけの参考表示(ヒットに数えない)
    info = []
    for (src, dest), series in pairs.items():
        if (src, dest) in used_pairs:
            continue
        hit = sorted({f.dst_port for f in series if f.dst_port in default_ports})
        if hit:
            info.append("%s -> %s:%s (default port, %d flows, no staging/beacon shape)"
                        % (src, dest, hit[0], len(series)))
    claimed = {b.split("line ")[-1].rstrip(")") for fd in findings for b in fd.boosters if "line " in b}
    for pe in procs:
        if str(pe.line_no) in claimed:
            continue
        for cid, rx in cradles:
            if rx.search(pe.command_line):
                info.append("%s stager-like download command (%s, line %d), no matching staging/beacon flows"
                            % (pe.host or "?", cid, pe.line_no))
                break
    return findings, info


# ---------------------------------------------------------------------------
# 出力
# ---------------------------------------------------------------------------

def _fmt_ts(ts) -> str:
    if ts is None:
        return "?"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--log-path", required=True, help="外向き通信のログ(JSON Lines か Zeek conn.log)")
    p.add_argument("--format", dest="fmt", choices=["auto", "jsonl", "zeek"], default="auto")
    p.add_argument("--indicators", default=str(DEFAULT_INDICATORS),
                   help="既定値とブースターの一覧(既定: security-scan/meterpreter-c2-indicators.json)")
    p.add_argument("--window-seconds", type=float, default=None, help="小さな通信→大きな受信の時間窓(既定300)")
    p.add_argument("--min-stage-bytes", type=int, default=None, help="ステージとみなす受信量(既定204800)")
    p.add_argument("--min-beacons", type=int, default=None, help="定期通信とみなす最少回数(既定8)")
    p.add_argument("--max-cv", type=float, default=None, help="間隔のばらつき(変動係数)の上限(既定0.25)")
    p.add_argument("--allow-dest", action="append", default=[], help="除外する宛先 IP/CIDR(何度でも)")
    p.add_argument("--allow-dest-host", action="append", default=[], help="除外する宛先ホスト名(末尾一致、何度でも)")
    p.add_argument("--allow-src", action="append", default=[], help="除外する送信元 IP/CIDR(何度でも)")
    p.add_argument("--allow-process", action="append", default=[], help="除外するプロセスイメージ(末尾一致、何度でも)")
    p.add_argument("--include-private", action="store_true", help="プライベート宛先も含める")
    p.add_argument("--include-common-ports", action="store_true", help="80/443 等でもステージだけで出す")
    p.add_argument("--any-zone", action="store_true", help="src_network_zone がサーバ系以外の行も含める")
    args = p.parse_args()

    try:
        ind = load_indicators(Path(args.indicators))
    except (OSError, ValueError, KeyError) as e:
        print("一覧を読めません: %s" % e, file=sys.stderr)
        return 2
    try:
        flows, procs, skipped, fmt, n_lines = read_log(args.log_path, args.fmt)
    except OSError as e:
        print("ログを読めません: %s" % e, file=sys.stderr)
        return 2
    if not flows and not procs:
        print("読めるフローがありません(%s、%d行、読み飛ばし%d行)" % (args.log_path, n_lines, skipped), file=sys.stderr)
        return 2

    findings, info = find(flows, procs, ind, args)
    print("R52 meterpreter_c2_check: %s (%s, %d lines, %d flows, %d process events, skipped %d)"
          % (args.log_path, fmt, n_lines, len(flows), len(procs), skipped))
    order = {"high": 0, "medium": 1}
    for fd in sorted(findings, key=lambda x: (order[x.level], x.src, x.dest)):
        print("[R52] %s %s -> %s:%s (%s%s)" % (
            fd.level, fd.src, fd.dest, fd.port if fd.port is not None else "?",
            "; ".join(sorted(fd.subs)), "; " + "; ".join(fd.boosters) if fd.boosters else ""))
        print("    %s .. %s" % (_fmt_ts(fd.first_ts), _fmt_ts(fd.last_ts)))
        for name in sorted(fd.subs):
            print("    %s: %s" % (name, fd.subs[name]))
    for line in info:
        print("[R52-booster-only] info %s" % line)
    if not findings:
        print("該当なし(R52 の形はありません)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
