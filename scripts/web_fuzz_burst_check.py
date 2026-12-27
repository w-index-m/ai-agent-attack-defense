#!/usr/bin/env python3
"""web_fuzz_burst_check: Webサーバーのアクセスログ(またはWAFのログ)を読み、R51(Web脆弱性スキャナの
ファジング・バースト)相当のパターンを確認する(確認専用、読み取りのみ)。

何を見るか:
  Wapiti・sqlmap・Nikto・Nuclei のような Web 脆弱性スキャナは、1つの送信元から短い時間に、
  たくさんのパラメータやエンドポイントへ、インジェクションを試す値(SQLi・XSS・パストラバーサル・
  OS コマンド・インジェクションの「印」)を次々に送る。1件ずつなら、検索欄に変な文字を入れた
  利用者と見分けがつかないが、「1分に20件以上」「5か所以上のパラメータに散らばる(または SQLi の
  3種類以上の型がそろう)」が重なると、人の操作ではなくスキャナの形になる。

  - ペイロードの印は security-scan/web-fuzz-payload-markers.json に1か所で持つ(唯一の定義)。
    SQLi は UNION 型・真偽値型・時間差型をサブシグネチャとして分けて数える。
  - スキャナ既定の User-Agent(sqlmap/・Nikto など)は「確度ブースター」。同じ送信元・同じ時間窓で
    見えたら判定を high に上げるだけで、UA だけでは発火させない(UA は簡単に変えられ、
    既定でブラウザ風の UA を送るスキャナもあるため)。UA だけが見えた送信元は参考表示(info)にする。
  - 認可したスキャナ・監視の送信元は --allow-src(IP か CIDR、何度でも)で除外する(R3 と同じ考え方)。

他のルールとの関係(重ならないように):
  - R3(web_recon_burst_check.py)は管理画面系パスへの 401/403/404 の多さを見る。R51 は応答コードに
    よらず、パラメータに入った「値」を見る。Nikto のように両方出すスキャナもあり、そのときは両方が
    当たる(R6 で束ねる)。
  - R13/R19/R29/R45–R50 などは特定の既知の悪用の形を1件で見る。R51 は特定の CVE によらない
    汎用のファジングで、1件では発火しない。
  - R7 はスキャナの「起動」(攻撃側ホストのプロセス)を見る。R51 は狙われる側の Web ログで見る。

対応するログ形式:
  - Apache/Nginx の combined 形式(リクエスト行のクエリと User-Agent を使う)。
  - JSON Lines。src_ip/client_ip、path/uri_path/cs-uri-stem/url、query/cs-uri-query、
    user_agent/cs-user-agent、ts/timestamp(epoch 秒か ISO 8601)、WAF が記録していれば
    request_body(application/x-www-form-urlencoded の POST 本文)を読む。

判定のしかた(Sigma の r51_web_scanner_fuzzing_burst.yml と同じ考え方):
  1. クエリ(と本文)を生の & で分け、各パラメータの値を最大2回 URL デコードしてから印を当てる
     (先に全体をデコードすると、値の中の %26 が区切りと混ざるため)。パスも同様にデコードして
     パストラバーサルの印だけを当てる。
  2. 印のあるリクエストを送信元ごとに時刻順に並べ、既定60秒のスライド窓で、
     件数 >= --min-requests(既定20)かつ
     (異なる「パス+パラメータ名」>= --min-targets(既定5) または サブシグネチャの種類 >= --min-subsignatures(既定3))
     を満たす窓があれば R51 とする。
  3. 同じ窓の中で、スキャナ既定の UA が1件でも見えたら high、なければ medium。

安全のための制限:
  - **ログファイルを読むだけ**。ネットワーク通信は一切しない。ログの改変もしない。

終了コード: 0=該当なし、1=R51 あり、2=読み取り失敗。

使用例:
  python3 scripts/web_fuzz_burst_check.py --log-path access.log
  python3 scripts/web_fuzz_burst_check.py --log-path waf.jsonl --allow-src 192.0.2.10 --allow-src 10.20.0.0/16
  python3 scripts/web_fuzz_burst_check.py --log-path access.log --min-requests 10 --window-seconds 300
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, unquote_plus

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MARKERS = ROOT / "security-scan" / "web-fuzz-payload-markers.json"

# パスに当てるのは、パストラバーサルの印だけ(SQLi 等はパラメータの値で見る)
PATH_SUBSIGNATURES = ("traversal",)


@dataclass
class Event:
    line_no: int
    src: str
    method: str
    path: str
    query: str
    ua: str
    ts: float | None
    status: int | None
    body: str = ""


@dataclass
class Marked:
    ev: Event
    subsigs: set[str]
    targets: set[str]


@dataclass
class Finding:
    level: str
    src: str
    count: int
    targets: list[str]
    subsig_counts: Counter
    ua_hits: list[str]
    statuses: Counter
    first_line: int
    last_line: int
    window_start: float | None
    window_end: float | None


# --------------------------------------------------------------------------
# 読み込み
# --------------------------------------------------------------------------

_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)(?:\s+\S+)?"\s+(?P<status>\d{3}|-)\s+\S+'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def _parse_ts(raw) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    s = str(raw).strip()
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return float(s)
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _split_target(target: str) -> tuple[str, str]:
    m = re.match(r"^[a-z][a-z0-9+.-]*://[^/]+(/.*)?$", target, re.I)
    if m:
        target = m.group(1) or "/"
    if "?" in target:
        p, q = target.split("?", 1)
        return p, q
    return target, ""


def parse_combined(line: str, line_no: int) -> Event | None:
    m = _COMBINED_RE.match(line)
    if not m:
        return None
    path, query = _split_target(m.group("target"))
    st = m.group("status")
    return Event(line_no, m.group("ip"), m.group("method").upper(), path, query,
                 m.group("ua") or "", _parse_ts(m.group("ts")), int(st) if st.isdigit() else None)


def _first(obj: dict, keys: tuple[str, ...]):
    for k in keys:
        v = obj.get(k)
        if v not in (None, ""):
            return v
    return None


def parse_jsonl(line: str, line_no: int) -> Event | None:
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    src = _first(obj, ("src_ip", "client_ip", "client", "c-ip"))
    raw_path = _first(obj, ("path", "uri_path", "cs-uri-stem", "url", "uri"))
    if not isinstance(src, str) or not isinstance(raw_path, str):
        return None
    path, query = _split_target(raw_path)
    q2 = _first(obj, ("query", "cs-uri-query", "query_string"))
    if isinstance(q2, str) and q2 and not query:
        query = q2.lstrip("?")
    status = _first(obj, ("status", "status_code", "sc-status"))
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    method = _first(obj, ("method", "http_method", "cs-method")) or "GET"
    ua = _first(obj, ("user_agent", "cs-user-agent", "ua", "http_user_agent")) or ""
    body = _first(obj, ("request_body", "body")) or ""
    return Event(line_no, src, str(method).upper(), path, query, str(ua),
                 _parse_ts(_first(obj, ("ts", "timestamp", "time", "@timestamp"))), status, str(body))


def read_events(log_path: str, fmt: str) -> tuple[list[Event], int, str]:
    with open(log_path, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    if fmt == "auto":
        first = next((l for l in lines if l.strip()), "")
        fmt = "jsonl" if first.lstrip().startswith("{") else "combined"
    parser = parse_jsonl if fmt == "jsonl" else parse_combined
    events = [e for i, l in enumerate(lines, 1) if (e := parser(l, i))]
    return events, len(lines), fmt


# --------------------------------------------------------------------------
# 印の判定
# --------------------------------------------------------------------------

def load_markers(path: Path) -> dict:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    doc["_compiled"] = [
        (s["id"], [re.compile(p, re.I) for p in s["patterns"]]) for s in doc["subsignatures"]
    ]
    return doc


def _decode(value: str, plus: bool) -> str:
    """最大2回デコードする(スキャナは二重エンコードも試すため)。"""
    once = unquote_plus(value) if plus else unquote(value)
    twice = unquote(once)
    return twice


def _params(raw: str) -> list[tuple[str, str]]:
    out = []
    for part in raw.split("&"):
        if not part:
            continue
        name, _, value = part.partition("=")
        out.append((_decode(name, True)[:64], _decode(value, True)))
    return out


def classify(ev: Event, compiled: list) -> Marked | None:
    subsigs: set[str] = set()
    targets: set[str] = set()
    decoded_path = _decode(ev.path, False)
    for sid, pats in compiled:
        if sid in PATH_SUBSIGNATURES and any(p.search(decoded_path) for p in pats):
            subsigs.add(sid)
            targets.add("%s %s(path)" % (ev.method, ev.path.split("?")[0][:80]))
    sources = [("q", ev.query)]
    if ev.body and "=" in ev.body and not ev.body.lstrip().startswith(("{", "<")):
        sources.append(("body", ev.body))
    for where, raw in sources:
        for name, value in _params(raw):
            hit = False
            for sid, pats in compiled:
                if any(p.search(value) for p in pats):
                    subsigs.add(sid)
                    hit = True
            if hit:
                targets.add("%s?%s%s" % (ev.path[:80], name, "(body)" if where == "body" else ""))
    if ev.body and ev.body.lstrip().startswith(("{", "<")):
        # JSON/XML の本文はパラメータに分けず、全体に当てる(的は「パス(本文)」とする)
        for sid, pats in compiled:
            if any(p.search(ev.body) for p in pats):
                subsigs.add(sid)
                targets.add("%s(body)" % ev.path[:80])
    if not subsigs:
        return None
    return Marked(ev, subsigs, targets)


def _ua_hit(ua: str, needles: list[str]) -> str | None:
    low = ua.lower()
    for n in needles:
        if n in low:
            return n
    return None


def _ip_allowed(ip: str, allow: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in allow)


# --------------------------------------------------------------------------
# 集計(送信元ごとのスライド窓)
# --------------------------------------------------------------------------

def find_bursts(events: list[Event], markers: dict, window: float, min_requests: int,
                min_targets: int, min_subsigs: int, allow: list) -> tuple[list[Finding], dict[str, set[str]]]:
    compiled = markers["_compiled"]
    ua_needles = [u.lower() for u in markers["scanner_user_agents"]]
    by_src: dict[str, list[Marked]] = {}
    ua_by_src: dict[str, list[tuple[float | None, str]]] = {}
    for ev in events:
        if _ip_allowed(ev.src, allow):
            continue
        u = _ua_hit(ev.ua, ua_needles)
        if u:
            ua_by_src.setdefault(ev.src, []).append((ev.ts, u))
        m = classify(ev, compiled)
        if m:
            by_src.setdefault(ev.src, []).append(m)

    findings: list[Finding] = []
    fired: set[str] = set()
    for src, marked in by_src.items():
        # 時刻の無い行は、すべて同じ時刻(0)として扱う(1つの窓にまとまる)
        marked.sort(key=lambda m: (m.ev.ts or 0.0, m.ev.line_no))
        best = None
        left = 0
        for right in range(len(marked)):
            t_right = marked[right].ev.ts or 0.0
            while (t_right - (marked[left].ev.ts or 0.0)) > window:
                left += 1
            group = marked[left:right + 1]
            if len(group) < min_requests:
                continue
            targets = set().union(*(m.targets for m in group))
            subsigs = Counter(s for m in group for s in m.subsigs)
            if len(targets) >= min_targets or len(subsigs) >= min_subsigs:
                score = (len(group), len(targets), len(subsigs))
                if best is None or score > best[0]:
                    best = (score, group, targets, subsigs)
        if not best:
            continue
        _, group, targets, subsigs = best
        t0, t1 = group[0].ev.ts, group[-1].ev.ts
        ua_hits = sorted({u for (ts, u) in ua_by_src.get(src, [])
                          if ts is None or t0 is None or (t0 - window) <= ts <= (t1 or 0) + window})
        findings.append(Finding(
            level="high" if ua_hits else "medium", src=src, count=len(group),
            targets=sorted(targets), subsig_counts=subsigs, ua_hits=ua_hits,
            statuses=Counter((m.ev.status // 100) if m.ev.status else 0 for m in group),
            first_line=group[0].ev.line_no, last_line=group[-1].ev.line_no,
            window_start=t0, window_end=t1,
        ))
        fired.add(src)
    ua_only = {src: {u for _, u in v} for src, v in ua_by_src.items() if src not in fired}
    findings.sort(key=lambda f: (f.level != "high", -f.count))
    return findings, ua_only


# --------------------------------------------------------------------------
# 表示
# --------------------------------------------------------------------------

def _fmt_ts(ts: float | None) -> str:
    if ts is None or ts == 0:
        return "時刻なし"
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def print_report(findings, ua_only, markers, log_path, fmt, n_lines, n_events, args) -> None:
    labels = {s["id"]: s["ja"] for s in markers["subsignatures"]}
    print("対象ログ: %s (形式: %s、%d行、読めたリクエスト %d件)" % (log_path, fmt, n_lines, n_events))
    print("条件: %d秒の窓に、印のあるリクエスト %d件以上 かつ(異なるパス+パラメータ %d か所以上 "
          "または 印の種類 %d 種類以上)" % (args.window_seconds, args.min_requests, args.min_targets,
                                         args.min_subsignatures))
    if args.allow_src:
        print("除外した送信元(--allow-src): %s" % ", ".join(args.allow_src))
    print("-" * 60)
    if not findings:
        print("R51(Web 脆弱性スキャナのファジング・バースト)相当のパターンは見つかりませんでした。")
    for f in findings:
        why = "スキャナ既定の User-Agent も見えたため high" if f.level == "high" else \
              "User-Agent はスキャナ既定のものではない(偽装か、ブラウザ風の既定値)"
        print("[R51] %s %s: 印のあるリクエスト %d件 / 的 %dか所 / 印の種類 %d (%s 〜 %s、行 %d〜%d)" % (
            f.level, f.src, f.count, len(f.targets), len(f.subsig_counts),
            _fmt_ts(f.window_start), _fmt_ts(f.window_end), f.first_line, f.last_line))
        print("  理由: %s" % why)
        if f.ua_hits:
            print("  scanner UA: %s" % ", ".join(f.ua_hits))
        print("  印の内訳: %s" % ", ".join("%s=%d" % (k, v) for k, v in sorted(f.subsig_counts.items())))
        for k in sorted(f.subsig_counts):
            print("    - %s: %s" % (k, labels.get(k, k)))
        shown = f.targets[:8]
        print("  的(パス?パラメータ): %s%s" % (", ".join(shown), " ほか %d か所" % (len(f.targets) - 8)
                                           if len(f.targets) > 8 else ""))
        st = ", ".join("%dxx=%d" % (k, v) if k else "不明=%d" % v for k, v in sorted(f.statuses.items()))
        print("  応答: %s(5xx が多い=アプリがエラーを返している。2xx でも、成功したとは限らない)" % st)
    for src, uas in sorted(ua_only.items()):
        print("[R51-ua-only] info %s: スキャナ既定の User-Agent(%s)は見えたが、ファジングのバーストは無い"
              "(UA だけでは発火させない。R3・R7 など他の当たりと合わせて見る)" % (src, ", ".join(sorted(uas))))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--log-path", required=True, help="Webサーバー/WAFのアクセスログ")
    p.add_argument("--format", dest="fmt", choices=["auto", "combined", "jsonl"], default="auto")
    p.add_argument("--markers", default=str(DEFAULT_MARKERS), help="印の一覧(既定: security-scan/web-fuzz-payload-markers.json)")
    p.add_argument("--window-seconds", type=float, default=None, help="時間窓(秒、既定60)")
    p.add_argument("--min-requests", type=int, default=None, help="窓あたりの印のあるリクエスト数(既定20)")
    p.add_argument("--min-targets", type=int, default=None, help="異なるパス+パラメータの数(既定5)")
    p.add_argument("--min-subsignatures", type=int, default=None, help="印の種類の数(既定3。1つのパラメータを深く試す形用)")
    p.add_argument("--allow-src", action="append", default=[],
                   help="認可したスキャナ・監視の送信元(IP か CIDR。何度でも指定できる)")
    args = p.parse_args()

    try:
        markers = load_markers(Path(args.markers))
    except (OSError, ValueError, KeyError, re.error) as exc:
        print("印の一覧を読めませんでした: %s" % exc, file=sys.stderr)
        return 2
    d = markers.get("defaults", {})
    args.window_seconds = args.window_seconds if args.window_seconds is not None else d.get("window_seconds", 60)
    args.min_requests = args.min_requests if args.min_requests is not None else d.get("min_requests", 20)
    args.min_targets = args.min_targets if args.min_targets is not None else d.get("min_targets", 5)
    args.min_subsignatures = args.min_subsignatures if args.min_subsignatures is not None else d.get("min_subsignatures", 3)

    allow = []
    for a in args.allow_src:
        try:
            allow.append(ipaddress.ip_network(a, strict=False))
        except ValueError:
            print("--allow-src の値が IP/CIDR ではありません: %s" % a, file=sys.stderr)
            return 2

    try:
        events, n_lines, fmt = read_events(args.log_path, args.fmt)
    except OSError as exc:
        print("%s の読み取りに失敗しました: %s" % (args.log_path, exc), file=sys.stderr)
        return 2

    findings, ua_only = find_bursts(events, markers, args.window_seconds, args.min_requests,
                                    args.min_targets, args.min_subsignatures, allow)
    print_report(findings, ua_only, markers, args.log_path, fmt, n_lines, len(events), args)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
