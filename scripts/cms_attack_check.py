#!/usr/bin/env python3
"""cms_attack_check: Webサーバーのアクセスログ(とWAF/プロキシのログ)を読み、WordPress を中心とした
CMS の定番の攻撃パターン R42–R50 を確認する(確認専用、読み取りのみ)。

  R42 xmlrpc.php のログイン総当たり(system.multicall で1回の要求に多数の試行を詰める増幅を含む)
  R43 pingback の悪用。2つの立場がある:
        - 被害側(victim): 多数の WordPress サイトから、User-Agent に
          "verifying pingback from" を含む要求が短時間に届く(pingback 反射型の L7 DDoS)
        - 踏み台側(reflector): 自分の WordPress が、その User-Agent の外向き要求を短時間に多数出す
  R44 ユーザー列挙(/?author=N を番号を変えて叩く、/wp-json/wp/v2/users の連続取得)
  R45–R50 CMS の既知の悪用エンドポイント(security-scan/cms-known-exploit-endpoints.json の一覧)
      R45 WordPress のプラグイン・テーマ(File Manager・Duplicator・Bricks)
      R46 Drupal(Drupalgeddon2・Drupalgeddon3・REST の CVE-2019-6340・インストーラ)
      R47 Joomla(CVE-2023-23752・CVE-2015-8562)
      R48 Magento / Adobe Commerce(CosmicSting CVE-2024-34102 とその後の CMS ブロック書き換え)
      R49 Movable Type の XML-RPC API(mt-xmlrpc.cgi。CVE-2021-20837・CVE-2022-38078)
      R50 Movable Type のインストールウィザード(mt-wizard.cgi。CVE-2026-125615、KEV 2026-12-23)
  R49-scan  同じ送信元が、Movable Type の mt-xmlrpc.cgi を、
      いくつもの違うディレクトリ(/mt/・/cgi-bin/mt/・/blog/mt/ …)で探す(設置場所の当て推量。SANS ISC の観測と同じ形)

既存との関係:
  - R3(web_recon_burst_check.py)は /wp-login.php・/wp-admin/ への 401/403/404 の多さを見る。
    xmlrpc.php は 200 を返しながら総当たりされるので R3 には出ない(R42 で補う)。
  - R13 は REST のバッチ(/wp-json/batch/v1、wp2shell)。R45 はそれ以外の、プラグインや他の CMS。
  - R49-scan の 404 は R3 の「404 の多さ」にも数えられる。R3 は件数だけを見て、Movable Type の
    CGI を探していることまでは言わない。
  - R45–R50 は R18/R19 と同じ「URLへの単純な文字列一致」だが、一覧を JSON に1か所で持つ。
    本文(WAF)や User-Agent にしか印が出ないもの(CVE-2019-6340・CosmicSting・CVE-2015-8562)も同じ一覧で扱う。

対応するログ形式:
  - Apache/Nginx の combined log 形式(User-Agent まで読む)。リクエスト先はクエリ文字列込み。
    例: 203.0.113.5 - - [27/Dec/2026:10:00:01 +0000] "POST /xmlrpc.php HTTP/1.1" 200 412 "-" "Mozilla/5.0"
  - JSON Lines。認識するキー:
      送信元 src_ip / client_ip / client、メソッド method / http_method / cs-method、
      パス path / uri_path / cs-uri-stem / url(url はクエリ込みでもよい)、クエリ query / cs-uri-query、
      応答 status / status_code / sc-status、User-Agent user_agent / cs-user-agent / ua、
      時刻 ts / timestamp / time(epoch 秒 または ISO 8601)、
      任意: request_body / body(WAF が本文を記録している場合)、x_forwarded_for / xff、
      direction("outbound" なら自分のサーバーからの外向き要求=プロキシ/egress ログ)、dest_host / dest_ip

安全のための制限:
  - **ログファイルを読むだけ**。ネットワーク通信は一切しない。ログの改変もしない。

終了コード: 0=該当なし、1=--min-level 以上の該当あり、2=読み取り失敗

使用例:
  python3 scripts/cms_attack_check.py --log-path access.log
  python3 scripts/cms_attack_check.py --log-path waf.jsonl --min-level high --allow-src 192.0.2.10
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENDPOINTS = ROOT / "security-scan" / "cms-known-exploit-endpoints.json"

LEVELS = {"low": 1, "medium": 2, "high": 3}

# r43_wordpress_pingback_reflection.yml の cs-user-agent|contains と同じ。
# WordPress 3.9 以降の pingback 検証要求の User-Agent(WordPress core changeset 27878):
#   "WordPress/<ver>; <site url>; verifying pingback from <remote ip>"
PINGBACK_UA_MARKER = "verifying pingback from"

# r42_wordpress_xmlrpc_bruteforce.yml の本文側 selection と同じ。
XMLRPC_MULTICALL_MARKER = "system.multicall"
XMLRPC_AUTH_METHODS = ("wp.getusersblogs", "wp.getprofile", "wp.getoptions", "metaweblog.getusersblogs")
XMLRPC_PINGBACK_METHOD = "pingback.ping"

# r44_wordpress_user_enumeration.yml と同じ。
AUTHOR_QUERY_RE = re.compile(r"(?:^|[?&])author=(\d+)(?:&|$)", re.I)
USERS_API_MARKERS = ("/wp-json/wp/v2/users", "rest_route=/wp/v2/users")
USERS_API_ID_RE = re.compile(r"/wp/v2/users/(\d+)", re.I)
# ブロックエディタ(ログイン済み)が出す要求には _locale=user が付く。数えない。
EDITOR_MARKER = "_locale=user"

# R49-scan。Movable Type は設置ディレクトリがサイトごとに違うため、
# 攻撃側は同じ CGI をいくつものディレクトリで試す(r49 の Sigma の相関ルールと同じ考え方)。
# mt-wizard.cgi(R50)は1件ごとに medium 以上で数えるので、ここでは扱わない。
MT_SCAN_CGIS = (("R49-scan", "/mt-xmlrpc.cgi"),)


@dataclass
class Event:
    line_no: int
    src: str
    method: str
    target: str  # パス + ?クエリ
    status: int | None
    ua: str
    ts: float | None
    body: str = ""
    xff: str = ""
    outbound: bool = False
    dest: str = ""

    @property
    def path(self) -> str:
        return self.target.split("?", 1)[0]

    @property
    def query(self) -> str:
        return self.target.split("?", 1)[1] if "?" in self.target else ""


@dataclass
class Hit:
    rule: str
    level: str
    src: str
    summary: str
    lines: list[int] = field(default_factory=list)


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


def parse_combined(line: str, line_no: int) -> Event | None:
    m = _COMBINED_RE.match(line)
    if not m:
        return None
    st = m.group("status")
    return Event(
        line_no=line_no,
        src=m.group("ip"),
        method=m.group("method").upper(),
        target=m.group("target"),
        status=int(st) if st.isdigit() else None,
        ua=m.group("ua") or "",
        ts=_parse_ts(m.group("ts")),
    )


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
    path = _first(obj, ("path", "uri_path", "cs-uri-stem", "url", "uri"))
    if not isinstance(src, str) or not isinstance(path, str):
        return None
    query = _first(obj, ("query", "cs-uri-query", "query_string"))
    target = path
    if isinstance(query, str) and query and "?" not in path:
        target = path + "?" + query.lstrip("?")
    # url がスキーム付き(https://host/path?q)なら、パス以降だけにする
    m = re.match(r"^[a-z][a-z0-9+.-]*://[^/]+(/.*)?$", target, re.I)
    if m:
        target = m.group(1) or "/"
    status = _first(obj, ("status", "status_code", "sc-status"))
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    method = _first(obj, ("method", "http_method", "cs-method")) or "GET"
    ua = _first(obj, ("user_agent", "cs-user-agent", "ua", "http_user_agent")) or ""
    body = _first(obj, ("request_body", "body")) or ""
    xff = _first(obj, ("x_forwarded_for", "xff", "http_x_forwarded_for")) or ""
    direction = str(obj.get("direction", "")).lower()
    dest = _first(obj, ("dest_host", "dest_ip", "host")) or ""
    return Event(
        line_no=line_no,
        src=src,
        method=str(method).upper(),
        target=target,
        status=status,
        ua=str(ua),
        ts=_parse_ts(_first(obj, ("ts", "timestamp", "time", "@timestamp"))),
        body=str(body),
        xff=str(xff),
        outbound=direction == "outbound",
        dest=str(dest),
    )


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
# 判定の部品
# --------------------------------------------------------------------------

def _variants(s: str) -> tuple[str, str]:
    low = s.lower()
    return low, unquote(low)


def _contains(hay: tuple[str, str], needle: str) -> bool:
    n = needle.lower()
    return any(n in h for h in hay)


def _max_in_window(events: list[Event], window: float, key=None) -> tuple[int, list[Event]]:
    """時刻順に並べ、window 秒の幅に入る最大件数(key があれば異なる値の数)と、その時の要素を返す。
    時刻の無いイベントは全部を1つの窓として数える。"""
    timed = sorted((e for e in events if e.ts is not None), key=lambda e: e.ts)
    untimed = [e for e in events if e.ts is None]
    best: tuple[int, list[Event]] = (0, [])

    def score(group: list[Event]) -> int:
        return len({key(e) for e in group}) if key else len(group)

    if untimed:
        best = (score(untimed), untimed)
    lo = 0
    for hi in range(len(timed)):
        while timed[hi].ts - timed[lo].ts > window:
            lo += 1
        group = timed[lo:hi + 1]
        sc = score(group)
        if sc > best[0]:
            best = (sc, group)
    return best


def _ip_allowed(ip: str, allow: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip in {str(a) for a in allow}
    return any(addr in net for net in allow)


# --------------------------------------------------------------------------
# 各ルール
# --------------------------------------------------------------------------

def check_r42(events: list[Event], threshold: int, window: float) -> list[Hit]:
    hits: list[Hit] = []
    by_src: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.outbound or e.method != "POST" or not e.path.lower().endswith("/xmlrpc.php"):
            continue
        body = e.body.lower()
        if XMLRPC_MULTICALL_MARKER in body and any(m in body for m in XMLRPC_AUTH_METHODS):
            n = sum(body.count(m) for m in XMLRPC_AUTH_METHODS)
            hits.append(Hit("R42", "high", e.src,
                            "xmlrpc.php への system.multicall に認証を伴うメソッドが %d 個(1回の要求に"
                            "多数のログイン試行を詰める増幅型の総当たり)" % n, [e.line_no]))
            continue
        by_src[e.src].append(e)
    for src, evs in by_src.items():
        n, group = _max_in_window(evs, window)
        if n > threshold:
            ok = sum(1 for e in group if e.status == 200)
            hits.append(Hit("R42", "medium", src,
                            "xmlrpc.php への POST が %d 秒以内に %d 件(うち 200 応答 %d 件。xmlrpc.php は"
                            "ログイン失敗でも 200 を返すため、R3 の 401/403 では見えない総当たり)" % (int(window), n, ok),
                            [e.line_no for e in group[:5]]))
    return hits


def check_r43(events: list[Event], sources_threshold: int, sources_window: float,
              reflector_threshold: int, reflector_window: float) -> list[Hit]:
    hits: list[Hit] = []
    inbound = [e for e in events if not e.outbound and PINGBACK_UA_MARKER in e.ua.lower()]
    outbound: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.outbound and PINGBACK_UA_MARKER in e.ua.lower():
            outbound[e.src].append(e)
    # 被害側: 宛先(パス)ごとに、異なる送信元の数
    by_target: dict[str, list[Event]] = defaultdict(list)
    for e in inbound:
        by_target[e.path].append(e)
    for target, evs in by_target.items():
        n, group = _max_in_window(evs, sources_window, key=lambda e: e.src)
        if n >= sources_threshold:
            hits.append(Hit("R43-victim", "high", "(%d 送信元)" % n,
                            "%s へ、pingback 検証の User-Agent を持つ要求が %d 秒以内に %d 個の異なる"
                            "WordPress サイトから届いた(pingback 反射型の L7 DDoS の形)" % (target, int(sources_window), n),
                            [e.line_no for e in group[:5]]))
        else:
            hits.append(Hit("R43-victim", "low", ",".join(sorted({e.src for e in evs}))[:80],
                            "%s へ pingback 検証の要求が %d 件(自分の記事が正規にリンクされた時にも起きる。"
                            "参考)" % (target, len(evs)), [e.line_no for e in evs[:5]]))
    # 踏み台側: 自分のサーバーが出す pingback 検証の外向き要求の多さ
    for src, evs in outbound.items():
        n, group = _max_in_window(evs, reflector_window)
        if n > reflector_threshold:
            dests = sorted({e.dest for e in group if e.dest})
            hits.append(Hit("R43-reflector", "high", src,
                            "このサーバーが pingback 検証の外向き要求を %d 秒以内に %d 件出した(宛先 %d 種類: %s)。"
                            "xmlrpc.php の pingback.ping が踏み台に使われている形" % (
                                int(reflector_window), n, len(dests), ", ".join(dests[:3])),
                            [e.line_no for e in group[:5]]))
    # 本文を記録している WAF: pingback.ping の受信
    for e in events:
        if not e.outbound and e.method == "POST" and e.path.lower().endswith("/xmlrpc.php") \
                and XMLRPC_PINGBACK_METHOD in e.body.lower():
            hits.append(Hit("R43-body", "low", e.src,
                            "xmlrpc.php へ pingback.ping の要求(本文)。正規の pingback でも出る。R43-reflector と合わせて見る",
                            [e.line_no]))
    return hits


def check_r44(events: list[Event], author_distinct: int, users_threshold: int, window: float) -> list[Hit]:
    hits: list[Hit] = []
    author_by_src: dict[str, list[tuple[Event, str]]] = defaultdict(list)
    users_by_src: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.outbound:
            continue
        m = AUTHOR_QUERY_RE.search(e.query)
        if m:
            author_by_src[e.src].append((e, m.group(1)))
        low, dec = _variants(e.target)
        if any(mk in low or mk in dec for mk in USERS_API_MARKERS) and EDITOR_MARKER not in dec:
            users_by_src[e.src].append(e)
    for src, pairs in author_by_src.items():
        ids = {id(e): aid for e, aid in pairs}
        n, group = _max_in_window([e for e, _ in pairs], window, key=lambda e: ids[id(e)])
        if n >= author_distinct:
            redirects = sum(1 for e in group if e.status in (301, 302))
            hits.append(Hit("R44-author", "medium", src,
                            "/?author=N を %d 秒以内に %d 種類の番号で要求(うちリダイレクト応答 %d 件。"
                            "リダイレクト先 /author/<ユーザー名>/ からログイン名が分かる)" % (int(window), n, redirects),
                            [e.line_no for e in group[:5]]))
    for src, evs in users_by_src.items():
        n, group = _max_in_window(evs, window)
        n_ids, id_group = _max_in_window(
            [e for e in evs if USERS_API_ID_RE.search(unquote(e.target))], window,
            key=lambda e: USERS_API_ID_RE.search(unquote(e.target)).group(1))
        if n >= users_threshold or n_ids >= 3:
            g = id_group if n_ids >= 3 else group
            hits.append(Hit("R44-rest", "medium", src,
                            "/wp-json/wp/v2/users を %d 秒以内に %d 件(ユーザーID %d 種類)。REST API でのユーザー一覧の"
                            "取得(WPScan 等の列挙と同じ形)" % (int(window), n, n_ids),
                            [e.line_no for e in g[:5]]))
        else:
            hits.append(Hit("R44-rest", "low", src,
                            "/wp-json/wp/v2/users を %d 件(投稿者のいるサイトでは未認証でも一覧が返る。参考)" % n,
                            [e.line_no for e in evs[:5]]))
    return hits


def check_mt_scan(events: list[Event], prefixes: int, window: float) -> list[Hit]:
    """同じ送信元が、同じ Movable Type の CGI を window 秒以内に prefixes 種類以上のディレクトリで要求したか。"""
    hits: list[Hit] = []
    for rule, cgi in MT_SCAN_CGIS:
        by_src: dict[str, list[Event]] = defaultdict(list)
        for e in events:
            path = unquote(e.path).lower()
            if not e.outbound and path.endswith(cgi):
                by_src[e.src].append(e)
        for src, evs in by_src.items():
            n, group = _max_in_window(evs, window, key=lambda e: unquote(e.path).lower()[: -len(cgi)] or "/")
            if n >= prefixes:
                dirs = sorted({unquote(e.path).lower()[: -len(cgi)] or "/" for e in group})
                found = sum(1 for e in group if e.status is not None and 200 <= e.status < 300)
                hits.append(Hit(rule, "medium", src,
                                "%s を %d 秒以内に %d 種類のディレクトリで要求(%s …。うち 2xx 応答 %d 件。"
                                "Movable Type の設置場所を当て推量で探す形)" % (
                                    cgi.lstrip("/"), int(window), n, ", ".join(d + "/" for d in dirs[:4]), found),
                                [e.line_no for e in group[:5]]))
    return hits


def load_endpoints(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)["entries"]


def _match_alt(m: dict, e: Event) -> bool:
    """条件のまとまり1つ。中のキーは全部を満たすこと。"""
    hay = _variants(e.target)
    body = _variants(e.body) if e.body else None
    if "method" in m and e.method != m["method"].upper():
        return False
    if "target_any" in m and not any(_contains(hay, s) for s in m["target_any"]):
        return False
    if "target_all" in m and not all(_contains(hay, s) for s in m["target_all"]):
        return False
    if "body_any" in m and not (body and any(_contains(body, s) for s in m["body_any"])):
        return False
    if "body_all" in m and not (body and all(_contains(body, s) for s in m["body_all"])):
        return False
    if "ua_any" in m:
        heads = _variants(e.ua + "\n" + e.xff)
        if not any(_contains(heads, s) for s in m["ua_any"]):
            return False
    return True


def match_endpoint(entry: dict, e: Event) -> bool:
    """match はまとまりの一覧。どれか1つを満たせば数える。"""
    return any(_match_alt(m, e) for m in entry["match"])


def check_known_endpoints(events: list[Event], entries: list[dict]) -> list[Hit]:
    hits: list[Hit] = []
    for e in events:
        if e.outbound:
            continue
        for entry in entries:
            if not match_endpoint(entry, e):
                continue
            level = entry["post_level"] if e.method == "POST" else entry["level"]
            st = e.status
            note = ""
            if st is not None and 200 <= st < 300:
                note = "、応答 %d=届いている。要調査" % st
            elif st in (403, 404):
                note = "、応答 %d=下見か防御済み" % st
            comp = entry["component"]
            label = comp if comp.lower().startswith(entry["cms"].lower()) else "%s %s" % (entry["cms"], comp)
            hits.append(Hit(entry["rule"], level, e.src,
                            "%s (%s %s%s)" % (label, "/".join(entry["cve"]),
                                                 "KEV " + entry["kev"] if entry.get("kev") else "KEV未登録", note),
                            [e.line_no]))
            break
    return hits


# --------------------------------------------------------------------------

def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--log-path", required=True, help="アクセスログ / WAF / プロキシのログ")
    p.add_argument("--format", dest="fmt", choices=["auto", "combined", "jsonl"], default="auto")
    p.add_argument("--min-level", choices=list(LEVELS), default="medium",
                   help="この確度以上を該当として表示し、終了コード1にする(既定 medium。low は参考表示)")
    p.add_argument("--xmlrpc-threshold", type=int, default=10, help="R42: 窓内の xmlrpc.php への POST 件数の閾値(既定 10、これを超えたら)")
    p.add_argument("--xmlrpc-window", type=int, default=300, help="R42: 窓の幅(秒、既定 300)")
    p.add_argument("--pingback-sources", type=int, default=10, help="R43被害側: 窓内の異なる送信元の数の閾値(既定 10 以上)")
    p.add_argument("--pingback-window", type=int, default=60, help="R43被害側: 窓の幅(秒、既定 60)")
    p.add_argument("--reflector-threshold", type=int, default=20, help="R43踏み台側: 窓内の外向き pingback 検証の件数の閾値(既定 20、これを超えたら)")
    p.add_argument("--reflector-window", type=int, default=300, help="R43踏み台側: 窓の幅(秒、既定 300)")
    p.add_argument("--author-distinct", type=int, default=3, help="R44: 窓内の異なる author 番号の数の閾値(既定 3 以上)")
    p.add_argument("--users-api-threshold", type=int, default=5, help="R44: 窓内の /wp/v2/users の件数の閾値(既定 5 以上)")
    p.add_argument("--enum-window", type=int, default=300, help="R44: 窓の幅(秒、既定 300)")
    p.add_argument("--mt-scan-prefixes", type=int, default=3, help="R49-scan: 窓内の異なるディレクトリの数の閾値(既定 3 以上)")
    p.add_argument("--mt-scan-window", type=int, default=600, help="R49-scan: 窓の幅(秒、既定 600)")
    p.add_argument("--allow-src", action="append", default=[],
                   help="除外する送信元(IP か CIDR。自社の監視・正規の連携元。複数指定可)")
    p.add_argument("--endpoints", default=str(DEFAULT_ENDPOINTS), help="R45–R50 の一覧(既定 security-scan/cms-known-exploit-endpoints.json)")
    args = p.parse_args()

    allow = []
    for a in args.allow_src:
        try:
            allow.append(ipaddress.ip_network(a, strict=False))
        except ValueError:
            print("--allow-src の値が IP/CIDR ではありません: %s" % a, file=sys.stderr)
            return 2
    try:
        events, total, fmt = read_events(args.log_path, args.fmt)
        entries = load_endpoints(Path(args.endpoints))
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        print("読み取りに失敗しました: %s" % exc, file=sys.stderr)
        return 2
    if allow:
        events = [e for e in events if not _ip_allowed(e.src, allow)]

    hits = (check_r42(events, args.xmlrpc_threshold, args.xmlrpc_window)
            + check_r43(events, args.pingback_sources, args.pingback_window,
                        args.reflector_threshold, args.reflector_window)
            + check_r44(events, args.author_distinct, args.users_api_threshold, args.enum_window)
            + check_mt_scan(events, args.mt_scan_prefixes, args.mt_scan_window)
            + check_known_endpoints(events, entries))

    min_lv = LEVELS[args.min_level]
    shown = [h for h in hits if LEVELS[h.level] >= min_lv]
    below = len(hits) - len(shown)

    print("対象ログ: %s (形式: %s、%d行、読めたイベント %d)" % (args.log_path, fmt, total, len(events)))
    print("-" * 60)
    if not shown:
        print("R42–R50(xmlrpc の総当たり・pingback の悪用・ユーザー列挙・CMS の既知の悪用エンドポイント・Movable Type)"
              "で %s 以上のものは見つかりませんでした。" % args.min_level)
        if below:
            print("(%s 未満の参考表示が %d 件あります。--min-level low で表示)" % (args.min_level, below))
        return 0
    order = {"high": 0, "medium": 1, "low": 2}
    print("%d 件見つかりました:\n" % len(shown))
    for h in sorted(shown, key=lambda h: (order[h.level], h.rule)):
        print("  [%s] %s %s: %s (行 %s)" % (h.rule, h.level, h.src, h.summary, ",".join(map(str, h.lines))))
    if below:
        print("\n(%s 未満の参考表示が %d 件あります。--min-level low で表示)" % (args.min_level, below))
    return 1


if __name__ == "__main__":
    sys.exit(main())
