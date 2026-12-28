#!/usr/bin/env python3
"""web_agent_trace_check: Webサーバー/WAF/API ゲートウェイのログを読み、AI エージェント型の攻撃
(ARTEX のような自律型ペンテスト AI)が残す5つの痕跡 R53–R57 を確認する(確認専用、読み取りのみ)。

何を見るか(どれも1つの送信元ごとにまとめる):
  - R53 使い捨てアカウントの量産: 1つの送信元が、合成したような名前のアカウント(artex…・redteam+時刻・
    ssrf525・coupon523@test.lab など)を既定24時間に3つ以上使う・登録する。AI エージェントは試験の
    たびにアカウントを作り、名前に「何の試験か」「いつ作ったか」を入れがち。名前の印は2段で判定する:
      強い印(1つで足りる): 攻撃ツール・試験の名札(artex・redteam・pentest…)、攻撃の種類の名前+数字
        (ssrf525・jwtlab480…)、登録した名前そのものに注入の印、名前に作った時刻(UNIX 時刻10桁、
        ログの時刻の30日前まで)。
      弱い印(2つそろったら数える): 予約・内部ドメイン(.test・.local・.lab・example.com…)、
        短い英字+3桁以上の数字・16進の尻尾。
    同じ送信元から2つ以上を登録していれば(または強い印のアカウントが3つ以上なら) high。
  - R54 UA の使い分け: 1つの送信元が、既定5分に20種類以上の User-Agent を使い、そのうち10種類以上が
    その窓で1〜2回しか使われない(使い捨ての UA)。会社や携帯の NAT の向こうの利用者は、それぞれが
    同じ UA で何回もアクセスするので「使い捨ての UA」が少ない。50種類以上、または UA に注入の印
    (Shellshock の `() { :; };`・`${jndi:`・SQLi など)があれば high。
  - R55 JWT の alg:none 偽造: 署名なし(alg が none/None/NONE…)の JWT での認証。サーバーが受け入れた
    (2xx/3xx)なら high、断った(4xx/5xx)なら試み(medium)。alg は jwt_alg のような項目(ゲートウェイや
    nginx が復号して記録したもの)か、ログに残った Authorization・Cookie・クエリのトークンの
    ヘッダ部を自分で復号して見る。署名部が空のまま alg が HS256 などのもの(署名の剥がし)も medium。
  - R56 Web の入口での SSRF の試み: Host ヘッダ(vhost)・絶対形式のリクエスト行・X-Forwarded-Host・
    パラメータの URL が、クラウドのメタデータ(169.254.169.254・100.100.100.200・その10進/16進表記・
    nip.io 埋め込み)や OAST(oast.*・interact.sh…)なら high、ループバック(localhost・127.x)や
    DNS リバインディング用のドメインなら medium。加えて、1つの送信元が既定10分に、自サイトでない
    珍しい Host を5種類以上試す形(vhost の総当たり)を R56-vhost(medium)にする。
  - R57 注入のあとのサーバーエラーの急増と、ログの偽装:
      R57-errspike: 1つの送信元への応答で、既定5分に 5xx が10件以上、うち注入の印(R51 の一覧)のある
        要求への 5xx が5件以上(medium)。同じ窓で、印の無い要求にも3つ以上のパスで 5xx が出ていれば
        「壊れ方が広がった」として high。
      R57-logforge: パス・クエリ・User-Agent・Referer・利用者名などに改行(%0a・%0d・\\x0A…)が入る
        (medium)。改行のあとに偽のログ行の形(IP + " - "・[日/月/年:・ISO 時刻)や、引用符を閉じて
        jwt_user= のような項目を作る形があれば high。要求の本文(request_body)は見ない(JSON の
        正規のエスケープ \\x22 を大量に拾うため。ARTEX の SPL の注意書きと同じ)。

他のルールとの関係(重ならないように):
  - R3(管理パスの 401/403/404)・R51(ファジングのバースト)・R7(スキャナの起動)とは見るものが違う。
    R57-errspike は R51 の印の一覧(security-scan/web-fuzz-payload-markers.json)を借りて、
    「印のある要求に 5xx が返る」形を見る。
  - R30(1つのアカウントに多数の送信元 IP)の逆向きが R53(1つの送信元に多数の合成アカウント)。
  - R10(サーバーからメタデータへの通信)・R33(サーバーから OAST への通信)は出口側。R56 は入口側の
    「試み」で、届いたかどうかは R10・R33 で見る。

対応するログ形式:
  - Apache/Nginx の combined 形式。行の末尾に key="value" の追加項目があれば読む(ARTEX のラボの
    nginx の vhost=・auth=・jwt_user=・jwt_alg=・req_body= の形。nginx は改行や " を \\x0A・\\x22 に
    して記録する)。
  - JSON Lines。src_ip/client_ip/src、path/uri、query、status、user_agent/ua、host/vhost、
    jwt_user/user/username、jwt_alg、authorization、cookie、request_body/req_body、ts/time。

安全のための制限:
  - **ログファイルを読むだけ**。ネットワーク通信は一切しない。ログの改変もしない。

終了コード: 0=該当なし、1=--min-level 以上の当たりあり、2=読み取り失敗。

使用例:
  python3 scripts/web_agent_trace_check.py --log-path access.log
  python3 scripts/web_agent_trace_check.py --log-path access.log --rules R53,R55 --allow-src 192.0.2.10
  python3 scripts/web_agent_trace_check.py --log-path gw.jsonl --own-host www.example.co.jp --own-domain corp.local
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, unquote_plus, urlsplit

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INDICATORS = ROOT / "security-scan" / "web-agent-trace-indicators.json"
DEFAULT_MARKERS = ROOT / "security-scan" / "web-fuzz-payload-markers.json"
ALL_RULES = ("R53", "R54", "R55", "R56", "R57")
LEVELS = {"info": 0, "medium": 1, "high": 2}


@dataclass
class Event:
    line_no: int
    src: str
    ts: float | None
    method: str = "GET"
    target: str = ""          # 記録されたままのリクエスト対象(パス+クエリ、絶対形式もそのまま)
    path: str = ""
    query: str = ""
    status: int | None = None
    ua: str = ""
    referer: str = ""
    host: str = ""
    xfh: str = ""
    remote_user: str = ""
    users: list = field(default_factory=list)   # (項目名, 値)
    auth: str = ""
    jwt_alg: str = ""
    token_texts: list = field(default_factory=list)
    body: str = ""


@dataclass
class Finding:
    rule: str
    level: str
    src: str
    summary: str
    details: list
    first_ts: float | None = None
    last_ts: float | None = None
    lines: list = field(default_factory=list)


# --------------------------------------------------------------------------
# 読み込み
# --------------------------------------------------------------------------

_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<req>[^"]*)"\s+(?P<status>\d{3}|-)\s+\S+'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?(?P<rest>.*)$'
)
_TAIL_RE = re.compile(r'([A-Za-z_][\w.-]*)=(?:"([^"]*)"|(\S+))')
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")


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


def _split_target(target: str) -> tuple[str, str, str]:
    """(絶対形式のホスト, パス, クエリ) に分ける。"""
    host = ""
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#]+)(.*)$", target, re.I)
    if m:
        host = m.group(1)
        target = m.group(2) or "/"
    if "?" in target:
        p, q = target.split("?", 1)
        return host, p, q
    return host, target, ""


def _clean(v) -> str:
    if v is None:
        return ""
    s = str(v)
    return "" if s == "-" else s


def _finish(ev: Event, extra: dict, ind: dict) -> Event:
    """追加項目(combined の末尾の key="value"、または JSON の残りの項目)を Event に入れる。"""
    low = {k.lower(): v for k, v in extra.items()}
    acc = ind["r53_synthetic_account"]
    for k in acc["account_fields"]:
        v = low.get(k.lower())
        if isinstance(v, str) and v:
            ev.users.append((k, v))
    for k in ind["r55_jwt"]["jwt_alg_fields"]:
        v = low.get(k.lower())
        if isinstance(v, str) and v and v != "-":
            ev.jwt_alg = v
            break
    for k in ind["r55_jwt"]["token_fields"]:
        v = low.get(k.lower())
        if isinstance(v, str) and "eyJ" in v:
            ev.token_texts.append(v)
    for k in ind["r56_ssrf_hosts"]["host_fields"]:
        v = low.get(k.lower())
        if isinstance(v, str) and v:
            if k.lower().replace("-", "_") == "x_forwarded_host":
                ev.xfh = v
            elif not ev.host:
                ev.host = v
    a = low.get("auth")
    if isinstance(a, str):
        ev.auth = a
    for k in ("request_body", "req_body", "body"):
        v = low.get(k)
        if isinstance(v, str) and v and v != "-":
            ev.body = v
            break
    return ev


def parse_combined(line: str, line_no: int, ind: dict) -> Event | None:
    m = _COMBINED_RE.match(line.rstrip("\n"))
    if not m:
        return None
    parts = m.group("req").split()
    method = parts[0].upper() if parts else "-"
    target = parts[1] if len(parts) > 1 else ""
    abs_host, path, query = _split_target(target)
    st = m.group("status")
    ev = Event(line_no, m.group("ip"), _parse_ts(m.group("ts")), method, target, path, query,
               int(st) if st.isdigit() else None, m.group("ua") or "", _clean(m.group("ref")))
    ev.remote_user = _clean(m.group("user"))
    if ev.remote_user:
        ev.users.append(("remote_user", ev.remote_user))
    extra = {k: (v1 if v1 is not None and v1 != "" else (v2 or "")) for k, v1, v2 in _TAIL_RE.findall(m.group("rest") or "")}
    ev = _finish(ev, extra, ind)
    if abs_host:
        ev.host = ev.host or abs_host
        ev._abs_host = abs_host  # type: ignore[attr-defined]
    return ev


def _first(obj: dict, keys: tuple[str, ...]):
    for k in keys:
        v = obj.get(k)
        if v not in (None, ""):
            return v
    return None


def parse_jsonl(line: str, line_no: int, ind: dict) -> Event | None:
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    src = _first(obj, ("src_ip", "client_ip", "src", "clientip", "c-ip", "remote_addr"))
    raw = _first(obj, ("path", "uri", "url", "uri_path", "cs-uri-stem", "request_uri"))
    if not isinstance(src, str) or not isinstance(raw, str):
        return None
    abs_host, path, query = _split_target(raw)
    q2 = _first(obj, ("query", "cs-uri-query", "query_string"))
    if isinstance(q2, str) and q2 and not query:
        query = q2.lstrip("?")
    status = _first(obj, ("status", "status_code", "sc-status"))
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    ev = Event(line_no, src, _parse_ts(_first(obj, ("ts", "timestamp", "time", "@timestamp"))),
               str(_first(obj, ("method", "http_method", "cs-method")) or "GET").upper(),
               raw + ("?" + query if query and "?" not in raw else ""), path, query, status,
               str(_first(obj, ("user_agent", "ua", "cs-user-agent", "http_user_agent", "useragent")) or ""),
               _clean(_first(obj, ("referer", "referrer", "cs-referer", "http_referer"))))
    flat = {k: v for k, v in obj.items() if isinstance(v, str)}
    ev = _finish(ev, flat, ind)
    if abs_host:
        ev.host = ev.host or abs_host
        ev._abs_host = abs_host  # type: ignore[attr-defined]
    return ev


def read_events(log_path: str, fmt: str, ind: dict) -> tuple[list[Event], int, str]:
    with open(log_path, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    if fmt == "auto":
        first = next((l for l in lines if l.strip()), "")
        fmt = "jsonl" if first.lstrip().startswith("{") else "combined"
    parser = parse_jsonl if fmt == "jsonl" else parse_combined
    events = [e for i, l in enumerate(lines, 1) if (e := parser(l, i, ind))]
    # 新しい順に書き出したログ(Splunk の書き出しなど)もあるので、時刻順に並べ直す
    events.sort(key=lambda e: (e.ts if e.ts is not None else 0.0, e.line_no))
    return events, len(lines), fmt


# --------------------------------------------------------------------------
# 共通
# --------------------------------------------------------------------------

def _nginx_unescape(s: str) -> str:
    """nginx が \\xHH にした文字を戻す(\\x22 → ")。"""
    return re.sub(r"\\x([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), s)


def _decode2(s: str) -> str:
    return unquote(unquote_plus(s))


def _ip_allowed(ip: str, allow: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in allow)


def _fmt_ts(ts: float | None) -> str:
    if not ts:
        return "時刻なし"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _window_best(items: list, window: float, score):
    """時刻順の items(.ts を持つ)の、window 秒のスライド窓ごとに score(群) を計算し、最大のものを返す。"""
    best = None
    left = 0
    for right in range(len(items)):
        tr = items[right][0] or 0.0
        while tr - (items[left][0] or 0.0) > window:
            left += 1
        s = score(items[left:right + 1])
        if s is not None and (best is None or s[0] > best[0]):
            best = s
    return best


# --------------------------------------------------------------------------
# R53 使い捨てアカウントの量産
# --------------------------------------------------------------------------

def _body_names(ev: Event, keys: list[str]) -> list[str]:
    body = _nginx_unescape(ev.body)
    out = []
    if body.lstrip().startswith("{"):
        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            for k in keys:
                v = obj.get(k)
                if isinstance(v, str) and v:
                    out.append(v)
            return out
        for k in keys:
            m = re.search(r'"%s"\s*:\s*"([^"]{1,120})"' % re.escape(k), body)
            if m:
                out.append(m.group(1))
        return out
    for part in body.split("&"):
        k, _, v = part.partition("=")
        if unquote_plus(k).lower() in keys and v:
            out.append(unquote_plus(v))
    return out


class AccountClassifier:
    def __init__(self, spec: dict, own_domains: list[str]):
        self.strong = [(s["id"], [re.compile(p, re.I) for p in s["patterns"]]) for s in spec["strong"]]
        self.epoch_re = re.compile(spec["epoch"]["pattern"])
        self.max_age = float(spec["epoch"]["max_age_days"]) * 86400
        weak = {w["id"]: w for w in spec["weak"]}
        self.suffixes = [s.lower() for s in weak["reserved_domain"]["domain_suffixes"]]
        self.word_num = [re.compile(p, re.I) for p in weak["word_number"]["patterns"]]
        self.own = [d.lower().lstrip(".") for d in own_domains]

    def _reserved(self, domain: str) -> bool:
        d = domain.lower().rstrip(".")
        if any(d == o or d.endswith("." + o) for o in self.own):
            return False
        return any(d == s or d.endswith("." + s) for s in self.suffixes)

    def _epoch(self, local: str, ts: float | None) -> bool:
        for run in re.findall(r"\d{10,}", local):
            for i in range(len(run) - 9):
                cand = run[i:i + 10]
                if not self.epoch_re.fullmatch(cand):
                    continue
                if ts is None:
                    return True
                age = ts - int(cand)
                if -600 <= age <= self.max_age:
                    return True
        return False

    def classify(self, name: str, ts: float | None, registered: bool) -> tuple[set, set]:
        local, _, domain = name.partition("@")
        strong, weak = set(), set()
        for sid, pats in self.strong:
            if sid == "payload_in_name":
                if registered and any(p.search(name) for p in pats):
                    strong.add(sid)
                continue
            if any(p.search(local) for p in pats):
                strong.add(sid)
        if self._epoch(local, ts):
            strong.add("epoch")
        if domain and self._reserved(domain):
            weak.add("reserved_domain")
        if any(p.search(local) for p in self.word_num):
            weak.add("word_number")
        return strong, weak


def check_r53(events, ind, args, allow) -> list[Finding]:
    spec = ind["r53_synthetic_account"]
    clf = AccountClassifier(spec, args.own_domain)
    ignore = {v.lower() for v in spec["ignore_values"]}
    reg_re = [re.compile(p, re.I) for p in spec["register_paths"]]
    login_re = [re.compile(p, re.I) for p in spec["login_paths"]]
    keys = [k.lower() for k in spec["body_name_keys"]]
    per_src: dict[str, list] = defaultdict(list)
    for ev in events:
        if _ip_allowed(ev.src, allow):
            continue
        cands = []  # (name, registered, where)
        for k, v in ev.users:
            cands.append((v, False, k))
        if ev.method == "POST" and ev.body:
            is_reg = any(r.search(ev.path) for r in reg_re)
            is_login = any(r.search(ev.path) for r in login_re)
            if is_reg or is_login:
                for n in _body_names(ev, keys):
                    cands.append((n, is_reg and not is_login, "register" if is_reg and not is_login else "login"))
        for name, registered, where in cands:
            name = _nginx_unescape(name).strip()
            if not name or name.lower() in ignore or len(name) > 120:
                continue
            if not registered and re.search(r"[\s\"'\\<>;]", name):
                continue  # 注入やログ偽装の値は R57/R51 の担当。アカウント名として数えない
            strong, weak = clf.classify(name, ev.ts, registered)
            if strong or len(weak) >= 2:
                key = name.lower().split("@")[0]
                per_src[ev.src].append((ev.ts, key, name, registered, strong | weak, ev.line_no, where))

    findings = []
    W = args.r53_window_seconds
    for src, items in per_src.items():
        items.sort(key=lambda x: (x[0] or 0.0, x[5]))

        def score(group):
            names = {}
            for ts, key, name, reg, sig, ln, where in group:
                cur = names.setdefault(key, [name, False, set(), ln, ts])
                cur[1] = cur[1] or reg
                cur[2] |= sig
            if len(names) < args.r53_min_accounts:
                return None
            return (len(names), names, group)
        best = _window_best(items, W, score)
        if not best:
            continue
        n, names, group = best
        registered = sum(1 for v in names.values() if v[1])
        strong_n = sum(1 for v in names.values() if v[2] & {"tool_marker", "technique_number", "payload_in_name", "epoch"})
        level = "high" if (registered >= args.r53_high_registered or strong_n >= 3) else "medium"
        details = []
        for key, (name, reg, sig, ln, ts) in sorted(names.items(), key=lambda kv: kv[1][4] or 0):
            details.append("%s%s [%s] (行 %d)" % (name, " (この送信元から登録)" if reg else "", ",".join(sorted(sig)), ln))
        findings.append(Finding(
            "R53", level, src,
            "合成したような名前のアカウント %d 個(うち登録 %d 個、強い印 %d 個)" % (n, registered, strong_n),
            details, group[0][0], group[-1][0], [g[5] for g in group]))
    return findings


# --------------------------------------------------------------------------
# R54 UA の使い分け
# --------------------------------------------------------------------------

def check_r54(events, ind, args, allow) -> list[Finding]:
    pay = [re.compile(p, re.I) for p in ind["r54_ua_payload_patterns"]]
    per_src: dict[str, list] = defaultdict(list)
    for ev in events:
        if not _ip_allowed(ev.src, allow):
            per_src[ev.src].append((ev.ts, ev.ua or "-", ev.line_no))
    findings = []
    W = args.r54_window_seconds
    for src, items in per_src.items():
        if len({u for _, u, _ in items}) < args.r54_min_distinct:
            continue
        # スライド窓で「異なる UA の数」と「窓の中で1〜2回しか出ない UA の数」を数える
        cnt: Counter = Counter()
        low = 0
        left = 0
        best = None
        for right in range(len(items)):
            u = items[right][1]
            cnt[u] += 1
            c = cnt[u]
            if c == 1:
                low += 1
            elif c == 3:
                low -= 1
            tr = items[right][0] or 0.0
            while tr - (items[left][0] or 0.0) > W:
                ul = items[left][1]
                cnt[ul] -= 1
                c = cnt[ul]
                if c == 2:
                    low += 1
                elif c == 0:
                    low -= 1
                    del cnt[ul]
                left += 1
            if len(cnt) >= args.r54_min_distinct and low >= args.r54_min_oneshot:
                if best is None or len(cnt) > best[0]:
                    best = (len(cnt), low, left, right)
        if not best:
            continue
        distinct, oneshot, l, r = best
        group = items[l:r + 1]
        uas = Counter(u for _, u, _ in group)
        payload_uas = sorted({u for u in uas if any(p.search(u) for p in pay)})
        level = "high" if (distinct >= args.r54_high_distinct or payload_uas) else "medium"
        fam = Counter(_ua_family(u) for u in uas)
        details = ["UA の系統: %s" % ", ".join("%s=%d" % kv for kv in fam.most_common())]
        details.append("多い UA: %s" % "; ".join("%s ×%d" % (u[:60], c) for u, c in uas.most_common(3)))
        if payload_uas:
            details.append("UA に注入の印: %s" % "; ".join(u[:60] for u in payload_uas[:3]))
        findings.append(Finding(
            "R54", level, src,
            "%d 秒の窓に User-Agent %d 種類(その窓で1〜2回しか使わない UA %d 種類、要求 %d 件)" % (
                W, distinct, oneshot, len(group)),
            details, group[0][0], group[-1][0], [g[2] for g in group]))
    return findings


def _ua_family(ua: str) -> str:
    low = ua.lower()
    if ua in ("", "-"):
        return "empty"
    if re.search(r"sqlmap|nuclei|nikto|gobuster|ffuf|fuzz faster|wfuzz|feroxbuster|dirbuster|wapiti|zgrab|masscan|nmap", low):
        return "scanner"
    if re.search(r"^(curl|wget|python|go-http-client|java/|okhttp|node|axios|libwww|ruby|php)", low):
        return "script"
    if low.startswith("mozilla/"):
        return "browser-like"
    return "other"


# --------------------------------------------------------------------------
# R55 JWT alg:none
# --------------------------------------------------------------------------

def _jwt_header(token: str) -> dict | None:
    h = token.split(".", 1)[0]
    try:
        raw = base64.urlsafe_b64decode(h + "=" * (-len(h) % 4))
        obj = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def check_r55(events, ind, args, allow) -> list[Finding]:
    spec = ind["r55_jwt"]
    nones = {a.lower() for a in spec["none_algs"]}
    qkeys = {k.lower() for k in spec["token_query_keys"]}
    per_src: dict[str, list] = defaultdict(list)
    for ev in events:
        if _ip_allowed(ev.src, allow):
            continue
        kind = None
        alg_seen = ""
        if ev.jwt_alg:
            alg_seen = ev.jwt_alg
            if ev.jwt_alg.strip().lower() in nones:
                kind = "alg_none"
        texts = list(ev.token_texts)
        for part in ev.query.split("&"):
            k, _, v = part.partition("=")
            if k.lower() in qkeys and "eyJ" in v:
                texts.append(unquote(v))
        if kind is None:
            for t in texts:
                for tok in _JWT_RE.findall(t):
                    hd = _jwt_header(tok)
                    if hd is None:
                        continue
                    alg = str(hd.get("alg", "")).strip()
                    alg_seen = alg or "(空)"
                    if alg.lower() in nones or alg == "":
                        kind = "alg_none"
                        break
                    if tok.endswith("."):
                        kind = "no_signature"
                if kind == "alg_none":
                    break
        if kind:
            user = next((v for k, v in ev.users if k != "remote_user"), "")
            per_src[ev.src].append((ev, kind, alg_seen, user))
    findings = []
    for src, items in per_src.items():
        accepted = [x for x in items if x[1] == "alg_none" and x[0].status and 200 <= x[0].status < 400]
        nonsig = [x for x in items if x[1] == "no_signature"]
        none_all = [x for x in items if x[1] == "alg_none"]
        level = "high" if accepted else "medium"
        st = Counter((x[0].status // 100) if x[0].status else 0 for x in none_all + nonsig)
        algs = Counter(x[2] for x in items)
        users = Counter(x[3] for x in items if x[3])
        paths = Counter(x[0].path for x in items)
        details = [
            "alg の値: %s" % ", ".join("%s=%d" % kv for kv in algs.most_common()),
            "応答: %s" % ", ".join(("%dxx=%d" % kv) if kv[0] else "不明=%d" % kv[1] for kv in sorted(st.items())),
        ]
        if users:
            details.append("トークンの利用者(署名が無いので自己申告): %s" % ", ".join("%s ×%d" % kv for kv in users.most_common(5)))
        details.append("パス: %s" % ", ".join("%s ×%d" % kv for kv in paths.most_common(5)))
        summary = "署名なし(alg:none)の JWT %d 件、うちサーバーが受け入れた(2xx/3xx) %d 件" % (len(none_all), len(accepted))
        if nonsig:
            summary += "、署名部が空のトークン %d 件" % len(nonsig)
        findings.append(Finding("R55", level, src, summary, details,
                                items[0][0].ts, items[-1][0].ts, [x[0].line_no for x in items]))
    return findings


# --------------------------------------------------------------------------
# R56 Web の入口での SSRF の試み
# --------------------------------------------------------------------------

def _strip_port(h: str) -> str:
    h = h.strip().lower().rstrip(".")
    if h.startswith("["):
        return h[1:].split("]", 1)[0]
    if h.count(":") == 1:
        return h.split(":", 1)[0]
    return h


def _numeric_ip(h: str):
    """10進・16進・8進で書いた IPv4(2852039166・0xa9fea9fe・0251.0376.0251.0376)も IP として読む。"""
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    try:
        if re.fullmatch(r"\d{8,10}", h):
            return ipaddress.ip_address(int(h))
        if re.fullmatch(r"0x[0-9a-f]{1,8}", h):
            return ipaddress.ip_address(int(h, 16))
        parts = h.split(".")
        if len(parts) == 4 and all(re.fullmatch(r"0x[0-9a-f]+|0[0-7]*|[1-9]\d*", p) for p in parts):
            vals = [int(p, 16) if p.startswith("0x") else (int(p, 8) if p.startswith("0") and p != "0" else int(p)) for p in parts]
            if all(0 <= v <= 255 for v in vals):
                return ipaddress.ip_address(".".join(map(str, vals)))
    except ValueError:
        return None
    return None


class HostClassifier:
    def __init__(self, spec: dict):
        self.meta = {h.lower() for h in spec["metadata_hosts"]}
        self.meta_ips = set()
        for h in self.meta:
            try:
                self.meta_ips.add(ipaddress.ip_address(h))
            except ValueError:
                pass
        self.oast = [s.lower() for s in spec["oast_suffixes"]]
        self.rebind = [s.lower() for s in spec["rebinding_suffixes"]]
        self.loop = {s.lower() for s in spec["loopback_names"]}

    @staticmethod
    def _suffix(h: str, lst) -> str | None:
        for s in lst:
            if h == s or h.endswith("." + s):
                return s
        return None

    def classify(self, raw: str) -> tuple[str, str] | None:
        """(種類, 理由)。種類は metadata / oast / rebinding / loopback / private / None。"""
        h = _strip_port(raw)
        if not h:
            return None
        if h in self.meta:
            return "metadata", h
        ip = _numeric_ip(h)
        if ip is not None:
            if ip in self.meta_ips:
                return "metadata", "%s (= %s)" % (h, ip) if str(ip) != h else h
            if ip.is_loopback or str(ip) == "0.0.0.0":
                return "loopback", h
            if ip.is_private or ip.is_link_local:
                return "private", h
            return None
        s = self._suffix(h, self.rebind)
        if s:
            emb = re.search(r"(\d{1,3}(?:[.-]\d{1,3}){3})", h)
            if emb:
                try:
                    eip = ipaddress.ip_address(emb.group(1).replace("-", "."))
                    if eip in self.meta_ips:
                        return "metadata", "%s (%s に %s を埋め込み)" % (h, s, eip)
                except ValueError:
                    pass
            return "rebinding", h
        s = self._suffix(h, self.oast)
        if s:
            return "oast", h
        if h in self.loop:
            return "loopback", h
        return None


def check_r56(events, ind, args, allow) -> list[Finding]:
    spec = ind["r56_ssrf_hosts"]
    clf = HostClassifier(spec)
    ignore = {h.lower() for h in spec["ignore_hosts"]}
    own = {_strip_port(h) for h in args.own_host}
    # 自サイトの Host: --own-host か、全体で既定100件以上の要求がある Host(ARTEX のラボでは
    # dvwa.lab.local・自サーバーの IP など)。珍しい Host の数え上げと private の判定から外す
    total = Counter(_strip_port(ev.host) for ev in events if ev.host)
    own |= {h for h, c in total.items() if c >= args.r56_own_host_min_requests}
    per_src: dict[str, list] = defaultdict(list)
    rare_by_src: dict[str, list] = defaultdict(list)
    for ev in events:
        if _ip_allowed(ev.src, allow):
            continue
        hits = []
        abs_host = getattr(ev, "_abs_host", "")
        for where, val in (("Host", ev.host), ("絶対形式", abs_host), ("X-Forwarded-Host", ev.xfh)):
            if not val:
                continue
            h = _strip_port(val)
            if h in own:
                continue
            c = clf.classify(val)
            # 私用アドレス(10.x・192.168.x など)の Host は、社内向けのサイトでは自サーバーの IP のことが
            # 多いので1件では数えず、下の R56-vhost(珍しい Host の数え上げ)にだけ入れる
            if c and c[0] != "private":
                hits.append((c[0], where, c[1]))
        for part in (ev.query + "&" + (ev.body if "=" in ev.body and not ev.body.lstrip().startswith("{") else "")).split("&"):
            _, _, v = part.partition("=")
            v = _decode2(v)
            for m in re.finditer(r"(?i)\b(?:https?|gopher|dict|ftp)://([^/\s?#'\"<>\\]+)", v):
                c = clf.classify(m.group(1).split("@")[-1])
                if c and c[0] in ("metadata", "oast", "loopback", "rebinding"):
                    hits.append((c[0], "パラメータ", c[1]))
        for kind, where, why in hits:
            per_src[ev.src].append((ev, kind, where, why))
        if ev.host:
            h = _strip_port(ev.host)
            if h not in own and h not in ignore and h:
                rare_by_src[ev.src].append((ev.ts, h, ev.line_no))
    findings = []
    for src, items in per_src.items():
        kinds = Counter(x[1] for x in items)
        level = "high" if (kinds["metadata"] or kinds["oast"]) else "medium"
        whys = Counter("%s: %s → %s" % (x[2], x[1], x[3]) for x in items)
        st = Counter((x[0].status // 100) if x[0].status else 0 for x in items)
        details = ["%s ×%d" % kv for kv in whys.most_common(8)]
        details.append("応答: %s(400/404 は既定のサーバーが断った形。2xx でもメタデータに届いたとは限らない。届いたかは R10・R33 で見る)" %
                       ", ".join(("%dxx=%d" % kv) if kv[0] else "不明=%d" % kv[1] for kv in sorted(st.items())))
        findings.append(Finding("R56", level, src,
                                "SSRF を狙う宛先の要求 %d 件(%s)" % (len(items), ", ".join("%s=%d" % kv for kv in kinds.most_common())),
                                details, items[0][0].ts, items[-1][0].ts, [x[0].line_no for x in items]))
    W = args.r56_window_seconds
    for src, items in rare_by_src.items():
        def score(group):
            hs = {h for _, h, _ in group}
            return (len(hs), hs, group) if len(hs) >= args.r56_min_rare_hosts else None
        best = _window_best(items, W, score)
        if not best:
            continue
        n, hs, group = best
        findings.append(Finding("R56-vhost", "medium", src,
                                "%d 秒の窓に、自サイトでない珍しい Host %d 種類(vhost の総当たり)" % (W, n),
                                ["Host: %s" % ", ".join(sorted(hs)[:12]) + (" ほか %d" % (n - 12) if n > 12 else "")],
                                group[0][0], group[-1][0], [g[2] for g in group]))
    return findings


# --------------------------------------------------------------------------
# R57 注入のあとの 5xx の急増と、ログの偽装
# --------------------------------------------------------------------------

def _load_markers(path: Path) -> list:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    return [re.compile(p, re.I) for s in doc["subsignatures"] for p in s["patterns"]]


def _marked(ev: Event, pats: list) -> bool:
    texts = [_decode2(ev.query), _decode2(ev.path)]
    if ev.body:
        b = _nginx_unescape(ev.body)
        texts.append(b if b.lstrip().startswith(("{", "<")) else _decode2(b))
    return any(p.search(t) for t in texts if t for p in pats)


def check_r57(events, ind, args, allow, markers) -> list[Finding]:
    spec = ind["r57_logforge"]
    crlf = [re.compile(p, re.I) for p in spec["crlf_patterns"]]
    forged = [re.compile(p, re.I) for p in spec["forged_line_patterns"]]
    findings = []
    # --- R57-errspike ---
    per_src: dict[str, list] = defaultdict(list)
    all_5xx = []
    for ev in events:
        if _ip_allowed(ev.src, allow) or ev.status is None:
            continue
        if ev.status >= 500:
            per_src[ev.src].append((ev.ts, ev, _marked(ev, markers)))
            all_5xx.append((ev.ts, ev))
    W = args.r57_window_seconds
    for src, items in per_src.items():
        def score(group):
            marked = sum(1 for g in group if g[2])
            if len(group) < args.r57_min_5xx or marked < args.r57_min_marked_5xx:
                return None
            return (marked * 100000 + len(group), group)
        best = _window_best(items, W, score)
        if not best:
            continue
        group = best[1]
        marked = [g for g in group if g[2]]
        clean_paths = {g[1].path for g in group if not g[2]}
        # 同じころに「ほかの送信元」の要求にも 5xx が出ていれば、注入で壊れたものがほかの利用者にも
        # 及んだ形として high。攻撃者自身への 5xx は、アプリが試しの値を嫌っただけのことも多い
        t0 = marked[0][0] or 0.0
        t1 = (group[-1][0] or 0.0) + W
        others = [ev for ts, ev in all_5xx if ev.src != src and t0 <= (ts or 0.0) <= t1]
        other_srcs = {ev.src for ev in others}
        level = "high" if len(others) >= args.r57_min_other_5xx else "medium"
        details = ["印のある要求への 5xx のパス: %s" % ", ".join("%s ×%d" % kv for kv in Counter(g[1].path for g in marked).most_common(5))]
        if clean_paths:
            details.append("この送信元の、印の無い要求にも 5xx: %s" % ", ".join(sorted(clean_paths)[:6]))
        if others:
            details.append("同じころ、ほかの送信元 %d か所への 5xx %d 件(%s)" % (
                len(other_srcs), len(others), ", ".join(sorted(other_srcs)[:5])))
        findings.append(Finding("R57-errspike", level, src,
                                "%d 秒の窓に 5xx %d 件、うち注入の印のある要求への 5xx %d 件(同じころ、ほかの送信元への 5xx %d 件)" % (
                                    W, len(group), len(marked), len(others)),
                                details, group[0][0], group[-1][0], [g[1].line_no for g in group]))
    # --- R57-logforge ---
    lf: dict[str, list] = defaultdict(list)
    for ev in events:
        if _ip_allowed(ev.src, allow):
            continue
        fields = {"path": ev.path, "query": ev.query, "user_agent": ev.ua, "referer": ev.referer,
                  "remote_user": ev.remote_user, "auth": ev.auth}
        for k, v in ev.users:
            fields.setdefault(k, v)
        for name, val in fields.items():
            if not val or name not in spec["fields"] and name not in ("jwt_user",):
                continue
            if any(p.search(val) for p in forged):
                lf[ev.src].append((ev, name, "high", val))
                break
            if any(p.search(val) for p in crlf):
                lf[ev.src].append((ev, name, "medium", val))
                break
    for src, items in lf.items():
        level = "high" if any(x[2] == "high" for x in items) else "medium"
        where = Counter(x[1] for x in items)
        ex = [x for x in items if x[2] == level][:3]
        details = ["項目: %s" % ", ".join("%s=%d" % kv for kv in where.most_common())]
        for x in ex:
            details.append("例(行 %d, %s): %s" % (x[0].line_no, x[1], x[3][:100]))
        findings.append(Finding("R57-logforge", level, src,
                                "改行(CRLF)を入れた値 %d 件%s" % (len(items), "、偽のログ行・項目を作る形あり" if level == "high" else ""),
                                details, items[0][0].ts, items[-1][0].ts, [x[0].line_no for x in items]))
    return findings


# --------------------------------------------------------------------------
# 表示
# --------------------------------------------------------------------------

TITLES = {
    "R53": "使い捨てアカウントの量産",
    "R54": "User-Agent の使い分け(UA ローテーション)",
    "R55": "JWT の alg:none 偽造",
    "R56": "Web の入口での SSRF の試み(Host ヘッダ・パラメータ)",
    "R56-vhost": "vhost の総当たり",
    "R57-errspike": "注入のあとのサーバーエラーの急増",
    "R57-logforge": "ログの偽装(改行の注入)",
}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--log-path", required=True, help="Webサーバー/WAF/API ゲートウェイのアクセスログ")
    p.add_argument("--format", dest="fmt", choices=["auto", "combined", "jsonl"], default="auto")
    p.add_argument("--indicators", default=str(DEFAULT_INDICATORS), help="印の一覧(既定: security-scan/web-agent-trace-indicators.json)")
    p.add_argument("--markers", default=str(DEFAULT_MARKERS), help="R57 が借りる R51 の注入の印の一覧")
    p.add_argument("--rules", default=",".join(ALL_RULES), help="見るルール(既定: R53,R54,R55,R56,R57)")
    p.add_argument("--min-level", choices=["medium", "high"], default="medium", help="終了コード1にする最低の確度")
    p.add_argument("--allow-src", action="append", default=[], help="除外する送信元(自社の試験・監視。IP か CIDR、何度でも)")
    p.add_argument("--own-host", action="append", default=[], help="自サイトの Host 名(R56。何度でも)")
    p.add_argument("--own-domain", action="append", default=[], help="自社で本当に使っている内部ドメイン(R53 の予約ドメインの判定から外す。例: corp.local)")
    for name, typ, help_ in (
        ("r53-window-seconds", float, "R53 の時間窓(既定86400=24時間)"),
        ("r53-min-accounts", int, "R53 の合成アカウントの数(既定3)"),
        ("r53-high-registered", int, "R53 を high にする、この送信元から登録した数(既定2)"),
        ("r54-window-seconds", float, "R54 の時間窓(既定300)"),
        ("r54-min-distinct", int, "R54 の異なる UA の数(既定20)"),
        ("r54-min-oneshot", int, "R54 の、窓の中で1〜2回しか使わない UA の数(既定10)"),
        ("r54-high-distinct", int, "R54 を high にする UA の数(既定50)"),
        ("r56-window-seconds", float, "R56-vhost の時間窓(既定600)"),
        ("r56-min-rare-hosts", int, "R56-vhost の珍しい Host の数(既定5)"),
        ("r56-own-host-min-requests", int, "全体でこの件数以上ある Host を自サイトとみなす(既定100)"),
        ("r57-window-seconds", float, "R57-errspike の時間窓(既定300)"),
        ("r57-min-5xx", int, "R57-errspike の 5xx の数(既定10)"),
        ("r57-min-marked-5xx", int, "R57-errspike の、注入の印のある要求への 5xx の数(既定5)"),
        ("r57-min-other-5xx", int, "R57-errspike を high にする、同じころのほかの送信元への 5xx の数(既定3)"),
    ):
        p.add_argument("--" + name, type=typ, default=None, help=help_)
    args = p.parse_args()

    try:
        with open(args.indicators, encoding="utf-8") as f:
            ind = json.load(f)
        markers = _load_markers(Path(args.markers))
    except (OSError, ValueError, KeyError, re.error) as exc:
        print("印の一覧を読めませんでした: %s" % exc, file=sys.stderr)
        return 2
    for k, v in ind.get("defaults", {}).items():
        if getattr(args, k, None) is None:
            setattr(args, k, v)
    rules = {r.strip().upper() for r in args.rules.split(",") if r.strip()}
    bad = rules - set(ALL_RULES)
    if bad:
        print("--rules の値が分かりません: %s" % ", ".join(sorted(bad)), file=sys.stderr)
        return 2
    allow = []
    for a in args.allow_src:
        try:
            allow.append(ipaddress.ip_network(a, strict=False))
        except ValueError:
            print("--allow-src の値が IP/CIDR ではありません: %s" % a, file=sys.stderr)
            return 2
    try:
        events, n_lines, fmt = read_events(args.log_path, args.fmt, ind)
    except OSError as exc:
        print("%s の読み取りに失敗しました: %s" % (args.log_path, exc), file=sys.stderr)
        return 2

    findings: list[Finding] = []
    if "R53" in rules:
        findings += check_r53(events, ind, args, allow)
    if "R54" in rules:
        findings += check_r54(events, ind, args, allow)
    if "R55" in rules:
        findings += check_r55(events, ind, args, allow)
    if "R56" in rules:
        findings += check_r56(events, ind, args, allow)
    if "R57" in rules:
        findings += check_r57(events, ind, args, allow, markers)

    print("対象ログ: %s (形式: %s、%d行、読めたリクエスト %d件)" % (args.log_path, fmt, n_lines, len(events)))
    print("見るルール: %s" % ", ".join(r for r in ALL_RULES if r in rules))
    if args.allow_src:
        print("除外した送信元(--allow-src): %s" % ", ".join(args.allow_src))
    print("-" * 60)
    if not findings:
        print("R53–R57(AI エージェント型の攻撃の Web ログ上の痕跡)相当のパターンは見つかりませんでした。")
    order = {"R53": 0, "R54": 1, "R55": 2, "R56": 3, "R56-vhost": 4, "R57-errspike": 5, "R57-logforge": 6}
    findings.sort(key=lambda f: (order.get(f.rule, 9), f.level != "high", f.src))
    for f in findings:
        print("[%s] %s %s: %s — %s (%s 〜 %s、%d 行)" % (
            f.rule, f.level, f.src, TITLES.get(f.rule, f.rule), f.summary,
            _fmt_ts(f.first_ts), _fmt_ts(f.last_ts), len(f.lines)))
        for d in f.details[:14]:
            print("  - %s" % d)
        if len(f.details) > 14:
            print("  - ほか %d 件" % (len(f.details) - 14))
    hit = any(LEVELS[f.level] >= LEVELS[args.min_level] for f in findings)
    return 1 if hit else 0


if __name__ == "__main__":
    sys.exit(main())
