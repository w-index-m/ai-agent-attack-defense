#!/usr/bin/env python3
"""privesc_enum_burst_check: プロセス実行ログを読み、R40(ローカル権限昇格の列挙バースト)相当の
パターンを確認する(確認専用、読み取りのみ)。

背景:
  - `security-scan/detections/sigma/r40_local_privesc_enumeration_burst.yml`は、侵入後に
    ホスト上で動かされる権限昇格の列挙スクリプト(PEASS-ngのlinpeas.sh、LinEnum、
    linux-smart-enumeration等)が残す「1つのセッション/プロセスから、短時間に、何種類もの
    権限昇格向けの列挙コマンドが出る」形を検知対象にしている。R3(Webの列挙バースト)の
    ホスト版にあたる考え方。
  - 1本1本のコマンド(`sudo -l`・`crontab -l`・`find / -perm -4000`など)は管理者も普通に
    使うため、単発では数えない。**異なる「列挙の種類(カテゴリ)」がいくつ揃ったか**で見る。
  - R7(`scripts/process_tool_check.py`)は既知の攻撃ツール(nmap等)の「起動」を数えるもの、
    R10(`scripts/proxy_egress_check.py`)はプロキシログでのメタデータ資格情報エンドポイントへの
    アクセス、R21はroot(UID 0)への説明のつかない遷移(=結果)を見るもの。R40はそれらを
    置き換えず、「昇格の前段の下調べ」を見て補完する。

カテゴリ(既定。どれも「1つ当たれば1種類」として数える):
  suid_sgid_search      find の -perm -4000 / -2000 / -u=s / -g=s など
  writable_search       find の -writable / -perm -o+w / -perm -2 など
  sudo_enum             sudo -l / -ll / -nl / -V / --list
  capability_enum       getcap、capsh --print / --decode
  sensitive_file_read   /etc/shadow・/etc/gshadow・/etc/sudoers(.d)・/etc/security/opasswd を引数に含む
  scheduled_task_enum   crontab -l、/etc/crontab・/etc/cron.*・/var/spool/cron、systemctl list-timers
  credential_hunt       id_rsa・.aws/credentials・.kube/config・.git-credentials 等を探す/読む
  env_dump              引数なしの env / printenv、/proc/<pid>/environ の読み取り
  cloud_metadata        169.254.169.254・metadata.google.internal 等への curl/wget
  container_escape_enum docker.sock・containerd.sock・/proc/1/cgroup・/.dockerenv・k8s SA トークン

対応するログ形式:
  - JSON Lines形式。各行は1つのプロセス起動(execve)イベント。
    `process_name`/`image`/`Image`、`command_line`/`cmdline`/`CommandLine`、
    `session_id`/`ses`(auditdのセッション番号)、`process_group_id`/`pgid`、
    `parent_process_id`/`ppid`/`ParentProcessId`、`parent_process_name`/`ParentImage`、
    `host`/`hostname`、`ts`/`timestamp`(UNIX秒)を認識する。

まとめ方(--group-by、既定 auto):
  - 列挙スクリプトはコマンドを `$(...)` のサブシェルで動かすことが多く、子プロセスの親PIDが
    毎回変わる。親PIDだけで束ねると1回の実行がばらばらに数えられるため、auto は
    session_id → process_group_id → parent_process_id の順に、ログにある最初のものを使う。
  - 同じホスト内でだけ束ねる(host が無いログは1台とみなす)。

判定:
  - グループごとに時刻順に並べ、時間窓(既定300秒)のスライディング窓の中で、異なる
    カテゴリが閾値(既定4種類)以上そろったら1件として報告する。タイムスタンプの無い
    イベントは、そのグループ全体を1つの窓とみなす(既存スクリプトと同じ割り切り)。
  - 正規の監査ツール(lynis・openscap 等)は `--allow-parent` で親プロセス名を除外できる。

安全のための制限:
  - **ログファイルを読むだけ**。コマンドの実行・プロセスの起動/停止・ネットワーク通信は一切しない。

使用例:
  python3 scripts/privesc_enum_burst_check.py --log-path exec.jsonl
  python3 scripts/privesc_enum_burst_check.py --log-path exec.jsonl --min-categories 3 --window-seconds 600
  python3 scripts/privesc_enum_burst_check.py --log-path exec.jsonl --allow-parent lynis --allow-parent oscap
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass

DEFAULT_WINDOW_SECONDS = 300  # Sigmaルールの timeframe: 5m と同じ
DEFAULT_MIN_CATEGORIES = 4  # 異なるカテゴリ数がこれ以上で検知(Sigmaルールのコメントと同じ)

_CREDENTIAL_MARKERS = (
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".ssh/authorized_keys",
    ".aws/credentials", ".kube/config", ".git-credentials", ".docker/config.json",
    ".pgpass", ".netrc", ".vault-token", "wp-config.php",
)
_CREDENTIAL_TOOLS = {"find", "locate", "grep", "egrep", "fgrep", "rg", "cat", "ls", "head", "tail", "strings"}
_SENSITIVE_FILES = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/security/opasswd", "/etc/master.passwd")
_SCHEDULE_PATHS = ("/etc/crontab", "/etc/cron.", "/etc/cron/", "/var/spool/cron", "/etc/anacrontab")
_METADATA_HOSTS = (
    "169.254.169.254", "metadata.google.internal", "169.254.170.2",
    "100.100.100.200", "fd00:ec2::254", "metadata.azure.com",
)
_HTTP_CLIENTS = {"curl", "wget", "nc", "ncat", "python", "python3", "perl", "busybox"}
_CONTAINER_MARKERS = (
    "docker.sock", "containerd.sock", "crio.sock", "/proc/1/cgroup", "/.dockerenv",
    "/var/run/secrets/kubernetes.io/serviceaccount",
)

_RE_SUID = re.compile(r"-perm\s+[-/]?(?:[0-7]?[246]000|u[=+]s|g[=+]s)(?:\s|$)")
_RE_WRITABLE = re.compile(r"(?:-writable(?:\s|$)|-perm\s+[-/]?(?:o[=+]w|0{0,3}2)(?:\s|$))")
_RE_SUDO_LIST = re.compile(r"(?:^|\s)(?:-l{1,2}|-nl|-ln|-V|--list)(?:\s|$)|(?:^|\s)-n\s+-l(?:\s|$)")
_RE_CAPSH = re.compile(r"(?:^|\s)--(?:print|decode)")
_RE_PROC_ENVIRON = re.compile(r"/proc/(?:\d+|self|\*)/environ")


def _base_name(path: str) -> str:
    return path.rsplit("/", 1)[-1].lower()


def classify(process_name: str, command_line: str) -> set[str]:
    """1つのプロセス起動イベントを、R40のカテゴリの集合に振り分ける(該当なしなら空集合)。"""
    base = _base_name(process_name)
    cmd = command_line or process_name
    low = cmd.lower()
    cats: set[str] = set()

    if base == "find":
        if _RE_SUID.search(cmd):
            cats.add("suid_sgid_search")
        if _RE_WRITABLE.search(cmd):
            cats.add("writable_search")
    if base == "sudo" and _RE_SUDO_LIST.search(cmd):
        cats.add("sudo_enum")
    if base == "getcap" or (base == "capsh" and _RE_CAPSH.search(cmd)):
        cats.add("capability_enum")
    if any(p in low for p in _SENSITIVE_FILES):
        cats.add("sensitive_file_read")
    if (base == "crontab" and re.search(r"(?:^|\s)-l(?:\s|$)", cmd)) \
            or any(p in low for p in _SCHEDULE_PATHS) \
            or (base == "systemctl" and "list-timers" in low):
        cats.add("scheduled_task_enum")
    if base in _CREDENTIAL_TOOLS and any(m in low for m in _CREDENTIAL_MARKERS):
        cats.add("credential_hunt")
    if (base in ("env", "printenv") and low.strip() in (base, "/usr/bin/" + base, "/bin/" + base)) \
            or _RE_PROC_ENVIRON.search(low):
        cats.add("env_dump")
    if base in _HTTP_CLIENTS and any(h in low for h in _METADATA_HOSTS):
        cats.add("cloud_metadata")
    if any(m in low for m in _CONTAINER_MARKERS):
        cats.add("container_escape_enum")
    return cats


@dataclass
class ExecEvent:
    ts: float | None
    host: str
    group_key: str
    parent_name: str
    process_name: str
    command_line: str
    categories: set
    line_no: int


def _first_str(obj: dict, keys: tuple[str, ...]) -> str:
    for k in keys:
        v = obj.get(k)
        if v is None or v == "":
            continue
        if isinstance(v, (str, int, float)):
            return str(v)
    return ""


def parse_jsonl_line(line: str, line_no: int, group_by: str) -> ExecEvent | None:
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    proc = _first_str(obj, ("process_name", "image", "Image", "exe"))
    if not proc:
        return None
    cmd = _first_str(obj, ("command_line", "cmdline", "CommandLine", "proctitle")) or proc
    host = _first_str(obj, ("host", "hostname", "Computer"))
    parent_name = _first_str(obj, ("parent_process_name", "parent_image", "ParentImage"))

    session = _first_str(obj, ("session_id", "ses", "LogonId"))
    pgid = _first_str(obj, ("process_group_id", "pgid"))
    ppid = _first_str(obj, ("parent_process_id", "ppid", "ParentProcessId"))
    if group_by == "session":
        key = "ses:" + session if session else ""
    elif group_by == "pgid":
        key = "pgid:" + pgid if pgid else ""
    elif group_by == "parent":
        key = "ppid:" + ppid if ppid else ""
    else:  # auto
        key = ("ses:" + session) if session else ("pgid:" + pgid) if pgid else ("ppid:" + ppid) if ppid else ""
    if not key:
        key = "(不明)"

    ts_raw = obj.get("ts", obj.get("timestamp"))
    ts = float(ts_raw) if isinstance(ts_raw, (int, float)) and not isinstance(ts_raw, bool) else None

    return ExecEvent(ts, host, key, parent_name, proc, cmd, classify(proc, cmd), line_no)


def find_bursts(events: list[ExecEvent], window_seconds: int, min_categories: int) -> list[dict]:
    """(host, group_key)ごとに、時間窓内で異なるカテゴリが min_categories 以上そろった区間を探す。
    1グループにつき、閾値に達した窓のうち最も多くのカテゴリがそろった窓を1件として報告する。"""
    by_group: dict[tuple[str, str], list[ExecEvent]] = defaultdict(list)
    for ev in events:
        if ev.categories:
            by_group[(ev.host, ev.group_key)].append(ev)

    hits = []
    for (host, key), evs in by_group.items():
        if any(e.ts is None for e in evs):
            # タイムスタンプが無い/混在するグループは全体を1つの窓とみなす
            cats = set().union(*(e.categories for e in evs))
            if len(cats) >= min_categories:
                hits.append({"host": host, "group": key, "categories": cats, "span": None,
                             "events": len(evs), "first_line": min(e.line_no for e in evs)})
            continue
        evs.sort(key=lambda e: e.ts)
        counts: dict[str, int] = defaultdict(int)
        left = 0
        best = None
        for right, ev in enumerate(evs):
            for c in ev.categories:
                counts[c] += 1
            while ev.ts - evs[left].ts > window_seconds:
                for c in evs[left].categories:
                    counts[c] -= 1
                    if counts[c] == 0:
                        del counts[c]
                left += 1
            if len(counts) >= min_categories and (best is None or len(counts) > len(best["categories"])):
                best = {"host": host, "group": key, "categories": set(counts),
                        "span": ev.ts - evs[left].ts, "events": right - left + 1,
                        "first_line": evs[left].line_no}
        if best:
            hits.append(best)
    return hits


def scan_log(log_path: str, group_by: str, allow_parents: set[str]) -> tuple[list[ExecEvent], int, str | None]:
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError as exc:
        return [], 0, "%s の読み取りに失敗しました: %s" % (log_path, exc)

    events = []
    for i, line in enumerate(lines, start=1):
        ev = parse_jsonl_line(line, i, group_by)
        if not ev:
            continue
        if allow_parents and _base_name(ev.parent_name) in allow_parents:
            continue
        events.append(ev)
    return events, len(lines), None


def print_report(hits: list[dict], total_lines: int, log_path: str, window_seconds: int, min_categories: int) -> None:
    print("対象ログ: %s (%d行)  時間窓=%d秒  閾値=%d種類以上" % (log_path, total_lines, window_seconds, min_categories))
    print("-" * 60)
    if not hits:
        print("R40(ローカル権限昇格の列挙バースト)相当のパターンは見つかりませんでした。")
        return
    print("%d 件のグループでR40相当のパターンが見つかりました:\n" % len(hits))
    for h in sorted(hits, key=lambda h: -len(h["categories"])):
        span = "時刻なし" if h["span"] is None else "%d秒間" % int(h["span"])
        print(
            "  [R40] host=%s group=%s: %s に %d 種類の列挙(%s)、イベント%d件(行 %d〜)"
            % (h["host"] or "(不明)", h["group"], span, len(h["categories"]),
               ", ".join(sorted(h["categories"])), h["events"], h["first_line"])
        )
    print("\n※ 単体では侵害の確証にはならない。R21(説明のつかないroot遷移)・R5(永続化)・"
          "R10(メタデータの資格情報)と同じホスト・時間帯で重なるかを確認すること。")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--log-path", required=True, help="プロセス実行(execve)イベントのログ(JSON Lines)")
    parser.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS,
                        help="スライディング時間窓(秒、既定%d)" % DEFAULT_WINDOW_SECONDS)
    parser.add_argument("--min-categories", type=int, default=DEFAULT_MIN_CATEGORIES,
                        help="時間窓内の異なるカテゴリ数の閾値(既定%d、これ以上で検知)" % DEFAULT_MIN_CATEGORIES)
    parser.add_argument("--group-by", choices=("auto", "session", "pgid", "parent"), default="auto",
                        help="束ね方(既定auto: session_id → process_group_id → parent_process_id)")
    parser.add_argument("--allow-parent", action="append", default=[],
                        help="除外する親プロセス名(正規の監査ツール等。複数回指定可。例: lynis)")
    args = parser.parse_args()

    if args.min_categories < 1 or args.window_seconds < 1:
        print("--min-categories と --window-seconds は1以上にしてください。", file=sys.stderr)
        return 2

    allow = {a.rsplit("/", 1)[-1].lower() for a in args.allow_parent}
    events, total_lines, err = scan_log(args.log_path, args.group_by, allow)
    if err:
        print(err, file=sys.stderr)
        return 2

    hits = find_bursts(events, args.window_seconds, args.min_categories)
    print_report(hits, total_lines, args.log_path, args.window_seconds, args.min_categories)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
