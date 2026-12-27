#!/usr/bin/env python3
"""gtfobins_shell_escape_check: プロセス実行ログを読み、R41(GTFOBins型のシェル脱出・権限昇格)
相当のパターンを確認する(確認専用、読み取りのみ)。

何を見るか:
  find・vim・less・awk・gdb・nmap などの「正規の」バイナリ(GTFOBins で Shell/Reverse shell の
  機能があると載っているもの)が、対話シェル(/bin/sh・bash 等)を起動したこと。
  ふだんの使い方では、これらのツールが「引数なしのむき出しのシェル」を起動することはまれ。
  起動したシェルが `sh -c "make"` のようにコマンドやスクリプトを渡されている場合は、正規の
  利用(ビルド・フック・ページャの外部コマンド等)として数えない。

確度を上げる文脈(どれか1つでも当てはまれば high):
  - sudo 経由: シェルの祖父母(またはそれより上の祖先)が sudo / doas / pkexec / run0(T1548.003)
  - SUID/SGID 経由: 親バイナリに SUID/SGID が付いている、または親の実効UIDが実UIDと違う、
    またはシェルの実効UIDが0で実UIDが0でない(T1548.001)
  - capabilities 経由: 親バイナリに cap_setuid 等の危険な capabilities が付いている(T1548.001)
  - 制限シェルからの脱出: 祖先に rbash / rksh / rzsh / lshell(または bash -r)がいる(報告は
    medium のまま、文脈として表示)

親バイナリの一覧(security-scan/gtfobins-shell-binaries.json):
  - core: 権限の文脈がなくても報告する(medium)
  - context_only: sudo/SUID/capabilities の文脈がある時だけ報告する(env・nohup・timeout・tmux・
    python・make・git など、普段から正規にシェルを起動するもの)

対応するログ形式(JSON Lines。1行=1つのプロセス起動イベント。auditd や Sysmon for Linux 等から):
  - 子: `image`/`process_name`/`Image`、`command_line`/`cmdline`/`CommandLine`(文字列か argv の配列)
  - 親: `parent_image`/`parent_process_name`/`ParentImage`
  - 祖先: `grandparent_image`/`GrandparentImage`、または `ancestors`(近い順のパスの配列)。
    無い場合は、同じログ内の `pid`/`parent_process_id`(`ppid`)をたどって補う
  - 権限: `uid`・`euid`(子シェル側)、`parent_uid`・`parent_euid`、`parent_setuid`・`parent_setgid`
    (真偽値)、`parent_caps`(文字列か配列)、`user`/`user_name`/`auid_name`(許可リスト用)

閾値・許可リスト:
  --min-level high      : sudo/SUID/capabilities の文脈があるものだけ報告する
  --allow-parent vim    : 親バイナリ名で除外(繰り返し指定可)
  --allow-user alice    : ユーザー名で除外(繰り返し指定可)
  --allowlist-file F    : 1行1件で `parent:vim` / `user:alice`(# 以降はコメント)
  --binaries F          : 親バイナリ一覧の JSON を差し替える

安全のための制限:
  - **ログファイルを読むだけ**。プロセスの起動・停止、ネットワーク通信は一切しない。

終了コード: 0=該当なし、1=該当あり、2=読み取り失敗

使用例:
  python3 scripts/gtfobins_shell_escape_check.py --log-path exec.jsonl
  python3 scripts/gtfobins_shell_escape_check.py --log-path exec.jsonl --min-level high --allow-user opsadmin
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARIES = ROOT / "security-scan" / "gtfobins-shell-binaries.json"

LEVELS = {"medium": 1, "high": 2}

# `sh -c "exec sh 0<&2 1>&2"` のような、シェルを起動するだけの -c の中身で許す飾り
REDIRECT_RE = re.compile(r"^\d*(>>|<<|<>|[<>])&?\d*-?$")
SHELL_FLAG_RE = re.compile(r"^-[ilps]+$")
LONG_FLAGS = {"--login", "--interactive", "--norc", "--noprofile", "--posix"}
COMMAND_SEPARATORS = {";", "&&", "||", "exec"}


@dataclass
class Event:
    line_no: int
    pid: str
    ppid: str
    image: str
    argv: list[str] | None
    parent_image: str
    ancestors: list[str]
    uid: int | None
    euid: int | None
    parent_uid: int | None
    parent_euid: int | None
    parent_setuid: bool
    parent_setgid: bool
    parent_caps: str
    user: str
    raw: dict = field(repr=False, default_factory=dict)


def base_name(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def strip_version(name: str) -> str:
    """python3.11 -> python3、php8.2 -> php、gcc-12 -> gcc のように版数を落とす。"""
    return re.sub(r"(-\d[\d.]*|\d+\.[\d.]*|\d+)$", "", name)


def name_in(name: str, names: set[str]) -> str | None:
    # vim.basic / vim.tiny(Debian の alternatives)のような「名前.種類」も元の名前で見る
    head = name.split(".", 1)[0]
    for cand in (name, strip_version(name), strip_version(strip_version(name)), head, strip_version(head)):
        if cand in names:
            return cand
    return None


def _int(v) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().lstrip("-").isdigit():
        return int(v.strip())
    return None


def _truthy(v) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in ("true", "1", "yes", "y")
    if isinstance(v, int):
        return v != 0
    return False


def _argv(v) -> list[str] | None:
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return v or None
    if isinstance(v, str) and v.strip():
        try:
            return shlex.split(v)
        except ValueError:
            return v.split()
    return None


def parse_line(line: str, line_no: int) -> Event | None:
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    image = obj.get("image") or obj.get("process_name") or obj.get("Image")
    if not isinstance(image, str) or not image:
        return None
    ancestors = obj.get("ancestors")
    if not isinstance(ancestors, list):
        ancestors = []
    ancestors = [a for a in ancestors if isinstance(a, str)]
    gp = obj.get("grandparent_image") or obj.get("GrandparentImage")
    if isinstance(gp, str) and gp and not ancestors:
        ancestors = [gp]
    caps = obj.get("parent_caps") or obj.get("ParentFileCapabilities") or ""
    if isinstance(caps, list):
        caps = ",".join(str(c) for c in caps)
    return Event(
        line_no=line_no,
        pid=str(obj.get("pid") or obj.get("process_id") or ""),
        ppid=str(obj.get("parent_process_id") or obj.get("ppid") or ""),
        image=image,
        argv=_argv(obj.get("command_line") or obj.get("cmdline") or obj.get("CommandLine") or obj.get("argv")),
        parent_image=str(obj.get("parent_image") or obj.get("parent_process_name") or obj.get("ParentImage") or ""),
        ancestors=ancestors,
        uid=_int(obj.get("uid", obj.get("RealUserId"))),
        euid=_int(obj.get("euid", obj.get("EffectiveUserId"))),
        parent_uid=_int(obj.get("parent_uid")),
        parent_euid=_int(obj.get("parent_euid")),
        parent_setuid=_truthy(obj.get("parent_setuid", obj.get("ParentFileSetuid"))),
        parent_setgid=_truthy(obj.get("parent_setgid", obj.get("ParentFileSetgid"))),
        parent_caps=str(caps).lower(),
        user=str(obj.get("user") or obj.get("user_name") or obj.get("auid_name") or obj.get("User") or ""),
        raw=obj,
    )


def is_bare_interactive_shell(argv: list[str] | None, shells: set[str]) -> bool | None:
    """シェルが「何も渡されずに」起動されたか。None=コマンドラインが無く判断できない。

    True になる例: `/bin/sh`、`bash -p`、`sh -i`、`sh -`、`sh -c /bin/sh`、`sh -c "exec bash -i 0<&1"`
    False になる例: `sh -c make`、`bash ./job.sh`、`sh -c "exec ./prog"`(gdb の起動の仕方)
    """
    if not argv:
        return None
    if base_name(argv[0]).lstrip("-") not in shells:
        return False
    args = argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a in LONG_FLAGS or a == "-":
            i += 1
            continue
        if a.startswith("-") and not a.startswith("--") and "c" in a[1:] and re.fullmatch(r"-[ilpsc]+", a):
            payload = args[i + 1] if i + 1 < len(args) else ""
            return _payload_is_shell(payload, shells) and i + 2 >= len(args)
        if SHELL_FLAG_RE.match(a):
            i += 1
            continue
        return False  # スクリプトのパスや、その他の引数
    return True


def _payload_is_shell(payload: str, shells: set[str]) -> bool:
    try:
        toks = shlex.split(payload)
    except ValueError:
        toks = payload.split()
    rest = []
    for t in toks:
        t = t.strip()
        if not t or t in COMMAND_SEPARATORS or REDIRECT_RE.match(t) or SHELL_FLAG_RE.match(t):
            continue
        rest.append(t)
    return len(rest) == 1 and base_name(rest[0]) in shells


@dataclass
class Finding:
    level: str
    contexts: list[str]
    techniques: list[str]
    event: Event
    parent_name: str

    def render(self) -> str:
        ctx = "・".join(self.contexts) if self.contexts else "権限の文脈なし"
        cmd = " ".join(self.event.argv) if self.event.argv else "(コマンドライン不明)"
        user = (" user=%s" % self.event.user) if self.event.user else ""
        return "[R41] %s %s がシェルを起動: %s(文脈: %s / %s%s、行 %d)" % (
            self.level, self.parent_name, cmd, ctx, ", ".join(self.techniques), user, self.event.line_no)


def load_binaries(path: Path) -> dict:
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    return {k: set(v) for k, v in d.items() if isinstance(v, list)}


def load_allowlist(path: str | None) -> tuple[set[str], set[str]]:
    parents, users = set(), set()
    if not path:
        return parents, users
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line.startswith("parent:"):
                parents.add(line[7:].strip().lower())
            elif line.startswith("user:"):
                users.add(line[5:].strip())
    return parents, users


def ancestors_of(ev: Event, by_pid: dict[str, Event]) -> list[list[str]]:
    """親より上の祖先(近い順)を argv の形で返す。ログに `ancestors` が無ければ、
    pid/ppid をたどって補う(`ancestors` の各要素は "bash -r" のように引数つきでもよい)。"""
    if ev.ancestors:
        return [_argv(a) or [a] for a in ev.ancestors]
    chain, seen = [], set()
    parent = by_pid.get(ev.ppid)
    # parent は「親プロセスの起動イベント」。その親(=祖父母)から上をたどる
    cur = by_pid.get(parent.ppid) if parent else None
    while cur and cur.pid not in seen and len(chain) < 16:
        seen.add(cur.pid)
        chain.append([cur.image] + (cur.argv[1:] if cur.argv else []))
        cur = by_pid.get(cur.ppid)
    if parent and not chain and parent.parent_image:
        chain.append([parent.parent_image])
    return chain


def classify(ev: Event, by_pid: dict[str, Event], bins: dict) -> Finding | None:
    shells = bins["child_shells"]
    if base_name(ev.image) not in shells:
        return None
    pname = base_name(ev.parent_image)
    if not pname or pname in shells:
        return None
    core = name_in(pname, bins["core"])
    ctx_only = name_in(pname, bins["context_only"])
    if not core and not ctx_only:
        return None

    bare = is_bare_interactive_shell(ev.argv, shells)
    if bare is False:
        return None

    parent_ev = by_pid.get(ev.ppid)
    anc = ancestors_of(ev, by_pid)
    anc_names = [base_name(a[0]) for a in anc]

    contexts, techniques = [], ["T1059.004"]
    if any(a in bins["elevators"] for a in anc_names):
        contexts.append("sudo経由")
        techniques.append("T1548.003")

    p_uid = ev.parent_uid if ev.parent_uid is not None else (parent_ev.uid if parent_ev else None)
    p_euid = ev.parent_euid if ev.parent_euid is not None else (parent_ev.euid if parent_ev else None)
    suid = (ev.parent_setuid or ev.parent_setgid
            or (p_uid is not None and p_euid is not None and p_uid != p_euid)
            or (ev.euid == 0 and ev.uid is not None and ev.uid != 0))
    if suid:
        contexts.append("SUID/SGID経由")
    if ev.parent_caps and any(c in ev.parent_caps for c in bins["risky_capabilities"]):
        contexts.append("capabilities経由")
    if (suid or "capabilities経由" in contexts) and "T1548.001" not in techniques:
        techniques.append("T1548.001")

    restricted = any(
        base_name(a[0]) in bins["restricted_shells"]
        or (base_name(a[0]) in shells and ("-r" in a[1:] or "--restricted" in a[1:]))
        for a in anc
    )
    if restricted:
        contexts.append("制限シェルからの脱出")

    elevated = any(c in contexts for c in ("sudo経由", "SUID/SGID経由", "capabilities経由"))
    if ctx_only and not core and not elevated:
        return None
    if bare is None and not elevated:
        return None  # コマンドラインが無く、権限の文脈も無いものは報告しない
    level = "high" if elevated else "medium"
    return Finding(level, contexts, techniques, ev, core or ctx_only)


def scan_log(log_path: str, bins: dict, min_level: str, allow_parents: set[str], allow_users: set[str]):
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError as exc:
        return [], 0, "%s の読み取りに失敗しました: %s" % (log_path, exc)
    events = [e for e in (parse_line(l, i) for i, l in enumerate(lines, start=1)) if e]
    by_pid = {e.pid: e for e in events if e.pid}
    findings = []
    for ev in events:
        fnd = classify(ev, by_pid, bins)
        if not fnd:
            continue
        if LEVELS[fnd.level] < LEVELS[min_level]:
            continue
        if fnd.parent_name in allow_parents or base_name(ev.parent_image) in allow_parents:
            continue
        if ev.user and ev.user in allow_users:
            continue
        findings.append(fnd)
    return findings, len(lines), None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--log-path", required=True, help="プロセス実行イベントのログ(JSON Lines)")
    parser.add_argument("--min-level", choices=sorted(LEVELS), default="medium",
                        help="この確度以上だけ報告する(既定 medium。high=sudo/SUID/capabilities の文脈ありのみ)")
    parser.add_argument("--allow-parent", action="append", default=[], help="除外する親バイナリ名(繰り返し可)")
    parser.add_argument("--allow-user", action="append", default=[], help="除外するユーザー名(繰り返し可)")
    parser.add_argument("--allowlist-file", help="1行1件で parent:NAME / user:NAME")
    parser.add_argument("--binaries", default=str(DEFAULT_BINARIES), help="親バイナリ一覧の JSON")
    args = parser.parse_args()

    try:
        bins = load_binaries(Path(args.binaries))
        fp, fu = load_allowlist(args.allowlist_file)
    except (OSError, json.JSONDecodeError) as exc:
        print("設定ファイルの読み取りに失敗しました: %s" % exc, file=sys.stderr)
        return 2
    allow_parents = {p.lower() for p in args.allow_parent} | fp
    allow_users = set(args.allow_user) | fu

    findings, total, err = scan_log(args.log_path, bins, args.min_level, allow_parents, allow_users)
    if err:
        print(err, file=sys.stderr)
        return 2
    print("対象ログ: %s (%d行)" % (args.log_path, total))
    print("-" * 60)
    if not findings:
        print("R41(GTFOBins型のシェル脱出・権限昇格)相当のパターンは見つかりませんでした。")
        return 0
    print("%d 件のパターンが見つかりました:\n" % len(findings))
    for f in findings:
        print("  %s" % f.render())
    return 1


if __name__ == "__main__":
    sys.exit(main())
