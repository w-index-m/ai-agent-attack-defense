#!/usr/bin/env python3
"""shell_socket_check: プロセスとファイル記述子(fd)・ソケットの対応を見て、R38(ネットワーク
ソケットにつながった対話シェル=リバースシェルの形)相当のパターンを確認する(確認専用、読み取りのみ)。

背景:
  - `security-scan/detections/sigma/r38_interactive_shell_stdio_on_socket.yml`は、Sigmaの
    process_creationで書ける範囲(Web/PHP配下の `sh -i` 等)だけを持つ。fdとソケットの対応は
    Sigmaでは書けないので、こちらで見る。
  - 形は2つある:
      1. 直結型(R38-direct): シェルの標準入力/出力が、そのままTCPソケット
         (`bash -i >& /dev/tcp/...`、`nc -e /bin/sh` など)。
      2. パイプ中継型(R38-relay): 対話シェル(-i)の標準入力/出力はパイプで、そのパイプの
         反対側を持つ別プロセスが外部へのTCPソケットを持っている。
         pentestmonkey の php-reverse-shell はこちら: proc_open() でシェルをパイプ付きで起動し、
         PHPプロセスがパイプとソケットの間でバイトを中継する。**直結型だけを見るとこのツールは
         見逃す**ので、両方を判定する。

入力:
  --log-path  JSON Lines。2種類の行を混在できる(EDR/osquery等のスナップショットを想定した形)。
      プロセス行: {"pid":123,"ppid":1,"image":"/bin/sh","cmdline":"/bin/sh -i",
                  "fds":{"0":"pipe:[555]","1":"pipe:[556]","3":"socket:[777]"}}
      ソケット行: {"kind":"socket","inode":777,"proto":"tcp","remote_ip":"203.0.113.10",
                  "remote_port":4444,"state":"ESTABLISHED"}
  --live      このホストの /proc を読む(読み取りのみ。権限のないプロセスのfdは見えない)。

判定:
  - シェル = イメージ名の末尾が sh/bash/dash/zsh/ksh/ash
  - R38-direct: シェルの fd 0 か 1 が、外部(非プライベート)宛てで確立済みのTCPソケット
  - R38-relay : -i 付きシェルの fd 0 か 1 がパイプで、同じパイプのもう一方の端を持つ別プロセスが、
                外部宛てで確立済みのTCPソケットを持つ(祖先がソケットを持つだけでは数えない)
                (端末(pty)につながったシェルは対象外。sshd/dropbear/mosh-server は中継役に数えない)
  - 中継役か4階層までの祖先に php-fpm/php/apache2/httpd/lighttpd/nginx があれば「Web/PHP文脈」と添える
  - --include-loopback でループバック/プライベート宛ても対象(ラボの自己確認用)

安全のための制限: ファイル(ログまたは /proc)を読むだけ。ネットワーク通信・プロセス操作はしない。

終了コード: 0(ヒット無し) / 1(ヒット有り) / 2(読み取り失敗)。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import struct
import sys
from dataclasses import dataclass, field

SHELL_NAMES = {"sh", "bash", "dash", "zsh", "ksh", "ash"}
WEB_SUFFIXES = ("/php-fpm", "/php-fpm7", "/php-fpm8", "/php", "/php-cgi", "/httpd", "/apache2",
                "/lighttpd", "/nginx")
ANCESTOR_DEPTH = 4
# 正規のリモートログインの中継役。これらがソケットを持ち、配下に対話シェルがあるのは普通なので、
# パイプ中継型の「中継役」としては数えない(直結型の判定には影響しない)。
REMOTE_LOGIN_DAEMONS = {"sshd", "sshd-session", "dropbear", "mosh-server"}
_FD_RE = re.compile(r"^(socket|pipe):\[(\d+)\]$")

# R37(r37_webserver_php_outbound_callback.yml)の filter_private と同じ範囲。Pythonの is_private は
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
class Proc:
    pid: int
    ppid: int | None
    image: str
    cmdline: str
    fds: dict[int, tuple[str, int]] = field(default_factory=dict)  # fd -> (kind, inode)


@dataclass
class Sock:
    inode: int
    remote_ip: str
    remote_port: int | None
    state: str


def _shell(p: Proc) -> bool:
    return os.path.basename(p.image) in SHELL_NAMES


def _interactive(p: Proc) -> bool:
    # "-i" 単独、または "-li" "-il" のように i を含む短いオプションの束
    for tok in p.cmdline.split()[1:]:
        if tok.startswith("-") and not tok.startswith("--") and "i" in tok[1:]:
            return True
        if tok == "-c":
            break
    return False


def _web(p: Proc) -> bool:
    return p.image.endswith(WEB_SUFFIXES)


def _external(s: Sock, include_loopback: bool) -> bool:
    if s.state.upper() not in ("ESTABLISHED", "01"):
        return False
    if include_loopback:
        return True
    try:
        a = ipaddress.ip_address(s.remote_ip)
    except ValueError:
        return False
    return not (a.is_unspecified or _in_private(a))


# ---------------------------------------------------------------- 入力: JSON Lines
def load_jsonl(path: str) -> tuple[dict[int, Proc], dict[int, Sock]]:
    procs: dict[int, Proc] = {}
    socks: dict[int, Sock] = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(o, dict):
                continue
            if o.get("kind") == "socket":
                try:
                    socks[int(o["inode"])] = Sock(int(o["inode"]), str(o.get("remote_ip", "")),
                                                  o.get("remote_port"), str(o.get("state", "")))
                except (KeyError, TypeError, ValueError):
                    pass
                continue
            try:
                pid = int(o["pid"])
            except (KeyError, TypeError, ValueError):
                continue
            fds: dict[int, tuple[str, int]] = {}
            for k, v in (o.get("fds") or {}).items():
                m = _FD_RE.match(str(v))
                if m:
                    try:
                        fds[int(k)] = (m.group(1), int(m.group(2)))
                    except ValueError:
                        pass
            ppid = o.get("ppid")
            procs[pid] = Proc(pid, int(ppid) if isinstance(ppid, int) else None,
                              str(o.get("image", "")), str(o.get("cmdline", "")), fds)
    return procs, socks


# ---------------------------------------------------------------- 入力: /proc(読み取りのみ)
def _hex_ip(h: str) -> str:
    if len(h) == 8:
        return socket.inet_ntop(socket.AF_INET, struct.pack("<I", int(h, 16)))
    raw = bytes.fromhex(h)
    words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, words)


def _read_net_tcp(path: str, socks: dict[int, Sock]) -> None:
    try:
        with open(path) as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) < 10:
                    continue
                rip, rport = parts[2].split(":")
                inode = int(parts[9])
                if inode == 0:
                    continue
                socks[inode] = Sock(inode, _hex_ip(rip), int(rport, 16),
                                    "ESTABLISHED" if parts[3] == "01" else parts[3])
    except OSError:
        pass


def load_live() -> tuple[dict[int, Proc], dict[int, Sock]]:
    procs: dict[int, Proc] = {}
    socks: dict[int, Sock] = {}
    seen_ns: set[str] = set()
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        base = "/proc/%d" % pid
        try:
            with open(base + "/cmdline", "rb") as f:
                argv = [a.decode(errors="replace") for a in f.read().split(b"\0") if a]
            with open(base + "/stat") as f:
                stat = f.read()
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        try:
            image = os.readlink(base + "/exe")
        except OSError:
            image = argv[0] if argv else ""
        fds: dict[int, tuple[str, int]] = {}
        try:
            for fd in os.listdir(base + "/fd"):
                try:
                    m = _FD_RE.match(os.readlink("%s/fd/%s" % (base, fd)))
                except OSError:
                    continue
                if m:
                    fds[int(fd)] = (m.group(1), int(m.group(2)))
        except OSError:
            pass
        procs[pid] = Proc(pid, ppid, image, " ".join(argv), fds)
        try:
            ns = os.readlink(base + "/ns/net")
        except OSError:
            ns = "self"
        if ns not in seen_ns:
            seen_ns.add(ns)
            _read_net_tcp(base + "/net/tcp", socks)
            _read_net_tcp(base + "/net/tcp6", socks)
    return procs, socks


# ---------------------------------------------------------------- 判定
def _ext_socket_of(p: Proc, socks: dict[int, Sock], include_loopback: bool) -> Sock | None:
    for kind, ino in p.fds.values():
        if kind == "socket" and ino in socks and _external(socks[ino], include_loopback):
            return socks[ino]
    return None


def analyze(procs: dict[int, Proc], socks: dict[int, Sock], include_loopback: bool) -> list[dict]:
    pipe_holders: dict[int, list[int]] = {}
    for p in procs.values():
        for kind, ino in p.fds.values():
            if kind == "pipe":
                pipe_holders.setdefault(ino, []).append(p.pid)

    hits = []
    for p in procs.values():
        if not _shell(p):
            continue
        stdio = [p.fds.get(0), p.fds.get(1)]
        # 1. 直結型
        for ent in stdio:
            if ent and ent[0] == "socket" and ent[1] in socks and _external(socks[ent[1]], include_loopback):
                s = socks[ent[1]]
                hits.append({"tag": "R38-direct", "shell": p, "via": None, "sock": s,
                             "web": _web(p) or _web_ancestor(p, procs)})
                break
        else:
            # 2. パイプ中継型(対話シェルのみ)
            if not _interactive(p):
                continue
            pipes = [ent[1] for ent in stdio if ent and ent[0] == "pipe"]
            if not pipes:  # 端末(pty)等につながった普通の対話シェルは対象外
                continue
            # 中継役は「同じパイプのもう一方の端を持つプロセス」だけに限る。祖先プロセスがソケットを
            # 持つだけでは数えない(IDEのAIエージェントやCIランナーのように、HTTPSでつながったまま
            # 配下で sh -i を動かす正規のプロセスを誤検知したため。live_selftest で確認、2026-12-27)。
            candidates: list[Proc] = []
            for ino in pipes:
                candidates += [procs[x] for x in pipe_holders.get(ino, []) if x != p.pid]
            for c in candidates:
                if os.path.basename(c.image) in REMOTE_LOGIN_DAEMONS:
                    continue
                s = _ext_socket_of(c, socks, include_loopback)
                if s:
                    hits.append({"tag": "R38-relay", "shell": p, "via": c, "sock": s,
                                 "web": _web(c) or _web_ancestor(p, procs)})
                    break
    return hits


def _web_ancestor(p: Proc, procs: dict[int, Proc]) -> bool:
    cur, depth = p, 0
    while cur.ppid in procs and depth < ANCESTOR_DEPTH:
        cur = procs[cur.ppid]
        if _web(cur):
            return True
        depth += 1
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--log-path", help="プロセス/ソケットのスナップショット(JSON Lines)")
    src.add_argument("--live", action="store_true", help="このホストの /proc を読む(読み取りのみ)")
    ap.add_argument("--include-loopback", action="store_true",
                    help="ループバック/プライベート宛てのソケットも対象にする(ラボの自己確認用)")
    args = ap.parse_args()

    try:
        procs, socks = load_live() if args.live else load_jsonl(args.log_path)
    except OSError as exc:
        print("入力の読み取りに失敗しました: %s" % exc, file=sys.stderr)
        return 2

    hits = analyze(procs, socks, args.include_loopback)
    print("対象: %s (プロセス %d 件、TCPソケット %d 件)" % (
        "/proc(live)" if args.live else args.log_path, len(procs), len(socks)))
    print("-" * 60)
    if not hits:
        print("R38(ソケットにつながった対話シェル)相当のパターンは見つかりませんでした。")
        return 0
    print("%d 件のシェルでR38相当のパターンが見つかりました:\n" % len(hits))
    for h in hits:
        sh, s = h["shell"], h["sock"]
        via = " (中継: pid %d %s)" % (h["via"].pid, h["via"].image) if h["via"] else ""
        web = " [Web/PHP文脈]" if h["web"] else ""
        print("  [%s] pid %d %r -> %s:%s%s%s" % (h["tag"], sh.pid, sh.cmdline, s.remote_ip, s.remote_port, via, web))
    return 1


if __name__ == "__main__":
    sys.exit(main())
