#!/usr/bin/env python3
"""live_selftest: R38・R39 のチェッカーを、このホスト上に「痕跡の形だけ」を実際に作って確かめる
自己確認(手動実行用。CIでは走らせない)。リバースシェルは作らない。

作るもの(すべて数秒で片付ける):
  R39: 一時ディレクトリを Webルートに見立て、説明文のコメントだけからなる無害な .php を置き、
       `webroot_php_content_check.py --root` が R39 として拾うこと、正規ライブラリ風の
       .php は拾わないことを確かめる。
  R38: 127.0.0.1 の一時的な待ち受けに自分で接続し(ループバックのみ、外へは出ない)、
       (a) 直結型の形: `sh -c "sleep 4; true"` の標準入出力をそのソケットにする
       (b) パイプ中継型の形: ソケットを持つこのプロセスが、`sh -i` をパイプ付きで起動する
       どちらも、ソケットには1バイトも流さず、シェルにも何も入力しない(パイプは開いたまま
       何も書かず、最後に閉じる)。その状態で `shell_socket_check.py --live --include-loopback`
       を実行し、それぞれの pid が R38-direct / R38-relay として出ることを確かめる。
       比較のため、ソケットを持たない `sh -i`(パイプのみ)が出ないことも確かめる。

使い方: python3 -I security-scan/php-revshell-trace-lab/live_selftest.py
終了コード: 0(すべて期待どおり) / 1(期待と違った)
"""

from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


def run_checker(args: list[str]) -> tuple[int, str]:
    p = subprocess.run([sys.executable, "-I", *args], capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout + p.stderr


def check_r39() -> list[str]:
    errs = []
    with tempfile.TemporaryDirectory() as d:
        web = Path(d) / "var" / "www" / "html"
        (web / "uploads").mkdir(parents=True)
        (web / "uploads" / "avatar.php").write_text(
            "<?php\n// inert self-test text: fsockopen( then proc_open( \"/bin/sh -i\" )\n")
        (web / "vendor").mkdir()
        (web / "vendor" / "Mailer.php").write_text(
            "<?php\n// mail library text: stream_socket_client( and popen( '/usr/sbin/sendmail -t' )\n")
        (web / "index.php").write_text("<?php echo 'hello';\n")
        rc, out = run_checker([str(SCRIPTS / "webroot_php_content_check.py"), "--root", str(web)])
        if rc != 1 or "[R39]" not in out or "avatar.php" not in out:
            errs.append("R39: avatar.php が R39 として出なかった\n" + out)
        if "[R39]" in out and "Mailer.php" in out.split("[参考")[0]:
            errs.append("R39: Mailer.php を R39 と誤判定\n" + out)
    return errs


def check_r38() -> list[str]:
    errs = []
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    cli_a = socket.create_connection(("127.0.0.1", port))
    peer_a, _ = srv.accept()
    cli_b = socket.create_connection(("127.0.0.1", port))
    peer_b, _ = srv.accept()
    procs = []
    try:
        # (a) 直結型の形: 標準入出力がソケット。実行するのは固定の sleep だけ。
        direct = subprocess.Popen(["/bin/sh", "-c", "sleep 4; true"], stdin=cli_a.fileno(),
                                  stdout=cli_a.fileno(), stderr=subprocess.DEVNULL)
        procs.append(direct)
        # (b) パイプ中継型の形: このプロセスがソケット cli_b を持ったまま、sh -i をパイプ付きで起動。
        #     パイプには何も書かない(シェルは入力待ちのまま止まる)。
        relay = subprocess.Popen(["/bin/sh", "-i"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT)
        procs.append(relay)
        time.sleep(0.5)
        rc, out = run_checker([str(SCRIPTS / "shell_socket_check.py"), "--live", "--include-loopback"])
        if "[R38-direct] pid %d " % direct.pid not in out:
            errs.append("R38: 直結型(pid %d)が出なかった\n%s" % (direct.pid, out))
        if "[R38-relay] pid %d " % relay.pid not in out:
            errs.append("R38: パイプ中継型(pid %d)が出なかった\n%s" % (relay.pid, out))
        # ループバックを除外する既定設定では、どちらも出ないこと
        rc2, out2 = run_checker([str(SCRIPTS / "shell_socket_check.py"), "--live"])
        for p in (direct, relay):
            if "pid %d " % p.pid in out2:
                errs.append("R38: 既定設定(ループバック除外)で pid %d が出た\n%s" % (p.pid, out2))
    finally:
        for p in procs:
            if p.stdin:
                p.stdin.close()
            p.kill()
            p.wait()
        for s in (cli_a, peer_a, cli_b, peer_b, srv):
            s.close()

    # 比較: ソケットを持たないプロセスから起動した sh -i は出ないこと
    code = ("import subprocess,sys,time;"
            "p=subprocess.Popen(['/bin/sh','-i'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT);"
            "print(p.pid,flush=True);time.sleep(3);p.stdin.close();p.kill();p.wait()")
    holder = subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE, text=True)
    try:
        lonely_pid = int(holder.stdout.readline())
        time.sleep(0.5)
        rc, out = run_checker([str(SCRIPTS / "shell_socket_check.py"), "--live", "--include-loopback"])
        if "pid %d " % lonely_pid in out:
            errs.append("R38: ソケットを持たない親の sh -i (pid %d) を誤検知\n%s" % (lonely_pid, out))
    finally:
        holder.wait(timeout=10)
    return errs


def main() -> int:
    errs = check_r39() + check_r38()
    if errs:
        print("NG:\n" + "\n".join(errs))
        return 1
    print("OK: R39(--root)・R38(--live: 直結型/パイプ中継型/ソケットなし対照/ループバック除外)が期待どおり")
    return 0


if __name__ == "__main__":
    sys.exit(main())
