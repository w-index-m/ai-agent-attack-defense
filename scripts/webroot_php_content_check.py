#!/usr/bin/env python3
"""webroot_php_content_check: Webルート配下の .php の「中身」を見て、R39(外向きソケット+
プロセス実行+シェルの組み合わせ=PHPリバースシェルの形)相当のファイルを確認する
(確認専用、読み取りのみ)。R8(placement)の内容検査による強化版。

背景:
  - R8(placement)は「Webルート配下に実行可能なファイルが書かれた」ことだけを見るので、CMSの
    プラグイン更新などの正規の書き込みと区別しにくい。R39は中身に、
      (a) 外向きソケットを開く関数  fsockopen / pfsockopen / stream_socket_client / socket_connect
      (b) プロセスを起動する関数    proc_open / popen / exec / shell_exec / system / passthru / pcntl_exec
      (c) シェルのパスか対話フラグ   /bin/sh / /bin/bash / sh -i / bash -i
    の3つが揃っているかを見る。pentestmonkey の php-reverse-shell はこの3つを全部持つ
    (fsockopen・proc_open・"/bin/sh -i")。
  - (a)+(b) だけでは判定しない(参考表示のみ)。メール送信ライブラリのように、正規のコードでも
    ソケットとプロセス起動の両方を持つことがあるため。
  - Sigma(file_event)はファイルの中身を読めないので、`r39_webroot_php_socket_exec_content.yml`
    は「Web/PHPプロセス自身が .php を書いた」という書き込み主体の部分だけを持つ。

入力:
  --log-path  JSON Lines のファイルイベント。`target_file`/`TargetFilename`/`path` と、中身の
              先頭部分 `content`(文字列)または `content_b64`(base64)を持つ行を見る
              (中身を持たない行は判定できないので数えるだけ)。Webルート判定はSigmaと同じパス。
  --root DIR  DIR を Webルートとみなし、配下の .php 系ファイルを読み取り専用で走査する。

対象拡張子: .php .phtml .php5 .php7 .phar

限界: 文字列の連結・base64/gzip等で難読化された関数名は拾わない(素の関数名だけを見る)。

安全のための制限: ファイルを読むだけ。実行・変更・ネットワーク通信は一切しない。

終了コード: 0(ヒット無し) / 1(ヒット有り) / 2(読み取り失敗)。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys

PHP_EXTS = (".php", ".phtml", ".php5", ".php7", ".phar")
# r8 / r39 の selection_root と同じ
WEBROOT_MARKERS = ("/var/www/", "/usr/share/nginx/", "/webapps/", "/htdocs/", "/wwwroot/")
MAX_BYTES = 2 * 1024 * 1024

SOCKET_RE = re.compile(r"\b(fsockopen|pfsockopen|stream_socket_client|socket_connect)\b", re.I)
EXEC_RE = re.compile(r"(?<!->)(?<!::)\b(proc_open|popen|shell_exec|passthru|pcntl_exec|system|exec)\s*\(", re.I)
SHELL_RE = re.compile(r"(/bin/(ba|da|z)?sh\b|\b(ba)?sh\s+-i\b)", re.I)


def inspect(text: str) -> dict:
    s = sorted({m.group(1).lower() for m in SOCKET_RE.finditer(text)})
    e = sorted({m.group(1).lower() for m in EXEC_RE.finditer(text)})
    h = sorted({m.group(0) for m in SHELL_RE.finditer(text)})
    if s and e and h:
        level = "R39"
    elif s and e:
        level = "partial"
    else:
        level = None
    return {"level": level, "socket": s, "exec": e, "shell": h}


def _decode(obj: dict) -> str | None:
    if isinstance(obj.get("content"), str):
        return obj["content"]
    if isinstance(obj.get("content_b64"), str):
        try:
            return base64.b64decode(obj["content_b64"]).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError):
            return None
    return None


def scan_log(path: str):
    results, no_content = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    for i, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(o, dict):
            continue
        target = o.get("target_file") or o.get("TargetFilename") or o.get("path")
        if not isinstance(target, str) or not target.lower().endswith(PHP_EXTS):
            continue
        if not any(m in target for m in WEBROOT_MARKERS):
            continue
        text = _decode(o)
        if text is None:
            no_content += 1
            continue
        r = inspect(text)
        if r["level"]:
            r.update(target=target, writer=o.get("process_name") or o.get("Image") or "", where="行 %d" % i)
            results.append(r)
    return results, len(lines), no_content


def scan_root(root: str):
    results, count = [], 0
    for dirpath, _dirs, files in os.walk(root, followlinks=False):
        for name in files:
            if not name.lower().endswith(PHP_EXTS):
                continue
            full = os.path.join(dirpath, name)
            try:
                if os.path.islink(full) or os.path.getsize(full) > MAX_BYTES:
                    continue
                with open(full, "rb") as f:
                    text = f.read().decode("utf-8", errors="replace")
            except OSError:
                continue
            count += 1
            r = inspect(text)
            if r["level"]:
                r.update(target=full, writer="", where="")
                results.append(r)
    return results, count


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--log-path", help="中身の先頭部分を含むファイルイベント(JSON Lines)")
    src.add_argument("--root", help="Webルートのディレクトリ(読み取り専用で走査)")
    args = ap.parse_args()

    try:
        if args.log_path:
            results, total, no_content = scan_log(args.log_path)
            print("対象ログ: %s (%d行、中身なしで判定できなかった .php イベント %d 件)" % (args.log_path, total, no_content))
        else:
            if not os.path.isdir(args.root):
                print("%s はディレクトリではありません" % args.root, file=sys.stderr)
                return 2
            results, total = scan_root(args.root)
            print("対象ディレクトリ: %s (.php系ファイル %d 件)" % (args.root, total))
    except OSError as exc:
        print("読み取りに失敗しました: %s" % exc, file=sys.stderr)
        return 2
    print("-" * 60)

    strong = [r for r in results if r["level"] == "R39"]
    partial = [r for r in results if r["level"] == "partial"]
    for r in strong:
        print("  [R39] %s %s%s" % (r["target"], ("(書き込み: %s) " % r["writer"]) if r["writer"] else "", r["where"]))
        print("        socket=%s exec=%s shell=%s" % (",".join(r["socket"]), ",".join(r["exec"]), ",".join(r["shell"])))
    for r in partial:
        print("  [参考: R39-partial] %s ソケット+プロセス起動はあるがシェル指定は無い(正規ライブラリでもあり得る) socket=%s exec=%s"
              % (r["target"], ",".join(r["socket"]), ",".join(r["exec"])))
    if not strong:
        print("R39(Webルートの .php に 外向きソケット+プロセス実行+シェル)相当のファイルは見つかりませんでした。")
        return 0
    print("\n%d 件のファイルでR39相当の組み合わせが見つかりました。書き込んだプロセス(R8/R39のSigma)・"
          "同時刻のR37(外向き接続)・R38(対話シェル)と突き合わせてください。" % len(strong))
    return 1


if __name__ == "__main__":
    sys.exit(main())
