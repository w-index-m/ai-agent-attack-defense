#!/usr/bin/env python3
"""network_device_config_check: ネットワーク機器のエクスポート済み設定(running-config)を読み、
代表的な設定不備を洗い出す(確認専用・読み取りのみ)。

位置づけ: netcheck / zgrab2 / http_lite_banner が「外から見たポート/バナー」を調べるのに対し、
本スクリプトは、機器から取り出した設定テキスト(Cisco IOS 系の `show running-config` など)を
読み、平文管理・既定SNMPコミュニティ・リモート管理のACL欠如といった構成上の弱点を洗い出す。
機器には接続しない。各自が取り出した設定ファイルを読むだけ。

対象フォーマット: Cisco IOS / IOS-XE 系のテキスト設定を主に想定(他ベンダでも、同種の
キーワードがあれば拾う)。判定できない行は無視する。

確認するもの(代表的な不備。own-ID):
  - [NETCFG-TELNET]       vty で telnet を許可(transport input telnet / all)
  - [NETCFG-HTTP]         平文の HTTP 管理が有効(ip http server。https でなく)
  - [NETCFG-SNMP-DEFAULT] 既定の SNMP コミュニティ(public / private)
  - [NETCFG-VTY-NOACL]    vty(リモート管理)に access-class(ACL)が無い
  - [NETCFG-ENABLE-WEAK]  enable secret でなく enable password(弱い/平文寄り)
  - [NETCFG-PW-CLEARTEXT] service password-encryption が無い

確認専用: 設定変更・機器への接続・ログ書き換えは一切しない。渡されたテキストを読むだけ。

使い方:
    python3 scripts/network_device_config_check.py --config-path running-config.txt
    python3 scripts/network_device_config_check.py --config-path running-config.txt --out netcfg.sarif

終了コード: 何か見つかれば 1、無ければ 0、入力エラーは 2。
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json"
DRIVER = "network-device-config-check"


def assess(text):
    """設定テキスト全体から (lineno, tag, message) のリストを返す。"""
    lines = text.splitlines()
    findings = []
    has_enable_secret = any(re.match(r"\s*enable\s+secret\b", ln) for ln in lines)
    has_pw_encryption = any(re.match(r"\s*service\s+password-encryption\b", ln) for ln in lines)
    has_http_secure = any(re.search(r"ip\s+http\s+secure-server", ln) for ln in lines)

    in_vty = False
    vty_start = 0
    vty_has_acl = False
    vty_transport_bad = None

    def close_vty():
        nonlocal in_vty, vty_has_acl, vty_transport_bad
        if in_vty and not vty_has_acl:
            findings.append((vty_start, "NETCFG-VTY-NOACL",
                             "line vty にアクセス制御(access-class)が無く、どこからでもリモート管理が可能"))
        in_vty = False
        vty_has_acl = False
        vty_transport_bad = None

    for i, ln in enumerate(lines, 1):
        s = ln.strip()

        # vty ブロックの開始/終了(次のトップレベル行、または別の line で閉じる)
        if re.match(r"line\s+vty\b", s):
            close_vty()
            in_vty = True
            vty_start = i
            continue
        if in_vty and (not ln.startswith(" ") and s) and not re.match(r"line\s+vty\b", s):
            close_vty()

        if in_vty and re.search(r"access-class\s+\S+\s+in", s):
            vty_has_acl = True

        # telnet 許可
        if re.search(r"transport\s+input\s+(telnet|all)\b", s):
            findings.append((i, "NETCFG-TELNET",
                             "vty が telnet を許可(平文のリモート管理。ssh のみに制限すべき): %s" % s))

        # 平文 HTTP 管理
        if re.match(r"ip\s+http\s+server\b", s) and not has_http_secure:
            findings.append((i, "NETCFG-HTTP",
                             "平文の HTTP 管理が有効(ip http server)。https(secure-server)に限定すべき"))

        # 既定 SNMP コミュニティ
        m = re.match(r"snmp-server\s+community\s+(\S+)", s)
        if m and m.group(1).lower() in ("public", "private"):
            findings.append((i, "NETCFG-SNMP-DEFAULT",
                             "既定の SNMP コミュニティ名 %r が使われている" % m.group(1)))

        # enable password(secret でない)
        if re.match(r"enable\s+password\b", s) and not has_enable_secret:
            findings.append((i, "NETCFG-ENABLE-WEAK",
                             "enable secret でなく enable password を使用(弱い/平文寄り)"))

    close_vty()

    # service password-encryption が無い(平文パスワードが設定に残りうる)
    if not has_pw_encryption:
        findings.append((0, "NETCFG-PW-CLEARTEXT",
                         "service password-encryption が無く、設定中のパスワードが平文で残りうる"))

    findings.sort(key=lambda x: x[0])
    return findings


def to_sarif(findings):
    results = []
    for lineno, tag, msg in findings:
        loc = {"physicalLocation": {"artifactLocation": {"uri": "netdevice:config"}}}
        if lineno:
            loc["physicalLocation"]["region"] = {"startLine": lineno}
        results.append({
            "ruleId": tag, "level": "error",
            "message": {"text": "[%s] %s" % (tag, msg)},
            "locations": [loc],
            "properties": {"severityLabel": "high", "title": "[%s] %s" % (tag, msg[:70])},
        })
    return {
        "version": "2.1.0", "$schema": SARIF_SCHEMA,
        "runs": [{
            "tool": {"driver": {"name": DRIVER,
                                "informationUri": "https://github.com/w-index-m/ai-agent-attack-defense"}},
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": datetime.now(timezone.utc).isoformat(timespec="seconds")}],
            "results": results,
        }],
    }


def main():
    ap = argparse.ArgumentParser(description="ネットワーク機器の設定不備を洗い出す(確認専用)")
    ap.add_argument("--config-path", "--log-path", dest="config_path", required=True,
                    help="機器の running-config のテキストファイル")
    ap.add_argument("--out", default="", help="SARIF の出力先(省略時は標準出力に要約)")
    args = ap.parse_args()

    try:
        with open(args.config_path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        print("入力を読めません: %s" % e, file=sys.stderr)
        return 2

    findings = assess(text)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(to_sarif(findings), f, ensure_ascii=False, indent=2)
    else:
        if findings:
            for lineno, tag, msg in findings:
                where = ("行%d" % lineno) if lineno else "全体"
                print("[%s] (%s) %s" % (tag, where, msg))
        else:
            print("設定不備は見つかりませんでした(確認した範囲内)。")

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
