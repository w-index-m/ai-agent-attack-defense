#!/usr/bin/env python3
"""nemesiis_iis_check: 「NemesIIS」(CVE-2026-142748、Microsoft IIS上のクラシックASP.NET
[.NET Framework]に対する未認証リモートコード実行、CVSS 9.8)の対象になりうるかを確認する
(確認専用)。

背景:
  - Searchlight CyberのAdam Kuesが2026-12-02にMicrosoftへ報告、Microsoftが2026-12-08に
    修正(Windows Updateの.NET Framework累積更新。確認できたのはWindows 11 26H1向けの
    KB5137297のみ。Windowsのバージョンごとに別個のKBが配布されるため、本ツールは単一の
    KB番号をハードコードしない)。
  - パッチ公開の数時間後から実際の悪用が始まっており、英国NCSCも悪用を確認(複数の
    独立した二次情報源: BleepingComputer・Dark Reading・Huntress等が一致して報告。
    MSRC公式アドバイザリ・Searchlight Cyber/Huntress/VulnCheck自身のブログは、本サンド
    ボックスからの直接fetchがブロックされているため未確認)。
  - 影響範囲はASP.NET Core・.NET Core・.NET 5以降は対象外(クラシックASP.NET on
    .NET Frameworkのみ)。関連: CVE-2026-105519(NotNemesIIS、パス解決バイパス)・
    CVE-2026-145705(IIS2bleed、HTTP.sysの情報漏洩)。本ツールはCVE-2026-142748のみ対象。

このツールが確認すること(確認専用、2つのモード):
  - ローカルモード(既定、Windows専用): このホストにIIS+ASP.NET(クラシック)が
    有効かを`Get-WindowsFeature`で確認し、2026-12-08以降に.NET Frameworkの累積更新が
    適用されたかを`Get-HotFix`で確認する(個別のKB番号ではなく、日付での代理確認。
    より確実な確認は`os_patch_check_windows.py --windows-pending`を参照)。
  - リモート/バナーモード(--server-header): 外部から観測できるHTTPレスポンスヘッダ
    (Server・X-Powered-By・X-AspNet-Version)を指定すると、IIS+クラシックASP.NETが
    露出しているかどうかの判定のみ行う。**パッチ適用の有無は、このバナー情報だけでは
    判別できない**(コードインジェクションの修正はリクエスト処理ロジック自体にあり、
    観測可能なバナー文字列が変わるとは確認できていないため)。あくまで「要確認対象か
    どうか」の一次フィルタ。

安全のための制限:
  - **確認だけ**。設定変更・コード実行・エクスプロイトの実行は一切しない。
  - リモートモードは、利用者が貼り付けたヘッダ文字列を解析するだけで、ネットワーク
    通信は一切行わない(自動スキャンではない)。

使い方:
    python3 scripts/nemesiis_iis_check.py
    python3 scripts/nemesiis_iis_check.py --out nemesiis_check.sarif
    python3 scripts/nemesiis_iis_check.py --server-header "Microsoft-IIS/10.0" --x-powered-by "ASP.NET"

標準ライブラリだけで動く(Python 3.8以上)。
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import shutil
import subprocess
import sys
from datetime import date, datetime, timezone

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
DRIVER = "nemesiis-iis-check"

CVE_REFERENCE = (
    "NemesIIS(CVE-2026-142748、CVSS 9.8、クラシックASP.NET on .NET Frameworkへの"
    "未認証RCE、2026-12-08修正、本リポジトリのR36参照): "
    "https://www.cve.org/CVERecord?id=CVE-2026-142748"
)

PATCH_DATE = date(2026, 12, 8)

PS_FEATURE_CHECK = (
    "Get-WindowsFeature Web-Server, Web-Asp-Net45, Web-Asp-Net | "
    "Select-Object Name,Installed | ConvertTo-Json -Depth 2"
)
PS_HOTFIX_SINCE = (
    "Get-HotFix | Where-Object { $_.InstalledOn -ne $null } | "
    "Sort-Object InstalledOn -Descending | Select-Object -First 1 "
    "HotFixID,InstalledOn | ConvertTo-Json -Depth 2"
)


def run_ps(script: str) -> tuple[str | None, str | None]:
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        return None, "PowerShellが見つかりません。Windowsの対象PC/サーバーで実行してください。"
    try:
        r = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script],
                           capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "PowerShellの実行に失敗しました: %s" % e
    if r.returncode != 0:
        return None, "PowerShellの実行に失敗しました: %s" % (r.stderr.strip() or r.stdout.strip())
    return r.stdout, None


def as_list(text: str):
    if not text or not text.strip():
        return []
    data = json.loads(text)
    return data if isinstance(data, list) else [data]


def check_local() -> list[dict]:
    findings: list[dict] = []

    if platform.system() != "Windows":
        findings.append({
            "rule": "nemesiis-not-windows", "severity": "info",
            "message": "このホストはWindowsではありません(現在: %s)。ローカル確認はWindows上のIIS"
                       "サーバーで実行してください。" % platform.system(),
        })
        return findings

    out, err = run_ps(PS_FEATURE_CHECK)
    if err:
        findings.append({"rule": "nemesiis-feature-check-error", "severity": "medium",
                          "message": "IIS/ASP.NET機能の確認に失敗しました: %s" % err})
    else:
        installed = {it.get("Name"): it.get("Installed") for it in as_list(out)}
        has_asp = installed.get("Web-Asp-Net45") or installed.get("Web-Asp-Net")
        has_iis = installed.get("Web-Server")
        if has_iis and has_asp:
            findings.append({
                "rule": "nemesiis-exposed-feature", "severity": "high",
                "message": "IIS(Web-Server)とクラシックASP.NET(Web-Asp-Net/Web-Asp-Net45)が"
                           "両方有効です。NemesIISの対象になりうる構成のため、パッチ適用状況を"
                           "必ず確認してください。",
            })
        elif has_iis:
            findings.append({
                "rule": "nemesiis-iis-only", "severity": "info",
                "message": "IIS(Web-Server)は有効ですが、確認した範囲ではクラシックASP.NETの"
                           "Windows機能(Web-Asp-Net/Web-Asp-Net45)は有効ではないようです。"
                           "ASP.NET Core/.NET 5以降はNemesIISの対象外です。アプリ側の個別設定に"
                           "よっては別途確認が必要な場合があります。",
            })
        else:
            findings.append({
                "rule": "nemesiis-not-applicable", "severity": "info",
                "message": "確認した範囲では、このホストにIIS(Web-Server)は見当たりません。",
            })

    out, err = run_ps(PS_HOTFIX_SINCE)
    if err:
        findings.append({"rule": "nemesiis-hotfix-check-error", "severity": "medium",
                          "message": "更新履歴の確認に失敗しました: %s" % err})
    else:
        items = as_list(out)
        if not items:
            findings.append({"rule": "nemesiis-no-hotfix-data", "severity": "medium",
                              "message": "Get-HotFixから更新履歴を取得できませんでした。"
                                         "`os_patch_check_windows.py --windows-pending`で"
                                         "個別に確認してください。"})
        else:
            latest = items[0]
            installed_on = latest.get("InstalledOn")
            is_after_patch = False
            if installed_on:
                m = re.search(r"(\d{4})-(\d{2})-(\d{2})", str(installed_on))
                if not m:
                    m2 = re.search(r"/Date\((\d+)", str(installed_on))
                    if m2:
                        d = datetime.fromtimestamp(int(m2.group(1)) / 1000, tz=timezone.utc).date()
                        is_after_patch = d >= PATCH_DATE
                else:
                    d = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                    is_after_patch = d >= PATCH_DATE
            if is_after_patch:
                findings.append({
                    "rule": "nemesiis-recent-update-present", "severity": "info",
                    "message": "直近に適用された更新(%s、%s)は2026-12-08以降です。.NET Framework"
                               "向けの修正が含まれている可能性がありますが、これは日付による代理"
                               "確認であり、該当KBそのものの確認ではありません。確実な確認には"
                               "`os_patch_check_windows.py --windows-pending`を使ってください。"
                               % (latest.get("HotFixID") or "?", installed_on),
                })
            else:
                findings.append({
                    "rule": "nemesiis-no-recent-update", "severity": "high",
                    "message": "直近に適用された更新(%s、%s)は2026-12-08より前です。NemesIISの"
                               "修正(.NET Framework累積更新)が未適用の可能性があります。至急"
                               "Windows Updateを適用するか、`os_patch_check_windows.py "
                               "--windows-pending`で個別のKBを確認してください。"
                               % (latest.get("HotFixID") or "?", installed_on or "不明"),
                })

    return findings


def check_banner(server_header: str, x_powered_by: str, x_aspnet_version: str) -> list[dict]:
    findings = []
    is_iis = bool(server_header) and "iis" in server_header.lower()
    is_classic_aspnet = bool(x_aspnet_version) or (bool(x_powered_by) and "asp.net" in x_powered_by.lower()
                                                    and "core" not in x_powered_by.lower())
    if is_iis and is_classic_aspnet:
        findings.append({
            "rule": "nemesiis-banner-exposed", "severity": "high",
            "message": "Server: %s / X-Powered-By: %s / X-AspNet-Version: %s から、IIS+クラシック"
                       "ASP.NETが露出していると判断できます。NemesIISの対象になりうる構成です。"
                       "ただしこのバナー情報だけではパッチ適用の有無は判別できません。対象ホストの"
                       "管理者に、2026-12-08以降の.NET Framework累積更新の適用状況を確認してください。"
                       % (server_header or "-", x_powered_by or "-", x_aspnet_version or "-"),
        })
    elif is_iis:
        findings.append({
            "rule": "nemesiis-banner-iis-only", "severity": "info",
            "message": "Server: %s からIISは確認できますが、クラシックASP.NETを示すヘッダ"
                       "(X-AspNet-Version等)は見当たりません。ASP.NET Core/.NET 5以降、または"
                       "静的コンテンツのみの可能性があり、その場合NemesIISの対象外です。"
                       % server_header,
        })
    else:
        findings.append({
            "rule": "nemesiis-banner-not-iis", "severity": "info",
            "message": "指定されたヘッダからはIISが確認できませんでした。",
        })
    return findings


def to_sarif(findings: list[dict]) -> dict:
    level_map = {"high": "error", "medium": "warning", "info": "note"}
    results = []
    for f in findings:
        results.append({
            "ruleId": f["rule"],
            "level": level_map.get(f["severity"], "warning"),
            "message": {"text": "%s %s" % (f["message"], CVE_REFERENCE)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "nemesiis:iis"}}}],
            "properties": {"severityLabel": f["severity"]},
        })
    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA,
        "runs": [{
            "tool": {"driver": {"name": DRIVER,
                                "informationUri": "https://github.com/w-index-m/ai-agent-attack-defense"}},
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": datetime.now(timezone.utc).isoformat(timespec="seconds")}],
            "results": results,
        }],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="", help="SARIFの出力先(省略時は標準出力に要約のみ表示)")
    ap.add_argument("--server-header", default="", help="リモート/バナーモード: 対象のHTTP Serverヘッダの値")
    ap.add_argument("--x-powered-by", default="", help="リモート/バナーモード: 対象のHTTP X-Powered-Byヘッダの値")
    ap.add_argument("--x-aspnet-version", default="", help="リモート/バナーモード: 対象のHTTP X-AspNet-Versionヘッダの値")
    args = ap.parse_args()

    if args.server_header or args.x_powered_by or args.x_aspnet_version:
        findings = check_banner(args.server_header, args.x_powered_by, args.x_aspnet_version)
    else:
        findings = check_local()

    for f in findings:
        print("[%s] %s" % (f["severity"], f["message"]))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fp:
            json.dump(to_sarif(findings), fp, ensure_ascii=False, indent=2)
        print()
        print("%s を書き出しました。" % args.out)

    return 0


if __name__ == "__main__":
    sys.exit(main())
