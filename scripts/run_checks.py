#!/usr/bin/env python3
"""run_checks: このリポジトリの「ホスト側・確認専用」チェックを、まとめて1回で走らせる
ランナー(確認専用)。

これまで scripts/ 配下の個別チェック(OSパッチ・各ソフトのバージョン・設定監査)は、
1本ずつ手で実行する必要があった。本スクリプトは、その中から「ローカルで読み取るだけ・
ネットワーク送信なし・所有権ゲート不要」の安全なものだけを選んで順番に実行し、各SARIFを
results/ に書き出し、最後に一覧サマリ(Markdown + コンソール)を作る。

方針(このリポジトリの「確認専用」をそのまま踏襲):
- 既定では、ネットワークに出るチェック(dep_cve_check の OSV 照合など)は実行しない。
  --include-network を付けたときだけ対象に含める。
- bind の --query のような「所有権の明示が要る」ネットワークモードは、ここからは一切呼ばない
  (bind はローカルの `named -v` 読み取りモードだけを使う)。
- 対象外の環境(例: dnf が無い、Windows でない、php 未インストール)では、各スクリプトが
  自分でスキップ/非該当を返す。ランナーは1本が失敗しても全体を止めない。
- ログ解析系の検知スクリプト(*_check で R1〜R35 のログを読むもの)は、--log-path 等の入力が
  前提なので、このランナーの対象外(用途が SIEM 側で異なる)。それらは各スクリプトを直接、
  または run_detection_regression.py を使うこと。

使い方:
    python3 scripts/run_checks.py                      # 既定の安全なチェックを全部
    python3 scripts/run_checks.py --list               # 対象一覧だけ表示(実行しない)
    python3 scripts/run_checks.py --only php,node      # 指定したものだけ
    python3 scripts/run_checks.py --skip os_patch_windows
    python3 scripts/run_checks.py --include-network    # OSV 照合などネットワーク系も含める
    python3 scripts/run_checks.py --json               # 結果を標準出力にJSONで(人向け表示は標準エラー)
    python3 scripts/run_checks.py --results-dir out --json-summary out/summary.json
"""
import argparse
import json
import os
import subprocess
import sys
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")

# name: ランナー上の短い識別子(--only/--skip で使う)
# script: scripts/ 配下のファイル名
# argv: --out 以外に渡す追加引数(基本は空。ネットワーク/所有権フラグは絶対に入れない)
# category: 表示用の分類
# needs_network: True のものは --include-network のときだけ実行
# note: 一覧表示用の一言
CHECKS = [
    {"name": "os_patch_linux", "script": "os_patch_check_linux.py", "argv": [],
     "category": "OSパッチ", "needs_network": False,
     "note": "RHEL系の未適用セキュリティ更新(dnf updateinfo)。dnfが無ければスキップ"},
    {"name": "os_patch_windows", "script": "os_patch_check_windows.py", "argv": [],
     "category": "OSパッチ", "needs_network": False,
     "note": "Windowsの適用済みHotFix一覧(Get-HotFix)。PowerShellが無ければスキップ"},
    {"name": "php", "script": "php_version_check.py", "argv": [],
     "category": "バージョン", "needs_network": False,
     "note": "PHP本体(PHP2Shell系CVEのバージョン判定)。phpが無ければスキップ"},
    {"name": "node", "script": "node_version_check.py", "argv": [],
     "category": "バージョン", "needs_network": False,
     "note": "Node.js本体(Brotli境界外書き込みCVE)。nodeが無ければスキップ"},
    {"name": "bind", "script": "bind_version_check.py", "argv": [],
     "category": "バージョン", "needs_network": False,
     "note": "BIND 9のローカル版数確認(named -v)。ネットワーク問い合わせは行わない"},
    {"name": "python_brotli", "script": "python_brotli_check.py", "argv": [],
     "category": "バージョン", "needs_network": False,
     "note": "Pythonのbrotli/brotlicffiパッケージ(CVE-2026-111497)"},
    {"name": "linux_kernel_syn", "script": "linux_kernel_cve202698432_check.py", "argv": [],
     "category": "バージョン", "needs_network": False,
     "note": "Linuxカーネル(CVE-2026-98432、IPv4 TCP SYN/SYNACK処理)"},
    {"name": "linux_kernel_infinitycore", "script": "linux_kernel_infinitycore_check.py", "argv": [],
     "category": "バージョン", "needs_network": False,
     "note": "実行中Linuxカーネルの「Infinity Core」該当確認"},
    {"name": "nemesiis_iis", "script": "nemesiis_iis_check.py", "argv": [],
     "category": "バージョン", "needs_network": False,
     "note": "IIS/クラシックASP.NET(NemesIIS、CVE-2026-142748)。Windows以外は非該当"},
    {"name": "f5_bigip_apm", "script": "f5_bigip_apm_check.py", "argv": [],
     "category": "バージョン", "needs_network": False,
     "note": "F5 BIG-IP APMの版数確認。該当機器でなければ非該当"},
    {"name": "java_cacerts", "script": "java_cacerts_emudhra_check.py", "argv": [],
     "category": "設定監査", "needs_network": False,
     "note": "ローカルJavaのcacerts信頼ストア確認。Javaが無ければスキップ"},
    {"name": "ai_tool_config_secret", "script": "ai_tool_config_secret_check.py", "argv": [],
     "category": "設定監査", "needs_network": False,
     "note": "AI開発ツール設定ファイル内の平文秘密情報の確認(読み取りのみ)"},
    {"name": "llm_instruction_in_code", "script": "llm_instruction_in_code_check.py", "argv": [],
     "category": "設定監査", "needs_network": False,
     "note": "コード/設定/文書に仕込まれたLLM宛指示の確認(読み取りのみ)"},
    # --- ここから下は --include-network のときだけ ---
    {"name": "dep_cve", "script": "dep_cve_check.py", "argv": [],
     "category": "依存関係", "needs_network": True,
     "note": "依存関係の既知CVEをOSV.devへ照合(ネットワーク要)。--include-networkで実行"},
]

LEVEL_TO_LABEL = {"error": "high", "warning": "medium", "note": "info"}

# このホストに該当しない(スキップ扱いにしてよい)ことを示す定型句。
# 各チェックが非該当時に出すメッセージの言い回しに合わせている。
NOT_APPLICABLE_HINTS = (
    "見つかりません",      # dnf / named / php などが無い
    "未インストール",
    "Windows 用です",
    "Windows ではありません",
    "このホストはWindowsではありません",
    "該当しません",
    "非該当",
    "対象外",
)


def parse_sarif(path):
    """SARIF を読み、level ごとの件数と、最も重い結果のメッセージを返す。
    読めない/無い場合は None。"""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    counts = {"error": 0, "warning": 0, "note": 0, "other": 0}
    top_msg = None
    top_rank = -1
    rank = {"error": 3, "warning": 2, "note": 1}
    for run in data.get("runs", []):
        for res in run.get("results", []):
            lvl = res.get("level", "note")
            counts[lvl if lvl in counts else "other"] += 1
            r = rank.get(lvl, 0)
            if r > top_rank:
                top_rank = r
                msg = res.get("message", {})
                top_msg = msg.get("text") if isinstance(msg, dict) else str(msg)
    total = sum(counts.values())
    return {"counts": counts, "total": total, "top_msg": top_msg}


def run_one(check, results_dir, timeout):
    script_path = os.path.join(SCRIPTS_DIR, check["script"])
    if not os.path.exists(script_path):
        return {"status": "missing", "reason": "スクリプトが見つかりません", "sarif": None}
    sarif_path = os.path.join(results_dir, "%s.sarif" % check["name"])
    # 前回の残骸を消しておく(スキップ判定を誤らないため)
    try:
        os.remove(sarif_path)
    except OSError:
        pass
    cmd = [sys.executable, script_path] + check["argv"] + ["--out", sarif_path]
    start = time.time()
    try:
        proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "reason": "%ds でタイムアウト" % timeout, "sarif": None,
                "elapsed": time.time() - start}
    except Exception as e:  # noqa: BLE001 - ランナーは1本の失敗で止めない
        return {"status": "error", "reason": str(e), "sarif": None, "elapsed": time.time() - start}
    elapsed = time.time() - start
    parsed = parse_sarif(sarif_path)
    if parsed is not None:
        return {"status": "ran", "sarif": sarif_path, "parsed": parsed,
                "elapsed": elapsed, "returncode": proc.returncode}
    # SARIF が出なかった: 非該当(このホストに関係ない)か、本当の失敗かを見分ける
    text = (proc.stderr or proc.stdout or "").strip()
    reason = text.splitlines()
    reason = reason[-1] if reason else "SARIFが出力されませんでした(returncode=%d)" % proc.returncode
    status = "skip" if any(h in text for h in NOT_APPLICABLE_HINTS) else "nooutput"
    return {"status": status, "reason": reason[:200], "sarif": None,
            "elapsed": elapsed, "returncode": proc.returncode}


def select_checks(args):
    selected = []
    only = set(x.strip() for x in args.only.split(",") if x.strip()) if args.only else None
    skip = set(x.strip() for x in args.skip.split(",") if x.strip()) if args.skip else set()
    for c in CHECKS:
        if only is not None and c["name"] not in only:
            continue
        if c["name"] in skip:
            continue
        if c["needs_network"] and not args.include_network:
            continue
        selected.append(c)
    return selected


def summarize(rows):
    lines = []
    lines.append("# ホスト側チェック ランナー結果")
    lines.append("")
    lines.append("確認専用(読み取りのみ)。各チェックのSARIFは同じフォルダに保存。")
    lines.append("")
    lines.append("| チェック | 分類 | 状態 | high | medium | info | 代表メッセージ |")
    lines.append("|---|---|---|---|---|---|---|")
    for r in rows:
        c = r["check"]
        res = r["result"]
        status = res["status"]
        if status == "ran":
            p = res["parsed"]["counts"]
            top = (res["parsed"]["top_msg"] or "").replace("|", "\\|").replace("\n", " ")
            top = top[:80] + ("…" if len(top) > 80 else "")
            lines.append("| %s | %s | 実行 | %d | %d | %d | %s |" % (
                c["name"], c["category"], p["error"], p["warning"], p["note"], top))
        else:
            reason = (res.get("reason") or status).replace("|", "\\|").replace("\n", " ")
            reason = reason[:80] + ("…" if len(reason) > 80 else "")
            lines.append("| %s | %s | %s | - | - | - | %s |" % (
                c["name"], c["category"], status, reason))
    lines.append("")
    return "\n".join(lines)


def build_report(rows):
    """--json / --json-summary で共用する構造化結果を組み立てる。
    {"checks": [...], "summary": {...}} の形。"""
    checks = []
    by_status = {}
    high_total = medium_total = info_total = 0
    for r in rows:
        c, res = r["check"], r["result"]
        status = res["status"]
        by_status[status] = by_status.get(status, 0) + 1
        entry = {"name": c["name"], "category": c["category"],
                 "needs_network": c["needs_network"], "status": status}
        if status == "ran":
            counts = res["parsed"]["counts"]
            entry["counts"] = counts
            entry["total"] = res["parsed"]["total"]
            entry["top_message"] = res["parsed"].get("top_msg")
            entry["sarif"] = os.path.relpath(res["sarif"], REPO_ROOT)
            high_total += counts.get("error", 0)
            medium_total += counts.get("warning", 0)
            info_total += counts.get("note", 0)
        else:
            entry["reason"] = res.get("reason")
        checks.append(entry)
    summary = {
        "total_checks": len(rows),
        "by_status": by_status,
        "high": high_total,
        "medium": medium_total,
        "info": info_total,
        "any_high": high_total > 0,
    }
    return {"checks": checks, "summary": summary}


def main():
    ap = argparse.ArgumentParser(description="ホスト側・確認専用チェックをまとめて実行するランナー")
    ap.add_argument("--results-dir", default=os.path.join(REPO_ROOT, "results"),
                    help="SARIF とサマリの出力先(既定: results/)")
    ap.add_argument("--only", default="", help="カンマ区切りで、指定した名前のチェックだけ実行")
    ap.add_argument("--skip", default="", help="カンマ区切りで、指定した名前のチェックを除外")
    ap.add_argument("--include-network", action="store_true",
                    help="ネットワークに出るチェック(OSV照合など)も対象に含める")
    ap.add_argument("--timeout", type=float, default=120.0, help="1チェックあたりの上限秒(既定120)")
    ap.add_argument("--list", action="store_true", help="対象の一覧だけ表示して終了(実行しない)")
    ap.add_argument("--json", action="store_true",
                    help="構造化結果を標準出力にJSONで出す(人向け表示は標準エラーへ回す)。"
                         "エージェント/スクリプトから1回の実行で結果をパースしたいとき向け")
    ap.add_argument("--json-summary", default="", help="同じ構造化結果をファイルにも書き出す出力先")
    args = ap.parse_args()

    selected = select_checks(args)

    if args.list:
        print("対象チェック(%d件):" % len(selected))
        for c in selected:
            net = " [ネットワーク]" if c["needs_network"] else ""
            print("  %-26s %-8s %s%s" % (c["name"], c["category"], c["note"], net))
        if not args.include_network:
            print("\n(ネットワーク系は既定で除外。含めるには --include-network)")
        return 0

    os.makedirs(args.results_dir, exist_ok=True)
    # --json のときは標準出力をJSON専用にし、人向けの進捗は標準エラーへ回す。
    hout = sys.stderr if args.json else sys.stdout
    print("ランナー開始: %d件のチェック(確認専用・読み取りのみ)" % len(selected), file=hout)
    if not args.include_network:
        print("  ネットワーク系は除外中(--include-network で追加)", file=hout)
    print("-" * 60, file=hout)

    rows = []
    for c in selected:
        hout.write("  %-26s ... " % c["name"])
        hout.flush()
        res = run_one(c, args.results_dir, args.timeout)
        rows.append({"check": c, "result": res})
        if res["status"] == "ran":
            p = res["parsed"]["counts"]
            print("実行 (high=%d medium=%d info=%d, %.1fs)" % (
                p["error"], p["warning"], p["note"], res.get("elapsed", 0)), file=hout)
        else:
            print("%s (%s)" % (res["status"], res.get("reason", "")[:60]), file=hout)

    print("-" * 60, file=hout)
    md = summarize(rows)
    summary_path = os.path.join(args.results_dir, "host_checks_summary.md")
    with open(summary_path, "w", encoding="utf-8") as f:
        f.write(md + "\n")
    print("サマリ: %s" % summary_path, file=hout)

    report = build_report(rows)

    if args.json_summary:
        with open(args.json_summary, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        print("JSONサマリ: %s" % args.json_summary, file=hout)

    if args.json:
        json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")

    # 高重大度(error=high)が1件でもあれば終了コード1(CIで拾いやすく)。
    return 1 if report["summary"]["any_high"] else 0


if __name__ == "__main__":
    sys.exit(main())
