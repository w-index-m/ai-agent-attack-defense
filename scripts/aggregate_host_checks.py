#!/usr/bin/env python3
"""aggregate_host_checks: 複数ホストの run_checks.py --json 出力を集めて、
ホスト横断のサマリ(ホスト×チェックのマトリクス + ロールアップ)にまとめる(確認専用)。

背景: run_checks.py は「実行したマシン自身」を確認するローカルツールで、リモートスキャナ
ではない。会社の複数サーバーを見るときは、各ホスト上で `run_checks.py --json` を実行し、
その JSON を1か所に集めることになる(run-checks-notes.md 参照)。本スクリプトは、集めた
JSON 群を読み、どのホストのどのチェックに high があるかを一覧化する。

入力: run_checks.py --json が出す構造({"checks": [...], "summary": {...}})の JSON ファイル群。
ホスト名は、既定ではファイル名(拡張子を除いた部分)から取る。

出力: Markdown(既定)と、--json-out で機械可読な集約 JSON。

使い方:
    python3 scripts/aggregate_host_checks.py collected/*.json
    python3 scripts/aggregate_host_checks.py collected/ --out fleet.md --json-out fleet.json

依存は標準ライブラリのみ。ネットワークもサブプロセスも使わない(集めた JSON を読むだけ)。
"""
import argparse
import glob
import json
import os
import sys


def host_name_from_path(path):
    base = os.path.basename(path)
    for suffix in (".json", ".jsonl"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base or path


def load_one(path):
    """1ホスト分の run_checks JSON を読む。読めない/形が違う場合は (None, 理由)。"""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        return None, "読み込み/パース失敗: %s" % e
    if not isinstance(data, dict) or "checks" not in data:
        return None, "run_checks.py --json の形式ではありません(checks キーが無い)"
    return data, None


def expand_inputs(inputs):
    """ファイル・ディレクトリ・glob をファイルパスのリストに展開する。"""
    paths = []
    for item in inputs:
        if os.path.isdir(item):
            paths.extend(sorted(glob.glob(os.path.join(item, "*.json"))))
        elif any(ch in item for ch in "*?["):
            paths.extend(sorted(glob.glob(item)))
        else:
            paths.append(item)
    # 重複を除きつつ順序を保つ
    seen = set()
    uniq = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq


def build_fleet(paths):
    hosts = []          # [{"host", "path", "summary", "checks": {name: entry}}]
    load_errors = []    # [(path, reason)]
    all_check_names = []
    for path in paths:
        data, err = load_one(path)
        if err:
            load_errors.append((path, err))
            continue
        checks = {}
        for entry in data.get("checks", []):
            name = entry.get("name", "?")
            checks[name] = entry
            if name not in all_check_names:
                all_check_names.append(name)
        hosts.append({
            "host": host_name_from_path(path),
            "path": path,
            "summary": data.get("summary", {}),
            "checks": checks,
        })
    return hosts, all_check_names, load_errors


def cell_for(entry):
    """マトリクスのセル表記。high件数を優先し、無ければ状態を返す。"""
    if entry is None:
        return "-"
    status = entry.get("status")
    if status == "ran":
        counts = entry.get("counts", {})
        high = counts.get("error", 0)
        med = counts.get("warning", 0)
        if high:
            return "H%d" % high
        if med:
            return "M%d" % med
        return "ok"
    if status == "skip":
        return "skip"
    return status or "?"


def to_markdown(hosts, check_names, load_errors):
    lines = []
    lines.append("# ホスト横断サマリ(run_checks.py の集約)")
    lines.append("")
    lines.append("確認専用。各ホスト上で `run_checks.py --json` を実行した結果を集約したもの。")
    lines.append("セル凡例: `H<n>`=high<n>件 / `M<n>`=medium<n>件 / `ok`=指摘なし / `skip`=非該当 / `-`=そのホストに該当チェックなし。")
    lines.append("")

    # 1. ホスト別サマリ
    lines.append("## ホスト別サマリ")
    lines.append("")
    lines.append("| ホスト | high | medium | info | 実行 | 非該当 | high のあったチェック |")
    lines.append("|---|---|---|---|---|---|---|")
    for h in hosts:
        s = h["summary"]
        by = s.get("by_status", {})
        high_checks = [n for n, e in h["checks"].items()
                       if e.get("status") == "ran" and e.get("counts", {}).get("error", 0)]
        lines.append("| %s | %d | %d | %d | %d | %d | %s |" % (
            h["host"], s.get("high", 0), s.get("medium", 0), s.get("info", 0),
            by.get("ran", 0), by.get("skip", 0),
            ", ".join(high_checks) if high_checks else "—"))
    lines.append("")

    # 2. チェック × ホスト マトリクス
    lines.append("## チェック × ホスト マトリクス")
    lines.append("")
    header = "| チェック | " + " | ".join(h["host"] for h in hosts) + " |"
    sep = "|---|" + "|".join(["---"] * len(hosts)) + "|"
    lines.append(header)
    lines.append(sep)
    for name in check_names:
        row = [name]
        for h in hosts:
            row.append(cell_for(h["checks"].get(name)))
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")

    # 3. high ロールアップ
    lines.append("## high ロールアップ(対処優先)")
    lines.append("")
    roll = {}
    for h in hosts:
        for name, e in h["checks"].items():
            if e.get("status") == "ran" and e.get("counts", {}).get("error", 0):
                roll.setdefault(name, []).append(h["host"])
    if roll:
        lines.append("| チェック | high のあったホスト | 代表メッセージ |")
        lines.append("|---|---|---|")
        for name in sorted(roll, key=lambda n: -len(roll[n])):
            # 代表メッセージは、そのチェックで high を出した最初のホストのものを使う
            msg = ""
            for h in hosts:
                e = h["checks"].get(name)
                if e and e.get("status") == "ran" and e.get("counts", {}).get("error", 0):
                    msg = (e.get("top_message") or "").replace("|", "\\|").replace("\n", " ")
                    break
            msg = msg[:80] + ("…" if len(msg) > 80 else "")
            lines.append("| %s | %s | %s |" % (name, ", ".join(roll[name]), msg))
    else:
        lines.append("high の指摘はどのホストにもありませんでした。")
    lines.append("")

    if load_errors:
        lines.append("## 読み込めなかった入力")
        lines.append("")
        for path, reason in load_errors:
            lines.append("- `%s`: %s" % (path, reason))
        lines.append("")
    return "\n".join(lines)


def build_json(hosts, check_names, load_errors):
    fleet_high = sum(h["summary"].get("high", 0) for h in hosts)
    return {
        "host_count": len(hosts),
        "check_names": check_names,
        "fleet_high_total": fleet_high,
        "any_high": fleet_high > 0,
        "hosts": [
            {"host": h["host"], "path": h["path"], "summary": h["summary"],
             "checks": h["checks"]}
            for h in hosts
        ],
        "load_errors": [{"path": p, "reason": r} for p, r in load_errors],
    }


def main():
    ap = argparse.ArgumentParser(
        description="複数ホストの run_checks.py --json 出力を集約する(確認専用)")
    ap.add_argument("inputs", nargs="+",
                    help="JSON ファイル / ディレクトリ / glob(run_checks.py --json の出力)")
    ap.add_argument("--out", default="", help="Markdown の出力先(省略時は標準出力)")
    ap.add_argument("--json-out", default="", help="機械可読な集約 JSON の出力先")
    args = ap.parse_args()

    paths = expand_inputs(args.inputs)
    if not paths:
        print("入力が見つかりません: %s" % ", ".join(args.inputs), file=sys.stderr)
        return 2

    hosts, check_names, load_errors = build_fleet(paths)
    if not hosts:
        print("有効な run_checks.py --json 出力がありませんでした。", file=sys.stderr)
        for p, r in load_errors:
            print("  %s: %s" % (p, r), file=sys.stderr)
        return 2

    md = to_markdown(hosts, check_names, load_errors)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(md + "\n")
        print("Markdown: %s" % args.out, file=sys.stderr)
    else:
        print(md)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(build_json(hosts, check_names, load_errors), f,
                      ensure_ascii=False, indent=2)
        print("JSON: %s" % args.json_out, file=sys.stderr)

    # 1ホストでも high があれば終了コード1。
    any_high = any(h["summary"].get("high", 0) for h in hosts)
    return 1 if any_high else 0


if __name__ == "__main__":
    sys.exit(main())
