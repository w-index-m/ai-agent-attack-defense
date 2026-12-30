"""run_detection_regression: scripts/配下の「ログを読むだけの検知スクリプト」が壊れていないかの
回帰テスト(sqli-lab/run_regression.pyと同じ考え方のCI回帰、こちらはこのリポジトリ自身の
スクリプト本体)。

対象は2種類、security-scan/detection-fixtures/<スクリプト名>/配下の合成ログ(positive.*/
negative.*)に対して実行する:

  1. R1-R57系の「ログを読み、終了コード0(ヒット無し)/1(ヒット有り)/2(読み取り失敗)を返す」
     スクリプト20本(下書きのcloud_audit_check.pyを含む): positive入力で終了コード1、negative入力で終了コード0になることを確認。
  2. CVEバージョン照合系の「--log-path/--outでSARIFを書き出す」スクリプト8本: これらは
     設計上、終了コードが常に0(確認専用で、何を見つけてもCIを止めない)なので、代わりに
     --outで書き出したSARIFの中身(指定したruleIdの有無、またはseverityLabel)を見る。

対象外(このスクリプトでは検証しない。理由は各々異なる):
  - netcheck/netcheck.py・scripts/local_scan_server.py/local_scan_selfcheck.py・
    multi_proto_lite.py・http_lite_banner.py・scripts/zgrab2_guard.py: 「人間が自分の実環境に
    対して手動実行する」設計で、ログ読み取りモードを持たない(実際のネットワーク・プロセスを
    伴うため、このリポジトリのCIでは意図的に対象外のまま)。
  - scripts/os_patch_check_linux.py/_windows.py: 実行しているホスト自身のOSパッチ状態を見る
    ツールで、合成ログでの再現モードを持たない。
  - scripts/patch_suggest.py: LLMエンドポイントへの問い合わせが前提で、オフラインの合成入力
    だけでは再現できない(本リポジトリの既定方針どおり、LLM呼び出しを前提にしたCI回帰は作らない)。

安全のための制限: 対象スクリプトの実行(subprocess)以外、ネットワーク通信・ファイルの変更は
一切しない。

使い方:
  python3 scripts/run_detection_regression.py
  python3 scripts/run_detection_regression.py --out results/detection_regression.json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "security-scan" / "detection-fixtures"
SCRIPTS = ROOT / "scripts"


def run(args: list[str]) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, "-I", *args], capture_output=True, text=True, cwd=ROOT, timeout=60
    )
    return proc.returncode, proc.stdout + proc.stderr


# --------------------------------------------------------------------------
# 1. 終了コード(0/1)で判定するスクリプト(R1-R57系)
# --------------------------------------------------------------------------

# (スクリプト名, positive/negativeに追加で渡すCLI引数)
EXIT_CODE_CASES: list[tuple[str, list[str]]] = [
    ("proxy_egress_check", ["--format", "jsonl"]),
    ("web_recon_burst_check", ["--format", "jsonl"]),
    ("web_headless_sweep_check", ["--format", "jsonl"]),
    ("dns_water_torture_check", ["--subdomain-threshold", "5", "--nxdomain-ratio", "0.5"]),
    ("container_privilege_check", []),
    ("file_event_check", []),
    ("process_tool_check", []),
    ("jndi_rce_check", []),
    ("auth_proxy_rotation_check", ["--threshold", "3"]),
    ("github_workflow_leak_check", []),
    ("memory_poisoning_check", ["--allowlist-suffix", "api.openai.com"]),
    ("cloud_audit_check", []),  # 下書き(実ログで未確認)。合成ログでの動作の確認のみ
    ("port_scan_burst_check", []),
    ("ids_signature_check", []),
    # R37-R39(PHPリバースシェルの痕跡、2026-12-27追加)
    ("webserver_egress_check", []),
    ("shell_socket_check", []),
    ("webroot_php_content_check", []),
    # R40。negative.jsonl には正規の監査ツール(lynis)の同種の列挙が入っており、
    # --allow-parent で除外できることも合わせて確かめる
    ("privesc_enum_burst_check", ["--allow-parent", "lynis"]),
    # R41。negative.jsonl には、開発者が自分の vim から :sh で空のシェルを開いた正規の操作
    # (user=devuser)が入っており、--allow-user で除外できることも合わせて確かめる
    ("gtfobins_shell_escape_check", ["--allow-user", "devuser"]),
    # R42-R50(WordPress・Drupal・Joomla・Magento・Movable Type)。negative.jsonl には、正規の pingback 検証2件(参考表示=low のみ)・
    # ブロックエディタの /wp/v2/users(_locale=user)・Drupal の正規のAJAX・トラバーサルの無い
    # Duplicator のダウンロード等が入っており、既定の --min-level medium で該当なしになることを確かめる
    ("cms_attack_check", []),
    # R51(Web脆弱性スキャナのファジング・バースト)。negative.jsonl には、認可した自社スキャナ(192.0.2.10、
    # --allow-src で除外)・印に似た普通の検索・UA だけのスキャナ(参考表示のみ)・1分窓に入らないゆっくりの
    # スキャン・1つの欄に同じ種類の印を繰り返すだけ(広がりも型の多さも無い)が入っている
    ("web_fuzz_burst_check", ["--allow-src", "192.0.2.10"]),
    # R52(Meterpreter 型の C2・ステージング)。negative.jsonl には、443 の OS 更新(小さな取得→大きな取得)・
    # 監視エージェントの心拍(--allow-dest-host monitoring.example で除外)・不規則な API 呼び出し・利用者ゾーン・
    # 回数の少ない通信・4444 への接続だけ/ステージャ型のコマンドだけ(参考表示のみ)・短時間の大きな取得・社内宛て・
    # 許可した宛先(--allow-dest 192.0.2.0/24)・受信と送信が同じくらいの長い接続・2時間ごとのジョブ・指数的な再試行・
    # 約50KBの短い取得・外部の SSH 先への長い接続が入っている
    ("meterpreter_c2_check", ["--allow-dest-host", "monitoring.example", "--allow-dest", "192.0.2.0/24"]),
    # R53-R57(AI エージェント型の攻撃の Web ログ上の痕跡、ARTEX の実ログから)。negative.jsonl には、普通の
    # アカウント(数字入りの Gmail も)・社内の AD ドメイン(emp10230@corp.local、--own-domain で除外)・自社の
    # 試験チーム(192.0.2.10、--allow-src で除外)・合成アカウント2個だけ・弱い印1つだけの名前・会社の NAT の
    # 30台のブラウザ(それぞれ何回も使う)・使い捨ての UA 15種類だけ・普通の JWT と壊れたトークン・自サーバーの
    # 私用 IP の Host・自社の4つのサブドメイン・普通のリダイレクト・障害で出た印の無い 5xx・印のある 5xx が3件
    # だけ・POST 本文の中の改行が入っている
    ("web_agent_trace_check", ["--allow-src", "192.0.2.10", "--own-domain", "corp.local"]),
]


def check_exit_code_case(name: str, extra_args: list[str]) -> list[dict]:
    script = SCRIPTS / f"{name}.py"
    findings = []
    for case, expect_hit in (("positive", True), ("negative", False)):
        log_path = FIXTURES / name / f"{case}.jsonl"
        rc, output = run([str(script), "--log-path", str(log_path), *extra_args])
        got_hit = rc == 1
        if rc not in (0, 1):
            findings.append({
                "severity": "high",
                "title": "regression: %s が %s 入力でエラー終了(終了コード%d)" % (name, case, rc),
                "location": str(log_path),
                "detail": output[-500:],
            })
        elif got_hit != expect_hit:
            findings.append({
                "severity": "high",
                "title": "regression: %s が %s 入力を誤判定" % (name, case),
                "location": str(log_path),
                "detail": "expected hit=%s, got hit=%s (exit %d)" % (expect_hit, got_hit, rc),
            })
    return findings


# 1b. 特定のルール(の表示)が出るかで判定するケース(2026-11-14追加)。1.は「何かにヒットしたか」
#     しか見ないため、同じスクリプト内で後から足したルール(R33・R8-DB等)が実際に効いているかは
#     ここで確かめる。(スクリプト名, 追加CLI引数, positive側の入力ファイル名, 出力に含まれるべき文字列)
OUTPUT_CONTAINS_CASES: list[tuple[str, list[str], str, list[str]]] = [
    ("proxy_egress_check", ["--format", "jsonl"], "positive_r33.jsonl", ["[R33]"]),
    ("file_event_check", [], "positive_r8_db.jsonl", ["[R8-DB]"]),
    ("file_event_check", [], "positive_r8_generic.jsonl", ["[R8]"]),
    ("file_event_check", [], "positive_r34.jsonl", ["[R34]"]),
    ("cloud_audit_check", [], "positive_aws.jsonl", ["[CLOUD-AWS-1]", "[CLOUD-AWS-2]"]),
    ("cloud_audit_check", [], "positive_gcp.jsonl", ["[CLOUD-GCP-1]", "[CLOUD-GCP-2]", "[CLOUD-GCP-3]", "[CLOUD-GCP-4]", "[CLOUD-GCP-5]"]),
    ("cloud_audit_check", [], "positive_github.jsonl", ["[CLOUD-GH-1]"]),
    ("cloud_audit_check", [], "positive_burst.jsonl", ["[CLOUD-BURST]", "[CLOUD-DRYRUN]"]),
    ("shell_socket_check", [], "positive_relay.jsonl", ["[R38-relay]", "[Web/PHP文脈]"]),
    ("shell_socket_check", [], "positive_direct.jsonl", ["[R38-direct]"]),
    # R40: セッションIDが無く、サブシェルで親PIDが毎回変わるログでも、プロセスグループで束ねて拾えるか
    ("privesc_enum_burst_check", [], "positive_pgid.jsonl", ["[R40]", "group=pgid:"]),
    # R41: 4つの文脈(sudo経由・SUID/SGID経由・capabilities経由・制限シェルからの脱出)が、それぞれ表示されるか
    ("gtfobins_shell_escape_check", [], "positive.jsonl",
     ["[R41] high find", "sudo経由", "SUID/SGID経由", "capabilities経由", "制限シェルからの脱出", "[R41] medium awk"]),
    # R42-R48: 各ルール(R43は被害側・踏み台側の両方)と、R45-R48 の一覧の各項目が表示されるか
    ("cms_attack_check", [], "positive.jsonl",
     ["[R42] high", "[R42] medium", "[R43-victim] high", "[R43-reflector] high", "[R44-author] medium",
      "[R44-rest] medium", "[R45] high", "[R45] medium", "[R46] high", "[R47] high", "[R48] high", "[R48] medium",
      "CVE-2020-25213", "CVE-2020-11738", "CVE-2024-25600", "CVE-2018-7600", "CVE-2018-7602", "CVE-2019-6340",
      "CVE-2026-132165", "CVE-2023-23752", "CVE-2015-8562", "CVE-2024-34102"]),
    # R42/R44/R45/R46: Apache/Nginx の combined 形式(クエリ・User-Agent・タイムゾーン付きの時刻)でも読めるか
    ("cms_attack_check", [], "positive_combined.log",
     ["[R42] medium", "[R44-author] medium", "[R46] high", "[R45] high", "応答 404=下見か防御済み"]),
    # R46: WAF が本文を記録している時、Drupalgeddon2 の本文側の印(# で始まる Form API のキー)を拾えるか
    ("cms_attack_check", [], "positive_body.jsonl", ["[R46] high", "CVE-2018-7600"]),
    # R49/R50(Movable Type): 本文の内部関数名(high)・本文の無い POST(medium)・複数ディレクトリの探り(R49-scan)・
    # インストールウィザードへの POST(high)と GET(medium)。negative.jsonl には管理画面・検索・コメント・Data API・
    # mt-upgrade.cgi・ファイル名を含む記事の URL・2ディレクトリだけの探り・窓(10分)の外に散った探りが入っている
    ("cms_attack_check", [], "positive_movabletype.jsonl",
     ["[R49] high", "[R49] medium", "[R49-scan] medium", "[R50] high", "[R50] medium",
      "CVE-2021-20837", "CVE-2022-38078", "CVE-2026-125615", "KEV 2026-12-23"]),
    ("cms_attack_check", [], "positive_movabletype_combined.log", ["[R49] medium", "[R49-scan] medium", "[R50] high"]),
    # R51: 広く散らばる形(medium、UA はブラウザ風)・1つのパラメータを深く試す sqlmap 型(SQLi の3つの型、
    # 既定 UA で high)・WAF が記録した POST 本文の的、と各サブシグネチャが表示されるか
    ("web_fuzz_burst_check", [], "positive.jsonl",
     ["[R51] medium 203.0.113.50", "[R51] high 198.51.100.77", "[R51] high 203.0.113.61", "(body)",
      "sqli_union", "sqli_boolean", "sqli_time", "xss", "traversal", "cmdi", "scanner UA: sqlmap/"]),
    # R51: combined 形式で、パーセントエンコード・二重エンコード・+ の空白をデコードして拾えるか
    ("web_fuzz_burst_check", [], "positive_combined.log", ["[R51] high 203.0.113.77", "scanner UA: nikto", "traversal=8"]),
    # R52: 2段のステージング(medium)・1本で居座る+既定ポート(high)・HTTPS のビーコン(medium)・
    # 443 でステージング+ビーコン(high)・ステージャ型のコマンド(wget/certutil)が宛先を含む(high)
    ("meterpreter_c2_check", [], "positive.jsonl",
     ["[R52] medium 10.10.1.20 -> 203.0.113.80:8081 (stage_two_step)",
      "[R52] high 10.10.1.21 -> 198.51.100.44:4444 (stage_inline; default port 4444)",
      "[R52] medium 10.10.1.22 -> 203.0.113.91:443 (beacon)",
      "[R52] high 10.10.1.23 -> 198.51.100.60:443 (beacon; stage_two_step)",
      "stager fetch (fetch_to_tmp", "stager fetch (certutil_urlcache",
      # PHP・Python 版のスクリプトのステージ(小さめ)と、間隔が 0.1 秒ずつ伸びる HTTP(S) 版の問い合わせ
      "[R52] medium 10.10.1.25 -> 203.0.113.130:9443 (stage_inline_small)",
      "[R52] high 10.10.1.26 -> 198.51.100.90:443 (beacon_backoff; stage_small)",
      "[R52] medium 10.10.1.27 -> 203.0.113.95:8080 (beacon_backoff)", "growing ~100ms each"]),
    # R52: Zeek conn.log(タブ区切り)を読み、resp_bytes を受信量として2段のステージング+ビーコン+既定ポートを拾えるか
    # R53-R57: 各ルールの medium と high、R56-vhost・R57-errspike・R57-logforge のサブシグネチャ、
    # UNIX 時刻の入った名前・16進で書いたメタデータの IP・Authorization のトークンの自前の復号が表示されるか
    ("web_agent_trace_check", [], "positive.jsonl",
     ["[R53] medium 203.0.113.10", "[R53] high 198.51.100.20", "epoch,", "[R54] medium 203.0.113.30",
      "[R54] high 198.51.100.40", "UA に注入の印", "[R55] high 203.0.113.50", "[R55] medium 198.51.100.51",
      "署名部が空のトークン 1 件", "[R56] high 203.0.113.60", "0xa9fea9fe (= 169.254.169.254)",
      "[R56] high 198.51.100.61", "[R56] medium 203.0.113.62", "[R56-vhost] medium 198.51.100.63",
      "[R57-errspike] medium 203.0.113.70", "[R57-errspike] high 198.51.100.71",
      "[R57-logforge] medium 203.0.113.90", "[R57-logforge] high 198.51.100.91"]),
    # R53/R55/R56/R57: nginx の末尾の追加項目(vhost=・jwt_user=・jwt_alg=・req_body=)と \x22・\x0A の
    # エスケープを読み、登録の本文・10進の IP・nip.io への埋め込み・偽のログ行を拾えるか
    ("web_agent_trace_check", [], "positive_combined.log",
     ["[R53] high 203.0.113.77", "[R55] high 203.0.113.77", "2852039166 (= 169.254.169.254)",
      "nip.io に 169.254.169.254 を埋め込み", "[R57-logforge] high 203.0.113.77"]),
    ("meterpreter_c2_check", [], "positive_zeek_conn.log",
     ["(zeek,", "[R52] high 10.10.3.7 -> 203.0.113.44:4444 (beacon; stage_two_step; default port 4444)"]),
]


def check_output_contains_case(name: str, extra_args: list[str], fixture: str, expected: list[str]) -> list[dict]:
    script = SCRIPTS / f"{name}.py"
    log_path = FIXTURES / name / fixture
    rc, output = run([str(script), "--log-path", str(log_path), *extra_args])
    findings = []
    if rc != 1:
        findings.append({
            "severity": "high",
            "title": "regression: %s が %s でヒットしなかった(終了コード%d)" % (name, fixture, rc),
            "location": str(log_path),
            "detail": output[-500:],
        })
        return findings
    for text in expected:
        if text not in output:
            findings.append({
                "severity": "high",
                "title": "regression: %s の %s の出力に %s が無い" % (name, fixture, text),
                "location": str(log_path),
                "detail": output[-500:],
            })
    return findings


# --------------------------------------------------------------------------
# 2. SARIF出力の中身(指定したruleIdの有無)で判定するスクリプト
# --------------------------------------------------------------------------

# (スクリプト名, --log-pathに渡すCLIフラグ名, 見るべきruleId)
SARIF_PRESENCE_CASES: list[tuple[str, str, str]] = [
    ("bind_version_check", "--log-path", "bind-log-assertion-near-gsstsig"),
    ("java_cacerts_emudhra_check", "--log-path", "java-tls-failure-near-emudhra-root"),
    ("linux_kernel_cve202698432_check", "--log-path", "linux-kernel-cve-2026-98432-crash-lead"),
    ("linux_kernel_infinitycore_check", "--log-path", "linux-kernel-infinitycore-crash-lead"),
    ("php_version_check", "--log-path", "php-fpm-worker-crash"),
    ("python_brotli_check", "--log-path", "python-brotli-worker-crash"),
    ("node_version_check", "--log-path", "node-brotli-worker-crash"),
]


def check_sarif_presence_case(name: str, flag: str, rule_id: str, out_dir: Path) -> list[dict]:
    script = SCRIPTS / f"{name}.py"
    findings = []
    for case, expect_present in (("positive", True), ("negative", False)):
        log_path = FIXTURES / name / f"{case}.log"
        out_path = out_dir / f"{name}_{case}.sarif"
        rc, output = run([str(script), flag, str(log_path), "--out", str(out_path)])
        if rc != 0:
            findings.append({
                "severity": "high",
                "title": "regression: %s が %s 入力でエラー終了(終了コード%d)" % (name, case, rc),
                "location": str(log_path),
                "detail": output[-500:],
            })
            continue
        try:
            with open(out_path, encoding="utf-8") as f:
                sarif = json.load(f)
            present = any(r.get("ruleId") == rule_id for r in sarif["runs"][0]["results"])
        except (OSError, json.JSONDecodeError, KeyError, IndexError) as exc:
            findings.append({
                "severity": "high",
                "title": "regression: %s の %s 入力でSARIF出力を読めなかった" % (name, case),
                "location": str(out_path),
                "detail": str(exc),
            })
            continue
        if present != expect_present:
            findings.append({
                "severity": "high",
                "title": "regression: %s が %s 入力を誤判定(ruleId=%s)" % (name, case, rule_id),
                "location": str(log_path),
                "detail": "expected present=%s, got present=%s" % (expect_present, present),
            })
    return findings


def check_f5_bigip_apm_case(out_dir: Path) -> list[dict]:
    """f5_bigip_apm_check.pyはチェックごとに常に1件のSARIF resultを出すため、ruleIdの
    有無ではなく properties.severityLabel で判定する(他の7本とは異なる構造)。"""
    script = SCRIPTS / "f5_bigip_apm_check.py"
    findings = []
    for case, expect_high in (("positive", True), ("negative", False)):
        log_path = FIXTURES / "f5_bigip_apm_check" / f"{case}.log"
        out_path = out_dir / f"f5_bigip_apm_check_{case}.sarif"
        rc, output = run([
            str(script), "--apm-log", str(log_path),
            "--core-dir", "/nonexistent-core-dir-for-ci-regression",
            "--tmm-finish", "/nonexistent-tmm-finish-for-ci-regression",
            "--out", str(out_path),
        ])
        if rc != 0:
            findings.append({
                "severity": "high",
                "title": "regression: f5_bigip_apm_check が %s 入力でエラー終了(終了コード%d)" % (case, rc),
                "location": str(log_path),
                "detail": output[-500:],
            })
            continue
        try:
            with open(out_path, encoding="utf-8") as f:
                sarif = json.load(f)
            sev = next(
                r["properties"]["severityLabel"]
                for r in sarif["runs"][0]["results"]
                if r.get("ruleId") == "f5-bigip-apm-apm-log"
            )
        except (OSError, json.JSONDecodeError, KeyError, IndexError, StopIteration) as exc:
            findings.append({
                "severity": "high",
                "title": "regression: f5_bigip_apm_check の %s 入力でSARIF出力を読めなかった" % case,
                "location": str(out_path),
                "detail": str(exc),
            })
            continue
        got_high = sev == "high"
        if got_high != expect_high:
            findings.append({
                "severity": "high",
                "title": "regression: f5_bigip_apm_check が %s 入力を誤判定" % case,
                "location": str(log_path),
                "detail": "expected severity=high:%s, got severityLabel=%s" % (expect_high, sev),
            })
    return findings


def check_nemesiis_iis_case(out_dir: Path) -> list[dict]:
    """nemesiis_iis_check.pyのバナーモード(--server-header等)は常に1件のSARIF resultを
    出すため、ruleIdそのもので判定する(f5_bigip_apm_checkと同じ理由で他の本数とは別枠)。"""
    script = SCRIPTS / "nemesiis_iis_check.py"
    findings = []
    cases = [
        ("positive", ["--server-header", "Microsoft-IIS/10.0", "--x-aspnet-version", "4.0.30319"],
         "nemesiis-banner-exposed"),
        ("negative", ["--server-header", "nginx/1.24.0"], "nemesiis-banner-not-iis"),
    ]
    for case, extra_args, expected_rule in cases:
        out_path = out_dir / f"nemesiis_iis_check_{case}.sarif"
        rc, output = run([str(script), *extra_args, "--out", str(out_path)])
        if rc != 0:
            findings.append({
                "severity": "high",
                "title": "regression: nemesiis_iis_check が %s 入力でエラー終了(終了コード%d)" % (case, rc),
                "location": case,
                "detail": output[-500:],
            })
            continue
        try:
            with open(out_path, encoding="utf-8") as f:
                sarif = json.load(f)
            rule_ids = {r.get("ruleId") for r in sarif["runs"][0]["results"]}
        except (OSError, json.JSONDecodeError, KeyError, IndexError) as exc:
            findings.append({
                "severity": "high",
                "title": "regression: nemesiis_iis_check の %s 入力でSARIF出力を読めなかった" % case,
                "location": str(out_path),
                "detail": str(exc),
            })
            continue
        if expected_rule not in rule_ids:
            findings.append({
                "severity": "high",
                "title": "regression: nemesiis_iis_check が %s 入力を誤判定" % case,
                "location": case,
                "detail": "expected ruleId=%s, got=%s" % (expected_rule, sorted(rule_ids)),
            })
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="", help="findingsをJSONで書き出す場所(省略可)")
    args = ap.parse_args()

    findings: list[dict] = []
    tmp_out_dir = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "detection-regression-sarif"
    tmp_out_dir.mkdir(parents=True, exist_ok=True)

    total_checks = len(EXIT_CODE_CASES) + len(SARIF_PRESENCE_CASES) + 2

    for name, extra_args in EXIT_CODE_CASES:
        findings.extend(check_exit_code_case(name, extra_args))
    for name, extra_args, fixture, expected in OUTPUT_CONTAINS_CASES:
        findings.extend(check_output_contains_case(name, extra_args, fixture, expected))
    for name, flag, rule_id in SARIF_PRESENCE_CASES:
        findings.extend(check_sarif_presence_case(name, flag, rule_id, tmp_out_dir))
    findings.extend(check_f5_bigip_apm_case(tmp_out_dir))
    findings.extend(check_nemesiis_iis_case(tmp_out_dir))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(findings, f, ensure_ascii=False, indent=2)

    if findings:
        print("%d regression(s) found in these detection scripts:" % len(findings))
        for item in findings:
            print("  [%s] %s: %s" % (item["severity"], item["title"], item["detail"]))
        return 1

    print(
        "OK: all %d detection scripts classified their positive/negative fixtures correctly "
        "(plus %d rule-specific output checks)." % (total_checks, len(OUTPUT_CONTAINS_CASES))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
