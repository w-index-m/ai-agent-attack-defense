#!/usr/bin/env python3
"""shared/taxonomy.json を唯一の定義（single source of truth）として、各ツールが
それに追従しているかを検査する「ズレ検知（drift guard）」。

目的: 検知/防御タグ（R1–R8 / ③）・攻撃連鎖・対応スキャナ・検知ルールの網羅表の
定義が各ファイルに点在してコピーされているため、片方だけ更新して他方を忘れる
「最新化漏れ」が起きやすい。この検査を CI に入れ、ズレがあればビルドを失敗させる。

検査項目:
  1. netcheck.py / vuln_triage.html が使う R タグが taxonomy に定義済みか
  2. vuln_triage.html の対応スキャナ（parseOne と絞り込み）が taxonomy と一致するか
  3. vuln_triage.html の攻撃連鎖（CHAIN）が taxonomy と一致するか
  4. detections/ の各バックエンドのルール有無が taxonomy の網羅表と一致するか
  5. R1–R8 が detections/README.md と defense-detection-notes.md に記載されているか
  6. ガバナンス G1–G6 の説明が、defense-detection-notes.md §7.3 の表と一致するか
  7. R41 の Sigma の親バイナリ一覧が security-scan/gtfobins-shell-binaries.json と一致するか
  8. R45–R50 の一覧(security-scan/cms-known-exploit-endpoints.json)の文字列が、すべて対応する Sigma にあるか
  9. R51 の印の一覧(security-scan/web-fuzz-payload-markers.json)の正規表現と User-Agent が、すべて Sigma にあるか
 10. R52 の一覧(security-scan/meterpreter-c2-indicators.json)のポート・閾値・ステージャ型コマンドの正規表現が、Sigma と一致するか
 11. R53–R57 の印の一覧(security-scan/web-agent-trace-indicators.json)の正規表現・ドメイン・ホスト名・JWT の接頭辞が、すべて対応する Sigma にあるか

標準ライブラリだけで動く（Python 3.8+）。外部ネットワークもサブプロセスも使わない。
    python3 -I tools/check_consistency.py
"""
import ast
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rp(*parts):
    return os.path.join(ROOT, *parts)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def tag_like(s):
    """R タグらしい文字列か（R1..R9 / ③ で始まる）。"""
    return bool(re.fullmatch(r"R\d+", s)) or s.startswith("③")


def python_string_literals(src):
    """Python ソースから文字列リテラルだけを取り出す（コメントは対象外）。"""
    out = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.append(node.value)
    return out


def quoted_values_for_key(src, key):
    """JS/JSON 風ソースから `key:"..."` / `key="..."` の値を集める。"""
    vals = []
    for m in re.finditer(r"[\s,{(]%s\s*[:=]\s*\"([^\"]*)\"" % re.escape(key), src):
        vals.append(m.group(1))
    return vals


def extract_js_array(src, name):
    """`var NAME=[ "...","..." ];` の文字列要素を取り出す。"""
    m = re.search(r"var\s+%s\s*=\s*\[(.*?)\]\s*;" % re.escape(name), src, re.S)
    if not m:
        return None
    return re.findall(r"\"((?:[^\"\\]|\\.)*)\"", m.group(1))


def main():
    errors = []
    tax = json.loads(read(rp("shared", "taxonomy.json")))
    catalog = set(tax["detection_tags"].keys())
    scanners = set(tax["triage_scanners"])

    # 1. netcheck.py / vuln_triage.html が使う R タグは定義済みか --------------
    nc_src = read(rp("netcheck", "netcheck.py"))
    nc_tags = {s for s in python_string_literals(nc_src) if tag_like(s)}
    for t in sorted(nc_tags - catalog):
        errors.append("netcheck/netcheck.py: 未定義の検知/防御タグ %r。shared/taxonomy.json の detection_tags に追加してください。" % t)

    vt_src = read(rp("vuln_triage.html"))
    vt_tags = {s for s in quoted_values_for_key(vt_src, "r") if tag_like(s)}
    for t in sorted(vt_tags - catalog):
        errors.append("vuln_triage.html: 未定義の検知/防御タグ %r。shared/taxonomy.json の detection_tags に追加してください。" % t)

    # 2. vuln_triage の対応スキャナが taxonomy と一致するか ---------------------
    parse_tools = set(re.findall(r"tool\s*=\s*\"([a-z0-9]+)\"", vt_src))
    if parse_tools != scanners:
        errors.append("vuln_triage.html: parseOne の対応スキャナ %s が shared/taxonomy.json の triage_scanners %s と一致しません。"
                      % (sorted(parse_tools), sorted(scanners)))

    sel = re.search(r"id=\"f-tool\".*?</select>", vt_src, re.S)
    if sel:
        opts = set(re.findall(r"<option value=\"([a-z0-9]+)\">", sel.group(0)))
        if opts != scanners:
            errors.append("vuln_triage.html: ツール絞り込み（f-tool）の選択肢 %s が triage_scanners %s と一致しません。"
                          % (sorted(opts), sorted(scanners)))
    else:
        errors.append("vuln_triage.html: ツール絞り込み（id=\"f-tool\"）が見つかりません。")

    # 3. vuln_triage の攻撃連鎖（CHAIN）が taxonomy と一致するか ----------------
    chain = extract_js_array(vt_src, "CHAIN")
    if chain is None:
        errors.append("vuln_triage.html: 攻撃連鎖（var CHAIN）が見つかりません。")
    elif chain != tax["attack_chain"]:
        errors.append("vuln_triage.html: 攻撃連鎖（CHAIN）が shared/taxonomy.json の attack_chain と一致しません。どちらかに合わせてください。")

    # 4. detections の網羅表どおりにルールが存在するか -------------------------
    cov = tax["detections_coverage"]
    backends = cov["backends"]
    for tag, row in cov["matrix"].items():
        n = tag[1:]  # "R3" -> "3"
        for backend, expected in row.items():
            be = backends[backend]
            d = rp(*be["dir"].split("/"))
            if be["mode"] == "per_tag_file":
                hits = glob.glob(os.path.join(d, "r%s_*.%s" % (n, be["ext"])))
                if expected and not hits:
                    errors.append("detections/%s: %s のルールファイル（r%s_*.%s）が見つかりません（網羅表では present）。追加するか taxonomy の matrix を直してください。"
                                  % (backend, tag, n, be["ext"]))
                if not expected and hits:
                    errors.append("detections/%s: %s のルールファイルが存在します（%s）が、網羅表では未対応（false）です。taxonomy の matrix を true にしてください。"
                                  % (backend, tag, ", ".join(os.path.basename(h) for h in hits)))
            else:  # combined_file（falco など）: present のみ、タグ参照の有無で確認
                if expected:
                    body = "".join(read(p) for p in glob.glob(os.path.join(d, "*.%s" % be["ext"])))
                    if not re.search(r"\b%s\b" % re.escape(tag), body):
                        errors.append("detections/%s: 統合ファイル内に %s の参照が見つかりません（網羅表では present）。"
                                      % (backend, tag))

    # 5. R1–R8 がノート類に記載されているか -----------------------------------
    for doc in ("security-scan/detections/README.md", "security-scan/defense-detection-notes.md"):
        text = read(rp(*doc.split("/")))
        for tag in ("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"):
            if tag not in text:
                errors.append("%s: %s の記載が見つかりません。" % (doc, tag))

    # 6. ガバナンス G1–G6 の説明が、ノート(§7.3 の表)と一致するか ---------------
    notes = read(rp("security-scan", "defense-detection-notes.md"))
    rows = dict(re.findall(r"^\|\s*(G\d)\s*\|\s*([^|]+?)\s*\|", notes, re.M))
    for gid, text in tax.get("governance_events", {}).items():
        if gid.startswith("_"):
            continue
        if gid not in rows:
            errors.append("defense-detection-notes.md: %s の行(§7.3 の表)が見つかりません。" % gid)
        elif rows[gid] != text:
            errors.append("%s の説明が、shared/taxonomy.json（%r）と defense-detection-notes.md §7.3（%r）で一致しません。" % (gid, text, rows[gid]))
    for gid in rows:
        if gid not in tax.get("governance_events", {}):
            errors.append("defense-detection-notes.md の %s が shared/taxonomy.json の governance_events にありません。" % gid)

    # 7. R41 の Sigma の親バイナリ一覧が、共有の一覧 JSON と一致するか -----------
    #    (security-scan/gtfobins-shell-binaries.json を唯一の定義とし、スクリプトもこれを読む)
    gtfo_json = rp("security-scan", "gtfobins-shell-binaries.json")
    gtfo_sigma = rp("security-scan", "detections", "sigma", "r41_gtfobins_shell_escape.yml")
    if os.path.exists(gtfo_json) and os.path.exists(gtfo_sigma):
        g = json.loads(read(gtfo_json))
        extra = g.get("sigma_extra_parent_suffixes", {})
        want_core = sorted(["/" + n for n in g["core"]] + extra.get("core", []))
        want_all = sorted(["/" + n for n in g["core"] + g["context_only"]] + extra.get("core", []) + extra.get("context_only", []))
        want_shells = sorted("/" + n for n in g["child_shells"])
        want_elev = sorted("/" + n for n in g["elevators"])

        def yaml_lists(text, key):
            out = []
            for m in re.finditer(r"^\s*%s:\n((?:\s+- '[^']*'\n)+)" % re.escape(key), text, re.M):
                out.append(sorted(re.findall(r"- '([^']*)'", m.group(1))))
            return out

        docs = read(gtfo_sigma).split("\n---\n")
        expect = [want_core, want_all, want_all]
        if len(docs) != 3:
            errors.append("r41_gtfobins_shell_escape.yml: 3つの文書(base/sudo/SUID)を想定していますが %d 個です。" % len(docs))
        for i, (doc, want) in enumerate(zip(docs, expect)):
            parents = yaml_lists(doc, "ParentImage|endswith")
            if parents != [want]:
                errors.append("r41_gtfobins_shell_escape.yml(%d番目の文書): ParentImage の一覧が gtfobins-shell-binaries.json と一致しません。" % (i + 1))
            if yaml_lists(doc, "Image|endswith") != [want_shells]:
                errors.append("r41_gtfobins_shell_escape.yml(%d番目の文書): 子シェル(Image)の一覧が child_shells と一致しません。" % (i + 1))
        if len(docs) >= 2 and yaml_lists(docs[1], "GrandparentImage|endswith") != [want_elev]:
            errors.append("r41_gtfobins_shell_escape.yml(sudo の文書): GrandparentImage の一覧が elevators と一致しません。")

    # 8. R45–R50 の一覧(security-scan/cms-known-exploit-endpoints.json)の文字列が、すべて Sigma にあるか ---
    #    (一覧を唯一の定義とし、cms_attack_check.py もこれを読む。各項目の rule(R45〜R50)に対応する
    #     r{番号}_*.yml と比べる。Sigma の contains は大文字小文字を区別しないので、小文字にそろえる)
    cms_json = rp("security-scan", "cms-known-exploit-endpoints.json")
    if os.path.exists(cms_json):
        for entry in json.loads(read(cms_json))["entries"]:
            rule = entry.get("rule", "")
            files = glob.glob(rp("security-scan", "detections", "sigma", "%s_*.yml" % rule.lower()))
            if rule not in catalog or len(files) != 1:
                errors.append("cms-known-exploit-endpoints.json: %s の rule %r に対応する Sigma(r番号_*.yml)が1つに決まりません。" % (entry["id"], rule))
                continue
            text = read(files[0])
            # 値として書いた文字列だけを拾う(`key: '...'` と `- '...'`。説明文の ' は拾わない)
            sigma_strings = {v.lower() for v in re.findall(r"(?:^\s*-\s*|:\s+)'([^']*)'\s*$", text, re.M)}
            name = os.path.basename(files[0])
            for alt in entry["match"]:
                for key in ("target_any", "target_all", "body_any", "body_all", "ua_any"):
                    for needle in alt.get(key, []):
                        if needle.lower() not in sigma_strings:
                            errors.append("%s: 一覧の %s(%s)の %r がありません。" % (name, entry["id"], key, needle))
            for cve in entry["cve"]:
                if cve.lower() not in text.lower():
                    errors.append("%s: 一覧の %s がルールの説明にありません。" % (name, cve))

    # 9. R51 の印の一覧(security-scan/web-fuzz-payload-markers.json)が、すべて Sigma にあるか ---
    #    (一覧を唯一の定義とし、web_fuzz_burst_check.py もこれを読む。Sigma 側は YAML の単一引用符の
    #     値('' が ' を表す)として書くので、それを戻して比べる。正規表現は大文字小文字もそのまま比べる)
    fuzz_json = rp("security-scan", "web-fuzz-payload-markers.json")
    fuzz_yml = rp("security-scan", "detections", "sigma", "r51_web_scanner_fuzzing_burst.yml")
    if os.path.exists(fuzz_json):
        if not os.path.exists(fuzz_yml):
            errors.append("web-fuzz-payload-markers.json に対応する r51_web_scanner_fuzzing_burst.yml がありません。")
        else:
            text = read(fuzz_yml)
            values = {v.replace("''", "'") for v in re.findall(r"^\s*-\s*'((?:[^']|'')*)'\s*$", text, re.M)}
            markers = json.loads(read(fuzz_json))
            for sub in markers["subsignatures"]:
                if "selection_%s:" % sub["id"] not in text:
                    errors.append("r51_web_scanner_fuzzing_burst.yml: selection_%s がありません。" % sub["id"])
                for pat in sub["patterns"]:
                    if pat not in values:
                        errors.append("r51_web_scanner_fuzzing_burst.yml: 一覧の %s の正規表現 %r がありません。" % (sub["id"], pat))
            for ua in markers["scanner_user_agents"]:
                if ua not in values:
                    errors.append("r51_web_scanner_fuzzing_burst.yml: 一覧の User-Agent %r がありません。" % ua)

    # 10. R52 の一覧(security-scan/meterpreter-c2-indicators.json)が、Sigma と一致するか ---
    #     (一覧を唯一の定義とし、meterpreter_c2_check.py もこれを読む。Sigma は閾値・ポート・正規表現を
    #      YAML に直接書くので、それぞれが YAML にあるかを文字列で照合する)
    m_json = rp("security-scan", "meterpreter-c2-indicators.json")
    m_yml = rp("security-scan", "detections", "sigma", "r52_meterpreter_c2_staging.yml")
    if os.path.exists(m_json):
        if not os.path.exists(m_yml):
            errors.append("meterpreter-c2-indicators.json に対応する r52_meterpreter_c2_staging.yml がありません。")
        else:
            text = read(m_yml)
            values = {v.replace("''", "'") for v in re.findall(r"^\s*-\s*'((?:[^']|'')*)'\s*$", text, re.M)}
            ind = json.loads(read(m_json))
            for c in ind["stager_cradles"]:
                if c["pattern"] not in values:
                    errors.append("r52_meterpreter_c2_staging.yml: 一覧の %s の正規表現 %r がありません。" % (c["id"], c["pattern"]))
            for z in ind["server_zones"]:
                if z not in values:
                    errors.append("r52_meterpreter_c2_staging.yml: 一覧のゾーン %r がありません。" % z)
            ports_in_yml = set(re.findall(r"^\s*-\s*(\d+)\s*$", text, re.M))
            for port in ind["common_egress_ports"] + [p["port"] for p in ind["default_handler_ports"]]:
                if str(port) not in ports_in_yml:
                    errors.append("r52_meterpreter_c2_staging.yml: 一覧のポート %s がありません。" % port)
            th = ind["thresholds"]
            for key, pat in (("small_flow_max_bytes_in", r"bytes_in\|lte:\s*%d\b"),
                             ("stage_min_bytes_in", r"bytes_in\|gte:\s*%d\b"),
                             ("stage_small_min_bytes_in", r"bytes_in\|gte:\s*%d\b"),
                             ("inline_min_duration_seconds", r"duration\|gte:\s*%d\b")):
                if not re.search(pat % th[key], text):
                    errors.append("r52_meterpreter_c2_staging.yml: 閾値 %s=%s が Sigma にありません。" % (key, th[key]))

    # 11. R53–R57 の印の一覧(security-scan/web-agent-trace-indicators.json)が、すべて Sigma にあるか ---
    #     (一覧を唯一の定義とし、web_agent_trace_check.py もこれを読む。Sigma 側は単一引用符の値として書く。
    #      ドメインの接尾辞は Sigma では「.接尾辞」の endswith として書くので、その形で探す)
    w_json = rp("security-scan", "web-agent-trace-indicators.json")
    if os.path.exists(w_json):
        ind = json.loads(read(w_json))
        acc = ind["r53_synthetic_account"]
        weak = {x["id"]: x for x in acc["weak"]}
        expect = {
            "r53_synthetic_account_burst.yml":
                [p for x in acc["strong"] if x["id"] != "payload_in_name" for p in x["patterns"]]
                + [acc["epoch"]["pattern"]] + weak["word_number"]["patterns"]
                + ["." + d for d in weak["reserved_domain"]["domain_suffixes"]],
            "r54_user_agent_rotation.yml": ind["r54_ua_payload_patterns"],
            "r55_jwt_alg_none.yml": ind["r55_jwt"]["b64_header_prefixes"],
            "r56_host_header_ssrf.yml":
                ind["r56_ssrf_hosts"]["metadata_hosts"] + ind["r56_ssrf_hosts"]["loopback_names"]
                + ["." + d for d in ind["r56_ssrf_hosts"]["oast_suffixes"] + ind["r56_ssrf_hosts"]["rebinding_suffixes"]],
            "r57_injection_error_spike_log_forging.yml":
                ind["r57_logforge"]["crlf_patterns"] + ind["r57_logforge"]["forged_line_patterns"],
        }
        for name, wanted in expect.items():
            path = rp("security-scan", "detections", "sigma", name)
            if not os.path.exists(path):
                errors.append("web-agent-trace-indicators.json に対応する %s がありません。" % name)
                continue
            text = read(path)
            values = {v.replace("''", "'") for v in re.findall(r"^\s*-\s*'((?:[^']|'')*)'\s*$", text, re.M)}
            for v in wanted:
                if v not in values:
                    errors.append("%s: 一覧の値 %r がありません。" % (name, v))

    # 結果 --------------------------------------------------------------------
    if errors:
        print("❌ 定義のズレ（最新化漏れ）を検出しました:\n")
        for e in errors:
            print("  - " + e)
        print("\n直し方: shared/README.md の「追加のチェックリスト」に従い、shared/taxonomy.json を唯一の定義として各ツールを合わせてください。")
        return 1
    print("✅ 整合性チェック OK: 検知/防御タグ・スキャナ・攻撃連鎖・検知ルールの網羅表は shared/taxonomy.json と一致しています。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
