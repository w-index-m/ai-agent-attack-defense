#!/usr/bin/env python3
"""cve_correlate: netcheckの結果から、公開CVEデータベース(NVD)への突合候補を作る

目的: `ghsa_lookup.py`と同じ方針(要約せず、構造化データのフィールドをそのまま転記するだけ)で、
netcheckが読み取ったバージョン文字列(SSHバナー、HTTPのServerヘッダ等)を手がかりに、
NVD(米国の公開CVEデータベース)へキーワード検索をかけ、候補になり得るCVEを一覧にする。

これは「診断」ではなく「手がかりからの絞り込み」:
- キーワードが一致しただけの**候補**であり、対象ソフトが実際にそのバージョンで影響を
  受けるかどうかの確認ではない(NVDのkeywordSearchは文字列の一致で、CPEの厳密一致ではない)
- banner/Serverヘッダの文字列は、運用側で書き換え・非表示にされていることがあり、
  正確とは限らない(netcheck本体のREADMEにも同じ注意がある)
- 本当に影響するか・パッチ適用状況は、**ベンダの公式アドバイザリ**で確認すること

やること(読み取りだけ):
  - netcheckの結果(JSON。画面の「結果をJSONで保存」、または /api/job の形)を読む
  - open[].banner / http[].server から、製品名+バージョンらしき文字列を抽出する
  - NVD CVE API 2.0(https://services.nvd.nist.gov/rest/json/cves/2.0)に
    keywordSearchで問い合わせ、返ってきたCVEのフィールドをそのまま転記する(要約しない)
  - Markdownレポートを出力する

やらないこと:
  - 対象への追加アクセス(問い合わせ先はNVDのAPIだけ)
  - CVEの内容の要約・言い換え・該当可否の断定

依存は標準ライブラリのみ(urllib.request)。ghsa_lookup.py と同じ設計方針。

使い方:
    python3 cve_correlate.py --netcheck-json netcheck-xxxx.json --out cve_report.md
"""
import argparse, json, os, re, sys, time
import urllib.error, urllib.parse, urllib.request

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = 15.0
UA = "ai-agent-attack-defense/cve_correlate (keyword lookup against NVD; read-only)"
DEFAULT_DELAY = 6.0  # NVD公開API(APIキー無し)は 5リクエスト/30秒 が目安。余裕を持たせる

# (正規表現, 抽出した製品名+バージョンの作り方)。EOL_HINTS(netcheck.py)と同じ発想の抽出。
PRODUCT_PATTERNS = [
    (re.compile(r"OpenSSH[_/\s](\d+\.\d+(?:p\d+)?)", re.I), lambda m: "OpenSSH %s" % m.group(1)),
    (re.compile(r"Apache(?:/|\s)(\d+\.\d+\.\d+)", re.I), lambda m: "Apache httpd %s" % m.group(1)),
    (re.compile(r"nginx(?:/|\s)(\d+\.\d+\.\d+)", re.I), lambda m: "nginx %s" % m.group(1)),
    (re.compile(r"Microsoft-IIS[/\s](\d+\.\d+)", re.I), lambda m: "Microsoft IIS %s" % m.group(1)),
    (re.compile(r"PHP/(\d+\.\d+\.\d+)", re.I), lambda m: "PHP %s" % m.group(1)),
    (re.compile(r"ProFTPD[/\s](\d+\.\d+\.\d+)", re.I), lambda m: "ProFTPD %s" % m.group(1)),
    (re.compile(r"vsftpd[/\s](\d+\.\d+\.\d+)", re.I), lambda m: "vsftpd %s" % m.group(1)),
    (re.compile(r"MySQL[/\s](\d+\.\d+\.\d+)", re.I), lambda m: "MySQL %s" % m.group(1)),
    (re.compile(r"Postfix(?:/|\s)(\d+\.\d+\.\d+)", re.I), lambda m: "Postfix %s" % m.group(1)),
]


def extract_candidates(report):
    """netcheckの結果(ジョブ全体のJSON)から、(host, port, 検索キーワード, 元の文字列)を抜き出す。
    重複キーワードはまとめる(同じ問い合わせを繰り返さない)。"""
    seen = {}
    for host in report.get("results", []):
        name = host.get("name", "?")
        for o in host.get("open", []):
            _collect(seen, name, o.get("port"), o.get("banner", ""))
        for h in host.get("http", []):
            srv = " ".join(x for x in (h.get("server", ""),) if x)
            _collect(seen, name, h.get("port"), srv)
    return seen  # {keyword: {"source": [(host, port, raw), ...]}}


def _collect(seen, name, port, raw):
    if not raw:
        return
    for rx, make in PRODUCT_PATTERNS:
        m = rx.search(raw)
        if m:
            kw = make(m)
            seen.setdefault(kw, {"sources": []})
            seen[kw]["sources"].append((name, port, raw))
            return  # 1つの文字列につき最初に一致したパターンだけ使う


def _get_json(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def query_nvd(keyword, results_per_page=5, timeout=TIMEOUT):
    """NVD CVE API 2.0 にキーワード検索をかける。戻り値は生のレスポンス(dict)。"""
    url = "%s?%s" % (NVD_API, urllib.parse.urlencode(
        {"keywordSearch": keyword, "resultsPerPage": results_per_page}))
    return _get_json(url, timeout)


def _best_cvss(metrics):
    """cvssMetricV31 > V30 > V2 の優先順で、最初の1件の(score, severity, vector)を返す。
    見つかった値をそのまま返し、推測で補わない。"""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(key) or []:
            d = m.get("cvssData", {})
            return d.get("baseScore"), d.get("baseSeverity"), d.get("vectorString")
    for m in metrics.get("cvssMetricV2") or []:
        d = m.get("cvssData", {})
        return d.get("baseScore"), m.get("baseSeverity"), d.get("vectorString")
    return None, None, None


def to_markdown(keyword, sources, response, max_show=5):
    lines = ["## キーワード: %s" % keyword, ""]
    lines.append("- **手がかりの出所**: " + "、".join(
        "%s:%s(%s)" % (h, p, raw) for h, p, raw in sources))
    total = response.get("totalResults", 0)
    lines.append("- **NVD上の一致件数**: %d件(先頭 %d件を表示)" % (total, min(total, max_show)))
    lines.append("")
    vulns = (response.get("vulnerabilities") or [])[:max_show]
    if not vulns:
        lines.append("候補になるCVEは見つからなかった(キーワード一致なし)。")
        lines.append("")
        return "\n".join(lines)
    for v in vulns:
        cve = v.get("cve", {})
        cve_id = cve.get("id", "(ID不明)")
        descs = cve.get("descriptions") or []
        en = next((d.get("value") for d in descs if d.get("lang") == "en"), None) or "(説明なし)"
        score, sev, vector = _best_cvss(cve.get("metrics") or {})
        lines.append("### %s" % cve_id)
        lines.append("- **説明(原文、英語)**: %s" % en)
        if score is not None:
            lines.append("- **CVSS**: %s(%s)%s" % (score, sev or "?", "、%s" % vector if vector else ""))
        else:
            lines.append("- **CVSS**: (NVDに記載なし)")
        lines.append("- **公表日**: %s" % cve.get("published", "(無し)"))
        lines.append("- **最終更新**: %s" % cve.get("lastModified", "(無し)"))
        lines.append("- **NVD上のページ**: https://nvd.nist.gov/vuln/detail/%s" % cve_id)
        refs = [r.get("url") for r in (cve.get("references") or []) if r.get("url")]
        if refs:
            lines.append("- **参照**: " + " , ".join(refs[:5]))
        lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--netcheck-json", required=True, help="netcheckの結果JSON(画面の「結果をJSONで保存」、または/api/jobの形)")
    ap.add_argument("--out", default="cve_report.md", help="Markdownの出力先")
    ap.add_argument("--json-out", help="NVDの生レスポンスもまとめてJSONで保存する場合の出力先")
    ap.add_argument("--max", type=int, default=0, help="問い合わせるキーワードの上限(0=無制限。超えた分は報告に記す)")
    ap.add_argument("--max-show", type=int, default=5, help="1キーワードあたり表示するCVEの上限")
    ap.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="NVD API呼び出しの間隔(秒)。レート制限への配慮")
    ap.add_argument("--timeout", type=float, default=TIMEOUT)
    args = ap.parse_args()

    try:
        report = json.load(open(args.netcheck_json, encoding="utf-8"))
    except (OSError, ValueError) as e:
        print("netcheckの結果JSONを読めなかった: %s" % e, file=sys.stderr)
        return 1

    candidates = extract_candidates(report)
    if not candidates:
        print("バナー/Serverヘッダから、製品名+バージョンらしき文字列が見つからなかった。")
        print("(既知の表記パターンに一致しなかっただけで、対象にCVEが無いという意味ではない。)")
        return 0

    keywords = sorted(candidates)
    skipped = keywords[args.max:] if args.max else []
    if args.max:
        keywords = keywords[:args.max]

    raw_all = {}
    errors = []
    sections = []
    for i, kw in enumerate(keywords):
        try:
            resp = query_nvd(kw, args.max_show, args.timeout)
        except urllib.error.HTTPError as e:
            errors.append("%s: NVDがエラーを返した(HTTP %d)" % (kw, e.code))
            continue
        except (urllib.error.URLError, OSError) as e:
            errors.append("%s: 接続できなかった(%s)" % (kw, e))
            continue
        raw_all[kw] = resp
        sections.append(to_markdown(kw, candidates[kw]["sources"], resp, args.max_show))
        if i < len(keywords) - 1:
            time.sleep(args.delay)

    with open(args.out, "w", encoding="utf-8") as f:
        f.write("# netcheck結果とNVDの突合候補\n\n")
        f.write("netcheckが読み取ったバナー/Serverヘッダの文字列を手がかりに、NVD(公開CVEデータベース)へ"
                "キーワード検索をかけた結果。**フィールドをそのまま転記したもので、要約・該当可否の判断はしていない。**\n\n")
        f.write("> ⚠️ キーワードが一致しただけの候補であり、対象ソフトが実際にそのバージョンで影響を受けるかの"
                "確認ではない。バナー/Serverヘッダの文字列は書き換え・非表示にされていることがある。実際に影響するか・"
                "パッチ適用状況は、ベンダの公式アドバイザリで確認すること。\n\n")
        for sec in sections:
            f.write(sec)
            f.write("\n---\n\n")
        if skipped:
            f.write("## 件数の上限(--max %d)のため、調べなかったキーワード\n\n" % args.max)
            for kw in skipped:
                f.write("- %s\n" % kw)
            f.write("\n")
        if errors:
            f.write("## 取得できなかったもの\n\n")
            for e in errors:
                f.write("- %s\n" % e)

    if args.json_out:
        json.dump(raw_all, open(args.json_out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    print("突合したキーワード: %d件 / 失敗: %d件" % (len(sections), len(errors))
          + (" / 上限で未調査: %d件" % len(skipped) if skipped else ""))
    for e in errors:
        print("  ⚠ %s" % e)
    print("出力:", args.out)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
