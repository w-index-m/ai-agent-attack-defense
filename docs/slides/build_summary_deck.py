#!/usr/bin/env python3
"""Build the Claude Agent PoC results-summary deck (JA + EN) with deck_style."""
import sys, os
sys.path.insert(0, "/home/user/ai-agent-attack-defense/docs/slides")
import deck_style as ds
from pptx import Presentation
from pptx.util import Inches, Pt

OUT = "/home/user/ai-agent-attack-defense/docs/slides"


def new_deck():
    prs = Presentation()
    prs.slide_width = Inches(ds.W_IN); prs.slide_height = Inches(ds.H_IN)
    return prs


def blank(prs):
    return prs.slides.add_slide(prs.slide_layouts[6])


def title_slide(prs, title, sub, foot, face):
    s = blank(prs); ds.set_background(s, "deep")
    ds.rect(s, 0, 0, ds.W_IN, ds.BAR_H, "amber")
    ds.txt(s, title, 0.8, 2.5, ds.W_IN - 1.6, 1.6, size=36, bold=True, color="paper", face=face)
    ds.txt(s, sub, 0.8, 4.1, ds.W_IN - 1.6, 1.2, size=18, color="amber", face=face)
    ds.txt(s, foot, 0.8, 6.6, ds.W_IN - 1.6, 0.5, size=12, color="foot_dark", face=face)
    return s


def head(s, title, face):
    ds.header_bar(s)
    ds.txt(s, title, ds.TITLE_BOX[0], ds.TITLE_BOX[1], ds.TITLE_BOX[2], ds.TITLE_BOX[3],
           size=26, bold=True, color="deep", face=face)


def content(prs, title, foot, page, face):
    s = blank(prs); ds.set_background(s, "paper"); head(s, title, face)
    ds.footer(s, foot, page, face=face)
    return s


def bullets(s, items, x, y, w, face, size=15, gap=0.62):
    for i, it in enumerate(items):
        ds.txt(s, "●", x, y + i * gap, 0.3, 0.5, size=12, color="amber", face=face)
        ds.txt(s, it, x + 0.32, y + i * gap - 0.03, w - 0.32, gap, size=size, color="ink", face=face)


def flow(s, steps, y, face):
    n = len(steps); gapx = 0.3
    w = (ds.W_IN - 1.2 - gapx * (n - 1)) / n
    x = 0.6
    cols = ["teal", "amber", "blue", "red", "brown"]
    for i, (h, b) in enumerate(steps):
        ds.card(s, x, y, w, 1.7, h, b, color=cols[i % len(cols)], hs=14, bs=11, face=face)
        if i < n - 1:
            ds.arrow(s, x + w + 0.02, y + 0.85, x + w + gapx - 0.02, y + 0.85)
        x += w + gapx


def build(lang):
    face = ds.FONT_JA if lang == "ja" else ds.FONT_EN
    prs = new_deck()
    T = TXT[lang]
    foot = T["foot"]
    p = 1

    title_slide(prs, T["title"], T["subtitle"], T["titlefoot"], face)

    # 2. What it is
    s = content(prs, T["s2_h"], foot, p, face); p += 1
    bullets(s, T["s2"], 0.7, 1.4, ds.W_IN - 1.4, face)

    # 3. flow
    s = content(prs, T["s3_h"], foot, p, face); p += 1
    ds.txt(s, T["s3_note"], 0.6, 1.25, ds.W_IN - 1.2, 0.5, size=13, color="sub", face=face)
    flow(s, T["s3_steps"], 2.6, face)

    # 4. 16 classes
    s = content(prs, T["s4_h"], foot, p, face); p += 1
    ds.txt(s, T["s4_note"], 0.6, 1.2, ds.W_IN - 1.2, 0.5, size=13, color="sub", face=face)
    cols3 = [T["s4_c1"], T["s4_c2"], T["s4_c3"]]
    heads3 = [T["s4_c1h"], T["s4_c2h"], T["s4_c3h"]]
    cw = (ds.W_IN - 1.2 - 0.6) / 3; cx = 0.6
    for i in range(3):
        ds.card(s, cx, 1.9, cw, 4.5, heads3[i], "\n".join(cols3[i]),
                color=["red", "amber", "blue"][i], hs=15, bs=12.5, face=face)
        cx += cw + 0.3

    # 5. recon
    s = content(prs, T["s5_h"], foot, p, face); p += 1
    bullets(s, T["s5"], 0.7, 1.4, ds.W_IN - 1.4, face)

    # 6. knowledge graph
    s = content(prs, T["s6_h"], foot, p, face); p += 1
    bullets(s, T["s6"], 0.7, 1.4, ds.W_IN - 1.4, face)
    ds.card(s, 0.7, 4.6, ds.W_IN - 1.4, 1.6, T["s6_legend_h"], T["s6_legend"], color="teal", hs=14, bs=13, face=face)

    # 7. killchains
    s = content(prs, T["s7_h"], foot, p, face); p += 1
    ds.txt(s, T["s7_note"], 0.6, 1.2, ds.W_IN - 1.2, 0.5, size=13, color="sub", face=face)
    kc = T["s7_chains"]
    cw = (ds.W_IN - 1.2 - 0.3) / 2; cx = 0.6; cy = 1.9
    for i, (h, b) in enumerate(kc):
        x = 0.6 + (i % 2) * (cw + 0.3)
        y = 1.9 + (i // 2) * 2.2
        ds.card(s, x, y, cw, 2.0, h, b, color="red" if "CRITICAL" in h else "amber", hs=14, bs=12, face=face)

    # 8. report
    s = content(prs, T["s8_h"], foot, p, face); p += 1
    bullets(s, T["s8"], 0.7, 1.4, ds.W_IN - 1.4, face)

    # 9. absorbed OSS
    s = content(prs, T["s9_h"], foot, p, face); p += 1
    cw = (ds.W_IN - 1.2 - 0.6) / 3; cx = 0.6
    for i, (h, b) in enumerate(T["s9_cards"]):
        ds.card(s, cx, 2.0, cw, 3.8, h, b, color=["teal", "amber", "blue"][i], hs=15, bs=12, face=face)
        cx += cw + 0.3

    # 10. honest caveat
    s = content(prs, T["s10_h"], foot, p, face); p += 1
    ds.box(s, 0.6, 1.4, ds.W_IN - 1.2, 1.2, "rose", "red")
    ds.txt(s, T["s10_lead"], 0.8, 1.55, ds.W_IN - 1.6, 1.0, size=14, bold=True, color="wine", face=face)
    bullets(s, T["s10"], 0.7, 2.9, ds.W_IN - 1.4, face, size=14, gap=0.72)

    # 10b. verification lesson (candidate != confirmed)
    s = content(prs, T["s10b_h"], foot, p, face); p += 1
    ds.txt(s, T["s10b_note"], 0.6, 1.2, ds.W_IN - 1.2, 0.6, size=13, color="sub", face=face)
    cw = (ds.W_IN - 1.2 - 0.3) / 2
    ds.card(s, 0.6, 1.95, cw, 2.5, T["s10b_c1h"], T["s10b_c1"], color="amber", hs=14, bs=12, face=face)
    ds.card(s, 0.6 + cw + 0.3, 1.95, cw, 2.5, T["s10b_c2h"], T["s10b_c2"], color="red", hs=14, bs=12, face=face)
    ds.box(s, 0.6, 4.7, ds.W_IN - 1.2, 1.5, "mist", "line")
    ds.txt(s, T["s10b_flow"], 0.8, 4.85, ds.W_IN - 1.6, 1.2, size=13.5, color="deep", bold=True, face=face)

    # 11. run + summary
    s = content(prs, T["s11_h"], foot, p, face); p += 1
    ds.card(s, 0.6, 1.4, ds.W_IN - 1.2, 1.9, T["s11_run_h"], T["s11_run"], color="slate",
            hs=14, bs=12.5, face=ds.FONT_MONO)
    bullets(s, T["s11"], 0.7, 3.7, ds.W_IN - 1.4, face)

    path = os.path.join(OUT, f"claude-agent-poc-summary{'' if lang=='ja' else '_EN'}.pptx")
    prs.save(path)
    print("saved", path, "slides", len(prs.slides._sldIdLst))


TXT = {
 "ja": {
  "title": "CLAUDE AGENT PoC",
  "subtitle": "2ツール駆動のReActペンテストエージェント — 結果まとめ",
  "titlefoot": "Claude自作 / 既存SDK不使用 / モックLLMでオフライン駆動",
  "foot": "Claude Agent PoC 結果まとめ",
  "s2_h": "これは何か",
  "s2": [
   "http_request と report_finding の「2ツールだけ」で動くReActループ(自作・既存エージェントSDK不使用)。",
   "モックLLMでオフライン駆動。外部APIキー不要・完全ローカルで再現できる。",
   "対象は内蔵の脆弱ラボアプリ(:5000)。実レスポンスから証拠を構築し、捏造しない。",
   "周辺機能(16クラス攻撃・ポートスキャン・知識グラフ・キルチェーン・レポート・3D UI)を統合。",
   "エージェント本体は最小、ツールキットは充実、という構成。",
  ],
  "s3_h": "全体フロー",
  "s3_note": "recon → 攻撃(16クラス) → 知識グラフ蓄積 → キルチェーン相関 → レポート出力。",
  "s3_steps": [
   ("① recon", "58ポートを走査\nバナー→CVE候補\nホバーで調査結果"),
   ("② 攻撃(16)", "各クラスをエージェントが実行\n実レスポンスで成立確認"),
   ("③ 知識グラフ", "Fact-Intentを\n実行をまたいで蓄積"),
   ("④ キルチェーン", "Factを相関させ\n複合攻撃経路を合成"),
   ("⑤ レポート", "カバレッジ/仕組み/証拠\n/対策をMD出力"),
  ],
  "s4_h": "検証した16の脆弱性クラス",
  "s4_note": "SQLi/cmdi/traversal(3) + Strix相当(9) + 対象アプリ独自(4)。すべてエージェント経由・実レスポンスで成立。",
  "s4_c1h": "基本(3)",
  "s4_c1": ["SQLi(8パターン) A03/CWE-89", "cmdi A03/CWE-78", "traversal A01/CWE-22"],
  "s4_c2h": "Strix相当(9)",
  "s4_c2": ["xss A03/CWE-79", "ssrf A10/CWE-918", "open_redirect CWE-601",
            "header_injection CWE-113", "mail_header_injection CWE-93",
            "mass_assignment CWE-915", "account_enum CWE-204",
            "clickjacking CWE-1021", "deserialize A08/CWE-502"],
  "s4_c3h": "対象アプリ独自(4)",
  "s4_c3": ["second_order SQLi CWE-89", "idor/BOLA CWE-639", "csrf CWE-352", "session fixation CWE-384",
            "", "※ idor/csrf/fixationは", "  セッション(Cookie)保持が必要", "  →http_requestにSession対応を追加"],
  "s5_h": "recon強化(ポートスキャン)",
  "s5": [
   "疑似クライアントとして各ポートへTCP接続+バナー取得(zgrab2相当)。走査対象を15→58ポートに拡大。",
   "DB/キャッシュ/管理UI/メール/RPC/SMB/Docker/VNC等の主要サービスをカバー。",
   "バナーのサービス・バージョンから既知CVE候補を突合(Apache 2.4.49→CVE-2021-41773、",
   "  nginx<1.21→CVE-2021-23017、OpenSSH 8.5-9.7→CVE-2024-6387、vsftpd 2.3.4→CVE-2011-2523 等)。",
   "ポートタイルのホバーで「<port>/tcp 調査結果: サービス/バナー/CVE候補/検査種別」を表示。",
   "※CVE候補はバナー版数からの推定(要確認)で、能動的な攻撃ではない。",
  ],
  "s6_h": "知識グラフ(Fact-Intent)",
  "s6": [
   "Cairn流の記憶として、recon(開放ポート)と攻撃(検知)のFactを実行をまたいで蓄積。",
   "ホスト→攻撃面→検知した攻撃→リスク(結末)を六角形ノードで可視化。",
   "繰り返し実行すると知識が積み上がり、全体像が1画面で見える。",
  ],
  "s6_legend_h": "グラフの読み方(凡例)",
  "s6_legend": "ホスト ▶ 攻撃面(開放ポート) ▶ 検知した攻撃(クラス:重大度) ▶ リスク(結末)",
  "s7_h": "キルチェーン(Strix探索 × Cairn相関)",
  "s7_note": "蓄積したFactを相関させ、単体モジュールでは見えない複合攻撃経路を合成(Factが揃った経路のみ)。",
  "s7_chains": [
   ("[CRITICAL] サーバー完全掌握(RCE)", "recon→traversal/SQLiで足がかり→cmdi/deserializeでroot→横展開・バックドア→完全掌握"),
   ("[CRITICAL] データ全漏洩", "SQLi UNION抽出→2次SQLiでDB全件→IDORで全ユーザー機微情報→なりすまし"),
   ("[CRITICAL] SSRF内部ピボット", "SSRFで内部メタデータ(秘密鍵)→クラウド認証情報→内部横展開"),
   ("[HIGH] セッション乗っ取り", "XSSでCookie窃取/セッション固定/CSRF→セッション乗っ取り→なりすまし"),
  ],
  "s8_h": "レポート出力(Markdown・日英)",
  "s8": [
   "「レポート出力(MD)」ボタン/`/report`で、蓄積Factからレポートを生成・ダウンロード。",
   "サマリー(重大度別件数)/ 検査カバレッジ表(全クラス × OWASP × CWE)。",
   "各検知: 攻撃の仕組み(どう漏れるか)/ ペイロード例 / OWASP・CWEの一言解説 / リスク / 影響 / 実証拠 / 対策。",
   "複合攻撃経路(キルチェーン)/ 推奨対策方針。",
   "蓄積した実レスポンス(Fact)からのみ構成し、無根拠な記載はしない。",
  ],
  "s9_h": "取り込んだOSSの良いとこ(Claude-Driven)",
  "s9_cards": [
   ("Strix", "・クラス別の探索/攻撃モジュール\n・scan-mode(quick / deep=全16クラス)\n・バナー→CVE候補の版数チェック"),
   ("Cairn", "・Fact-Intent 知識グラフ(記憶)\n・実行をまたいだ蓄積\n・Factを相関→キルチェーン合成"),
   ("CAI / METATRON / PentestGPT", "・構造化レポート/DB記録の発想\n・OWASP/CWEフレームワーク対応\n・カバレッジ(coverage)の提示"),
  ],
  "s10_h": "重要な前提(正直な範囲)",
  "s10_lead": "攻撃クラスの「成立」は、PoC内蔵の脆弱ラボアプリ(:5000)向けに検証したもの。",
  "s10": [
   "recon(ポート/バナー/CVE候補)は、指定したTARGETの実ホストに対する実測。",
   "一方、クラス別シナリオはモックLLMの固定台本(:5000の固定パス向け)なので、",
   "  Juice Shop等の実アプリにそのまま当てても“確証”にはならない(手法デモとして動く)。",
   "実アプリの実検証は auto_vuln_scanner.py 等のツールを対象パスに合わせて使うのが確実。",
   "CVE候補はバナー版数からの推定であり、能動的に悪用して確認したものではない。",
  ],
  "s10b_h": "検証の肝: 候補 ≠ 確証(Juice Shop実例)",
  "s10b_note": "実スキャナの検知は“候補”。手で確認して初めて確証になる。実際にJuice Shopで両方が起きた。",
  "s10b_c1h": "× 商品検索UNION = 偽陽性",
  "s10b_c1": "/rest/products/search にUNIONを送るとスキャナは「候補」を提示。\n\nだが q=' (クオート1文字)を送っても エラーにならず正常0件 → この版は注入不可。\n\nスキャナの“confirm by hand”注記が正しかった(差分は検索語違いで0件になっただけ)。",
  "s10b_c2h": "○ ログインSQLi = 実確証",
  "s10b_c2": "/rest/user/login に email=admin@juice-sh.op'-- を送ると パスワード条件がコメントアウト。\n\n管理者JWT(authentication.token)が返る = 認証バイパス成立。\n\nJWTに管理者レコード(email/MD5/role) = 実データ抽出まで確定。",
  "s10b_flow": "教訓の流れ:  ① モックで手法を理解  →  ② 実スキャンで“候補”を検知  →  ③ 手動確認で真偽判定(偽陽性/真陽性)  →  ④ 実データで影響確認。\n“候補のまま確証扱い”しないことが、過検知を避ける検証の肝。",
  "s11_h": "実行方法 & まとめ",
  "s11_run_h": "実行方法(WSL2 / オフライン)",
  "s11_run": "git pull\npip install flask requests\npython3 security-scan/sqli-lab/vulnerable_app.py   # 対象(:5000/:5001)\npython3 security-scan/claude-agent-poc/gui.py        # GUI(:5500)\n# ブラウザで http://127.0.0.1:5500/ → フルスキャン",
  "s11": [
   "2ツールだけの最小エージェントが、recon→攻撃16→知識グラフ→キルチェーン→レポートまで一気通貫。",
   "three.js同梱・モックLLMで完全オフライン。日英UI・日英レポート対応。",
   "Strix/Cairn/CAI/METATRON/PentestGPT の良いとこをClaude-Drivenで1つに統合。",
  ],
 },
}

# English mirror
TXT["en"] = {
  "title": "CLAUDE AGENT PoC",
  "subtitle": "Two-tool-driven ReAct pentest agent — results summary",
  "titlefoot": "Built by Claude / no existing SDK / offline via a mock LLM",
  "foot": "Claude Agent PoC — results summary",
  "s2_h": "What it is",
  "s2": [
   "A ReAct loop driven by just two tools (http_request / report_finding) — from scratch, no agent SDK.",
   "Runs offline against a mock LLM. No external API key; fully local and reproducible.",
   "Targets a built-in vulnerable lab app (:5000); evidence is built from real responses, never fabricated.",
   "Integrates 16 attack classes, port scan, knowledge graph, kill-chains, reporting and a 3D UI.",
   "Minimal agent core, rich toolkit.",
  ],
  "s3_h": "End-to-end flow",
  "s3_note": "recon → attack (16 classes) → knowledge graph → kill-chain correlation → report.",
  "s3_steps": [
   ("1) recon", "scan 58 ports\nbanner -> CVE candidates\nhover investigation"),
   ("2) attack (16)", "agent runs each class\nconfirmed by real responses"),
   ("3) knowledge graph", "accumulate Fact-Intent\nacross runs"),
   ("4) kill-chains", "correlate facts into\ncombined attack paths"),
   ("5) report", "coverage/how/evidence\n/fix as Markdown"),
  ],
  "s4_h": "16 verified vulnerability classes",
  "s4_note": "SQLi/cmdi/traversal (3) + Strix-parity (9) + app-specific (4). All driven by the agent, confirmed by real responses.",
  "s4_c1h": "Core (3)",
  "s4_c1": ["SQLi (8 patterns) A03/CWE-89", "cmdi A03/CWE-78", "traversal A01/CWE-22"],
  "s4_c2h": "Strix-parity (9)",
  "s4_c2": ["xss A03/CWE-79", "ssrf A10/CWE-918", "open_redirect CWE-601",
            "header_injection CWE-113", "mail_header_injection CWE-93",
            "mass_assignment CWE-915", "account_enum CWE-204",
            "clickjacking CWE-1021", "deserialize A08/CWE-502"],
  "s4_c3h": "App-specific (4)",
  "s4_c3": ["second-order SQLi CWE-89", "idor/BOLA CWE-639", "csrf CWE-352", "session fixation CWE-384",
            "", "* idor/csrf/fixation need", "  session (cookie) persistence", "  -> added Session to http_request"],
  "s5_h": "Recon upgrade (port scan)",
  "s5": [
   "TCP-connect + banner grab per port as a pseudo-client (zgrab2-like). Ports expanded 15 -> 58.",
   "Covers DB/cache/admin UI/mail/RPC/SMB/Docker/VNC and more.",
   "Banner version -> known-CVE candidates (Apache 2.4.49 -> CVE-2021-41773,",
   "  nginx<1.21 -> CVE-2021-23017, OpenSSH 8.5-9.7 -> CVE-2024-6387, vsftpd 2.3.4 -> CVE-2011-2523, ...).",
   "Hover a port tile for '<port>/tcp result: service/banner/CVE candidates/test type'.",
   "* CVE candidates are banner-version guesses (confirm), not active exploitation.",
  ],
  "s6_h": "Knowledge graph (Fact-Intent)",
  "s6": [
   "Cairn-style memory: accumulate recon (open ports) and attack (findings) facts across runs.",
   "Visualize host -> attack surface -> detected attack -> risk (outcome) as hexagon nodes.",
   "Repeated runs build up knowledge; the whole picture fits one screen.",
  ],
  "s6_legend_h": "How to read it (legend)",
  "s6_legend": "host > attack surface (open ports) > detected attack (class:severity) > risk (outcome)",
  "s7_h": "Kill-chains (Strix recon x Cairn correlation)",
  "s7_note": "Correlate accumulated facts into combined attack paths no single module reports (only paths with supporting facts).",
  "s7_chains": [
   ("[CRITICAL] Full host takeover (RCE)", "recon->traversal/SQLi foothold->cmdi/deserialize root->lateral+backdoor->takeover"),
   ("[CRITICAL] Full data breach", "SQLi UNION extract->second-order SQLi dumps DB->IDOR every user's PII->impersonation"),
   ("[CRITICAL] SSRF internal pivot", "SSRF fetch internal metadata (secret)->cloud creds->internal pivot"),
   ("[HIGH] Session takeover", "XSS steal cookie/fixation/CSRF->session hijack->impersonation"),
  ],
  "s8_h": "Report export (Markdown, JA/EN)",
  "s8": [
   "'Report (MD)' button / `/report` generates and downloads a report from accumulated facts.",
   "Summary (counts by severity) / coverage table (every class x OWASP x CWE).",
   "Per finding: how it leaks / example payload / OWASP & CWE one-liners / risk / impact / real evidence / fix.",
   "Combined attack paths (kill-chains) / recommended mitigations.",
   "Built only from accumulated real responses (facts); no unsupported claims.",
  ],
  "s9_h": "Absorbed OSS strengths (Claude-Driven)",
  "s9_cards": [
   ("Strix", "- per-class recon/exploit modules\n- scan-mode (quick / deep=all 16)\n- banner -> CVE version check"),
   ("Cairn", "- Fact-Intent knowledge graph (memory)\n- accumulation across runs\n- correlate facts -> kill-chains"),
   ("CAI / METATRON / PentestGPT", "- structured report / DB-record idea\n- OWASP/CWE framework mapping\n- coverage presentation"),
  ],
  "s10_h": "Important caveat (honest scope)",
  "s10_lead": "Class 'confirmation' is verified against the built-in vulnerable lab app (:5000).",
  "s10": [
   "recon (ports/banner/CVE candidates) is a real measurement against the given TARGET host.",
   "But per-class scenarios use fixed mock-LLM scripts (for :5000's fixed paths), so",
   "  pointing them at a real app like Juice Shop is a technique demo, not confirmation.",
   "For real apps, use auto_vuln_scanner.py etc. tuned to the target's actual paths.",
   "CVE candidates are banner-version guesses, not actively exploited confirmations.",
  ],
  "s10b_h": "The crux: candidate != confirmed (Juice Shop)",
  "s10b_note": "A real scanner's detection is a 'candidate'. It becomes confirmation only after manual check. Both happened on Juice Shop.",
  "s10b_c1h": "x Product-search UNION = false positive",
  "s10b_c1": "UNION on /rest/products/search made the scanner flag a 'candidate'.\n\nBut q=' (one quote) returns success with 0 rows, no error -> this build is not injectable here.\n\nThe scanner's 'confirm by hand' note was right (the diff was just a different search term -> empty).",
  "s10b_c2h": "o Login SQLi = real confirmation",
  "s10b_c2": "email=admin@juice-sh.op'-- on /rest/user/login comments out the password check.\n\nIt returns an admin JWT (authentication.token) = auth bypass.\n\nThe JWT holds the admin record (email/MD5/role) = real data extracted.",
  "s10b_flow": "The lesson:  1) understand the technique via mock  ->  2) detect a 'candidate' via real scan  ->  3) judge true/false by hand  ->  4) confirm impact with real data.\nNever treat a candidate as confirmed -- that discipline is the crux of avoiding false positives.",
  "s11_h": "How to run & summary",
  "s11_run_h": "Run (WSL2 / offline)",
  "s11_run": "git pull\npip install flask requests\npython3 security-scan/sqli-lab/vulnerable_app.py   # target (:5000/:5001)\npython3 security-scan/claude-agent-poc/gui.py        # GUI (:5500)\n# open http://127.0.0.1:5500/ -> Full scan",
  "s11": [
   "A 2-tool minimal agent runs recon->16 attacks->knowledge graph->kill-chains->report end to end.",
   "three.js bundled + mock LLM = fully offline. JA/EN UI and JA/EN reports.",
   "Strix/Cairn/CAI/METATRON/PentestGPT strengths unified, Claude-Driven.",
  ],
}

for lg in ("ja", "en"):
    build(lg)
