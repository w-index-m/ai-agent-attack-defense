#!/usr/bin/env python3
"""Build the Claude Agent PoC capabilities deck (JA + EN) mapped to the pentest
4-step flow, using the repo's deck_style."""
import sys
sys.path.insert(0, "/home/user/ai-agent-attack-defense/docs/slides")
import deck_style as ds
from pptx import Presentation
from pptx.util import Inches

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
    ds.txt(s, title, 0.8, 2.4, ds.W_IN - 1.6, 1.8, size=34, bold=True, color="paper", face=face)
    ds.txt(s, sub, 0.8, 4.2, ds.W_IN - 1.6, 1.2, size=17, color="amber", face=face)
    ds.txt(s, foot, 0.8, 6.7, ds.W_IN - 1.6, 0.5, size=12, color="foot_dark", face=face)
    return s


def head(s, title, face):
    ds.header_bar(s)
    ds.txt(s, title, ds.TITLE_BOX[0], ds.TITLE_BOX[1], ds.TITLE_BOX[2], ds.TITLE_BOX[3],
           size=24, bold=True, color="deep", face=face)


def content(prs, title, foot, page, face):
    s = blank(prs); ds.set_background(s, "paper"); head(s, title, face)
    ds.footer(s, foot, page, face=face)
    return s


def bullets(s, items, x, y, w, face, size=14.5, gap=0.66):
    for i, it in enumerate(items):
        ds.txt(s, "\u25cf", x, y + i * gap, 0.3, 0.5, size=11, color="amber", face=face)
        ds.txt(s, it, x + 0.32, y + i * gap - 0.03, w - 0.32, gap, size=size, color="ink", face=face)


def flow(s, steps, y, face):
    n = len(steps); gapx = 0.3
    w = (ds.W_IN - 1.2 - gapx * (n - 1)) / n
    x = 0.6
    cols = ["teal", "amber", "blue", "red"]
    for i, (h, b) in enumerate(steps):
        ds.card(s, x, y, w, 1.9, h, b, color=cols[i % len(cols)], hs=13.5, bs=11, face=face)
        if i < n - 1:
            ds.arrow(s, x + w + 0.02, y + 0.95, x + w + gapx - 0.02, y + 0.95)
        x += w + gapx


def table2(s, rows, x, y, w, face, size=12.5, gap=0.56, c1=0.30):
    """Two-column 'tool -> PoC' list."""
    for i, (a, b) in enumerate(rows):
        yy = y + i * gap
        ds.txt(s, a, x, yy, w * c1, gap, size=size, bold=True, color="deep", face=face)
        ds.txt(s, "\u2192 " + b, x + w * c1, yy, w * (1 - c1), gap, size=size, color="ink", face=face)


TXT = {
    "ja": {
        "foot": "Claude Agent PoC // 機能一覧",
        "title": "Claude自作ペンテストエージェント PoC",
        "subtitle": "2ツール駆動のReActエージェント — ペンテスト4ステップ対応の機能一覧",
        "titlefoot": "http_request と report_finding の2ツールだけで駆動 / 実LLM(Groq・ローカルOllama)対応",
        "s2_h": "ペンテスト4ステップとの対応",
        "s2_note": "STEP2〜4をPoCが自動化。STEP1(シナリオ設計)は操作者が担当。",
        "s2_steps": [
            ("STEP1 シナリオ設計", "ゴール/スコープを決める\n(操作者)"),
            ("STEP2 情報収集", "ポート/CVE/SMB/露出/ヘッダ/スパイダー\n(自動)"),
            ("STEP3 攻撃の試行", "SQLi / RCE / traversal を実証\n(自動)"),
            ("STEP4 報告", "所見/キルチェーン/MDレポート\n(自動)"),
        ],
        "scmp_h": "脆弱性スキャン と ペネトレーションテストの違い",
        "scmp_note": "別もの。スキャンはペンテストのSTEP2(情報収集)の一部でもある。",
        "scmp_scan_h": "脆弱性スキャン",
        "scmp_scan": ("目的: 候補を網羅的に洗い出す\n手法: 自動(版数/シグネチャ/パターン)\n"
                      "出力: 『脆弱かも』の一覧(要確認)\n深さ: 浅く広く・高速・反復\n"
                      "例: nuclei / ZAP(パッシブ) / nmap vuln / Nessus\n"
                      "PoC: recon(ポート/CVE/露出/ヘッダ)"),
        "scmp_pt_h": "ペネトレーションテスト",
        "scmp_pt": ("目的: 実際に突破し影響を証明\n手法: 人間主導・ゴール駆動+手作業\n"
                    "出力: 『成立/掌握』+実証拠・攻撃経路\n深さ: 深く・連鎖/横展開・業務ロジック\n"
                    "例: 人+Metasploit等、OSCP的な動き\n"
                    "PoC: 攻撃エージェント(実証)+キルチェーン"),
        "scmp_foot": "たとえ: スキャン=鍵がかかってるか一覧で確認 / ペンテスト=実際に開けて入り何が盗めるか試す",
        "s3_h": "STEP1 — シナリオ設計（操作者）",
        "s3": [
            "TARGET: 攻撃対象URL(スコープ)。localhost / RFC1918 を想定。",
            "ゴール選択: 認証突破(SQLi) / コマンド実行・権限確認(RCE) / 機密ファイル読取(traversal) / 全部。",
            "ゴールを選ぶと本物LLM実行の攻撃クラスがそのゴールに絞られる(recon・報告は共通)。",
            "GUI上部の『STEP1〜4』帯で、どこを自動化しているかを明示。",
        ],
        "s4_h": "STEP2 — 情報収集（自動）",
        "s4": [
            "ポートスキャン: 開放/閉塞 × リスク(3D攻撃経路ビュー)。",
            "バナー→CVE候補: Apache/OpenSSH/IIS/Tomcat/PHP等の版数から既知CVEを突合。",
            "SMB/MSRPC探査(ピュアPython): SMBv1=EternalBlue指標・署名・ダイアリアクト → CVE-2017-0144/7494。",
            "HTTPフィンガープリント: title/Server/X-Powered-By + 主要パスの存在。",
            "nuclei風露出テンプレ: /.env /.git/config /actuator 等を『中身マッチ』で検出。",
            "ZAPパッシブ診断: CSP/X-Frame/X-Content-Type/Referrer/HSTS・Cookieフラグ欠如。",
            "スパイダー: 同一ホストをクロールしパス/パラメータ/フォームを自動発見。",
        ],
        "s5_h": "STEP3 — 攻撃の試行（実証ベース）",
        "s5": [
            "SQLi: /login(GET)に admin'-- 等 → Login OK/行ダンプ/SQLエラーで成立確認。",
            "OSコマンドインジェクション(RCE): /diag → whoami 後に id/uname -a/hostname で権限・OSまで確認。",
            "SSTI→RCE: /render?tpl={{7*7}} → {{..os.popen('id')}} でコード実行(CWE-1336)。",
            "コードインジェクション(eval)→RCE: /calc?expr=__import__('os')... でコード実行(CWE-94)。",
            "パストラバーサル: /file?name=../../etc/passwd → root:x:0:0 で成立確認。",
            "駆動: モックLLM / 実LLM(Groq・ローカルOllama)。最大5クラス並行実行＋誠実性ガード(実レスポンス判定)。",
        ],
        "s6_h": "STEP4 — 報告（自動）",
        "s6": [
            "所見カード: 重大度・OWASP/CWE・実行ターン数・リクエスト/レスポンス抜粋。",
            "キルチェーン: 単体所見を合成(データ全漏洩/サーバー完全掌握(RCE))。",
            "🔍 根拠を確認: 各リンクを実レスポンス証拠で裏付け(証拠のない経路は出さない)。",
            "Markdownレポート出力: OWASP/CWE・キルチェーン・根拠つきで共有可能。",
        ],
        "sacc_h": "実証: アカウントを“表示”まで到達（実レスポンス）",
        "sacc": [
            "現在のOSアカウント(cmdi): /diag → whoami=root。id で UID・所属グループ(docker 等=昇格経路)まで。",
            "OSの全アカウント名(traversal): /file?name=../../etc/passwd → root:x:0:0:root:/root:/bin/bash を読取。",
            "アプリのログインアカウント(SQLi): users テーブルを UNION で抽出 → (1,'alice',0)/(3,'admin',1)。",
            "さらに平文パスワードまで: UNION で ('admin','S3cretAdminPW!',1) 等を取得(対象の実装次第)。",
            "補足: sqli-lab は SQLite のため DBエンジン自体のユーザーは無く、該当はアプリの users テーブル。",
            "境界: いずれも“表示(成立の証明)”まで。権限昇格・常駐・バックドアはしない。許可環境のみ。",
        ],
        "s7_h": "市販ツールとの対応（エッセンスの自作）",
        "s7_note": "依存なしのプレーンPythonで、各ツールの考え方を取り込み。",
        "s7_rows": [
            ("nuclei", "テンプレ型の露出/既知の穴検出 → 🧩露出テンプレ + バナー→CVE"),
            ("OWASP ZAP", "能動(入力に検査値) → 攻撃エージェント / パッシブ → 🛡ヘッダ診断 / spider → 🕸"),
            ("sqlmap", "SQLi自動化 → SQLiエージェント / auto_vuln_scanner.py"),
            ("enum4linux / smb-protocols", "SMB列挙 → 🔒ピュアPython SMB探査(EternalBlue指標)"),
            ("nmap --script vuln", "版数→既知CVE → バナー→CVE候補突合"),
        ],
        "soss_h": "OSSペンテストツールのカバレッジ",
        "soss_note": "Web診断＋AIエージェント型は網羅。非Web領域(パケット/AD/無線/パスワード)は対象外。",
        "soss_std_h": "定番OSS",
        "soss_std": ("✅ Nmap(recon/CVE) / OWASP ZAP / sqlmap\n"
                     "◑ Gobuster(パス) / Wapiti / Metasploit(成立証明まで)\n"
                     "✗ Amass(サブドメイン) / Wireshark(パケット)\n"
                     "✗ Rubeus(AD) / John(パスワード) / Aircrack(無線)"),
        "soss_ai_h": "AIペンテストOSS(実機検証済み)",
        "soss_ai": ("✅ Strix / Shannon / PentAGI / PentestGPT / HexStrike AI\n"
                    "✅ Cairn / CAI / hackingBuddyGPT / Decepticon / METATRON\n"
                    "型: 既存ツールを束ねオーケストレート(例: HexStrike=MCP+150+ツール)\n"
                    "対照: 本PoCは依存なしの2ツール自作エージェントで自前実装"),
        "sops_h": "運用・堅牢性（実LLMを安定して回す）",
        "sops": [
            "マルチプロバイダ併用: Groq＋NVIDIA(nvapi)＋ローカルOllamaに攻撃クラスを分散して同時実行。",
            "failover: 割当プロバイダが詰まったら残りのプロバイダへ自動切替(所見に(failover)注記)。",
            "証拠救済: LLMが報告前にHTTPエラーで中断しても、実レスポンスが成立を示せば成立で拾う。",
            "429耐性: 同時数を絞り起動をずらし、Retry-Afterを素直に待機(上限90秒)＋『⏳待機中』表示。",
            "進行サマリ: 実行中/成立/未成立/エラーをライブ集計。APIキーはブラウザ保持で再入力不要。",
            "誠実性: 成立/未成立は実レスポンスで判定。接続不可・全エラー・無効果は未成立。",
        ],
        "sai_h": "AIが効く攻撃・診断タスク（拡張候補）",
        "sai": [
            "①パラメータ探索(Arjun的)◎: 隠しパラメータ名を文脈推測(id/user/token/debug)。パス探索の兄弟。",
            "②ペイロード変異/WAF回避◎: 403応答を見てencode/難読化の変種を生成(sqlmap tamperのAI化、許可環境のみ)。",
            "③エラー/バナー解釈◎(実装済): 版数/トレースから技術スタックと次の一手を推定。",
            "④キルチェーン提案○: 所見から複合経路を仮説提示→実レスポンスで裏取りできたものだけ昇格(ハルシネ注意)。",
            "⑤認証情報の文脈推測△: 組織名→“形”を推測。許可環境限定・実在個人は狙わない・既定オフ寄り。",
            "原則: 決定的が骨/AIが肉、誠実性で裏取り、オフラインは内蔵/モック、挙動はR58/R51/R1で自己検知。",
        ],
        "s8_h": "線引き（倫理境界）と実行方法",
        "s8": [
            "攻撃は成立の証明まで(whoami/id を1回)。権限昇格・シェル常駐・バックドアはしない。",
            "CVE層(Apache/Samba/sudo等の既知RCE)は候補提示と実ツール案内のみ。",
            "対象は localhost / RFC1918 / 許可済みのみ。必ず許可環境で(不正アクセス禁止法)。",
            "実行: git pull → bash security-scan/claude-agent-poc/start.sh → http://127.0.0.1:5500/",
            "実LLM: Groq(api.groq.com/openai/v1 + APIキー) / Ollama(127.0.0.1:11434/v1, qwen2.5:7b)。",
        ],
    },
    "en": {
        "foot": "Claude Agent PoC // Capabilities",
        "title": "Claude-authored Pentest Agent PoC",
        "subtitle": "Two-tool ReAct agent — capabilities mapped to the 4-step pentest flow",
        "titlefoot": "Driven by just http_request & report_finding / real LLM (Groq, local Ollama) supported",
        "s2_h": "Mapping to the 4-step pentest flow",
        "s2_note": "The PoC automates STEP2-4; STEP1 (scenario design) is operator-set.",
        "s2_steps": [
            ("STEP1 Scenario design", "Set goal / scope\n(operator)"),
            ("STEP2 Recon", "ports/CVE/SMB/exposure/headers/spider\n(auto)"),
            ("STEP3 Attack", "prove SQLi / RCE / traversal\n(auto)"),
            ("STEP4 Report", "findings/kill-chain/MD report\n(auto)"),
        ],
        "scmp_h": "Vulnerability scanning vs penetration testing",
        "scmp_note": "Different things. Scanning is also part of a pentest's STEP2 (recon).",
        "scmp_scan_h": "Vulnerability scan",
        "scmp_scan": ("Goal: enumerate candidates broadly\nHow: automated (versions/signatures)\n"
                      "Output: a 'maybe vulnerable' list (confirm)\nDepth: wide & shallow, fast, repeatable\n"
                      "e.g. nuclei / ZAP(passive) / nmap vuln / Nessus\n"
                      "PoC: recon (ports/CVE/exposure/headers)"),
        "scmp_pt_h": "Penetration test",
        "scmp_pt": ("Goal: actually break in, prove impact\nHow: human-led, goal-driven + manual\n"
                    "Output: 'landed/takeover' + evidence & chain\nDepth: deep, chaining/lateral, business logic\n"
                    "e.g. humans + Metasploit, OSCP-style\n"
                    "PoC: attack agents (proof) + kill-chain"),
        "scmp_foot": "Analogy: scan = check which doors are locked / pentest = actually open them and see what you can steal",
        "s3_h": "STEP1 — Scenario design (operator)",
        "s3": [
            "TARGET: the app URL (scope). localhost / RFC1918 assumed.",
            "Goal: bypass auth (SQLi) / run commands & check privilege (RCE) / read secret files (traversal) / all.",
            "Picking a goal narrows the real-LLM attack classes to it (recon & report stay).",
            "A STEP1-4 strip at the top shows what is automated.",
        ],
        "s4_h": "STEP2 — Recon (automated)",
        "s4": [
            "Port scan: open/closed x risk (3D attack-path view).",
            "Banner -> CVE candidates: Apache/OpenSSH/IIS/Tomcat/PHP versions matched to known CVEs.",
            "SMB/MSRPC probe (pure Python): SMBv1=EternalBlue indicator, signing, dialects -> CVE-2017-0144/7494.",
            "HTTP fingerprint: title/Server/X-Powered-By + presence of common paths.",
            "nuclei-style exposure templates: /.env /.git/config /actuator etc. confirmed by content match.",
            "ZAP passive scan: missing CSP/X-Frame/X-Content-Type/Referrer/HSTS & cookie flags.",
            "Spider: crawl the same host to discover paths/params/forms.",
        ],
        "s5_h": "STEP3 — Attack (evidence-based)",
        "s5": [
            "SQLi: admin'-- on /login(GET) -> Login OK / row dump / SQL error confirms it.",
            "OS command injection (RCE): /diag -> whoami, then id/uname -a/hostname for privilege & OS.",
            "SSTI -> RCE: /render?tpl={{7*7}} -> {{..os.popen('id')}} code execution (CWE-1336).",
            "Code injection (eval) -> RCE: /calc?expr=__import__('os')... code execution (CWE-94).",
            "Path traversal: /file?name=../../etc/passwd -> root:x:0:0 confirms it.",
            "Mock or real LLM (Groq, local Ollama). Up to 5 classes in parallel + honesty guard (real-response).",
        ],
        "s6_h": "STEP4 — Report (automated)",
        "s6": [
            "Finding cards: severity, OWASP/CWE, turn count, request/response excerpts.",
            "Kill-chains: single findings composed (full data breach / server takeover (RCE)).",
            "Verify evidence: each link backed by a real response (no evidence, no chain).",
            "Markdown report: shareable with OWASP/CWE, kill-chains and evidence.",
        ],
        "sacc_h": "Proof: surfacing accounts (real responses)",
        "sacc": [
            "Current OS account (cmdi): /diag -> whoami=root; id reveals UID & groups (e.g. docker = privesc path).",
            "All OS account names (traversal): /file?name=../../etc/passwd -> root:x:0:0:root:/root:/bin/bash.",
            "App login accounts (SQLi): UNION-dump the users table -> (1,'alice',0)/(3,'admin',1).",
            "Even plaintext passwords: UNION yields ('admin','S3cretAdminPW!',1) etc. (depends on the target).",
            "Note: sqli-lab is SQLite, so there are no engine-level DB users; this is the app's users table.",
            "Boundary: all stop at 'surfacing' (proof). No privesc, persistence or backdoors. Authorized only.",
        ],
        "s7_h": "Mapping to industry tools (essence, self-built)",
        "s7_note": "Dependency-free plain Python that absorbs each tool's idea.",
        "s7_rows": [
            ("nuclei", "template exposure/known-hole checks -> exposure templates + banner->CVE"),
            ("OWASP ZAP", "active (inject) -> attack agents / passive -> header scan / spider -> spider"),
            ("sqlmap", "SQLi automation -> SQLi agent / auto_vuln_scanner.py"),
            ("enum4linux / smb-protocols", "SMB enumeration -> pure-Python SMB probe (EternalBlue indicator)"),
            ("nmap --script vuln", "version -> known CVE -> banner->CVE matching"),
        ],
        "soss_h": "OSS pentest tool coverage",
        "soss_note": "Web + AI-agent pentest covered. Non-web (packet/AD/wireless/password) is out of scope.",
        "soss_std_h": "Classic OSS",
        "soss_std": ("✅ Nmap(recon/CVE) / OWASP ZAP / sqlmap\n"
                     "◑ Gobuster(paths) / Wapiti / Metasploit(proof only)\n"
                     "✗ Amass(subdomains) / Wireshark(packets)\n"
                     "✗ Rubeus(AD) / John(passwords) / Aircrack(wireless)"),
        "soss_ai_h": "AI pentest OSS (hands-on verified)",
        "soss_ai": ("✅ Strix / Shannon / PentAGI / PentestGPT / HexStrike AI\n"
                    "✅ Cairn / CAI / hackingBuddyGPT / Decepticon / METATRON\n"
                    "Type: orchestrate existing tools (e.g. HexStrike = MCP + 150+ tools)\n"
                    "Contrast: this PoC is a dependency-free 2-tool self-built agent"),
        "sops_h": "Operations & robustness (run real LLMs reliably)",
        "sops": [
            "Multi-provider: split attack classes across Groq + NVIDIA(nvapi) + local Ollama, run in parallel.",
            "Failover: if the assigned provider stalls, auto-switch to the remaining ones ('(failover)' note).",
            "Evidence salvage: if the LLM errors before reporting, a landed real response is still counted.",
            "429-resilient: cap concurrency, stagger starts, honor Retry-After (90s cap) + 'waiting' badge.",
            "Live progress: running/landed/not-landed/error tally. API key kept in the browser (no re-entry).",
            "Honesty: landed/not-landed decided by real responses; unreachable/all-error/no-effect = not landed.",
        ],
        "sai_h": "Where AI augments attack/diagnosis (candidates)",
        "sai": [
            "1 Parameter discovery (Arjun-like) [best]: guess hidden param names from context (id/user/token/debug).",
            "2 Payload mutation / WAF bypass [best]: on a 403, generate encode/obfuscation variants (AI sqlmap-tamper; authorized only).",
            "3 Error/banner interpretation [best, done]: infer tech stack and next move from versions/stack traces.",
            "4 Kill-chain proposal [ok]: hypothesize composite paths, promote only steps backed by real responses (watch hallucination).",
            "5 Credential inference [caution]: org name -> likely shapes. Authorized env only, no real individuals, off by default.",
            "Principle: deterministic is the skeleton, AI the flesh; verify with real responses; offline via seed/mock; behaviour self-detected by R58/R51/R1.",
        ],
        "s8_h": "Boundaries (ethics) & how to run",
        "s8": [
            "Attacks stop at proof (one whoami/id). No privesc, shell persistence or backdoors.",
            "CVE-layer (Apache/Samba/sudo RCE) is candidate-only + real-tool guidance, never exploited.",
            "Targets are localhost / RFC1918 / authorized only. Always use an authorized environment.",
            "Run: git pull -> bash security-scan/claude-agent-poc/start.sh -> http://127.0.0.1:5500/",
            "Real LLM: Groq (api.groq.com/openai/v1 + key) / Ollama (127.0.0.1:11434/v1, qwen2.5:7b).",
        ],
    },
}


def build(lang):
    face = ds.FONT_JA if lang == "ja" else ds.FONT_EN
    prs = new_deck()
    T = TXT[lang]; foot = T["foot"]; p = 1
    title_slide(prs, T["title"], T["subtitle"], T["titlefoot"], face)

    s = content(prs, T["s2_h"], foot, p, face); p += 1
    ds.txt(s, T["s2_note"], 0.6, 1.2, ds.W_IN - 1.2, 0.5, size=13, color="sub", face=face)
    flow(s, T["s2_steps"], 2.9, face)

    # scan vs pentest comparison (two cards)
    s = content(prs, T["scmp_h"], foot, p, face); p += 1
    ds.txt(s, T["scmp_note"], 0.6, 1.2, ds.W_IN - 1.2, 0.5, size=13, color="sub", face=face)
    cw = (ds.W_IN - 1.2 - 0.3) / 2
    ds.card(s, 0.6, 1.9, cw, 3.9, T["scmp_scan_h"], T["scmp_scan"], color="blue", hs=16, bs=12.5, face=face)
    ds.card(s, 0.6 + cw + 0.3, 1.9, cw, 3.9, T["scmp_pt_h"], T["scmp_pt"], color="red", hs=16, bs=12.5, face=face)
    ds.txt(s, T["scmp_foot"], 0.6, 6.1, ds.W_IN - 1.2, 0.6, size=12.5, color="sub", face=face)

    for key_h, key_b in [("s3_h", "s3"), ("s4_h", "s4"), ("s5_h", "s5"), ("s6_h", "s6"),
                         ("sacc_h", "sacc")]:
        s = content(prs, T[key_h], foot, p, face); p += 1
        bullets(s, T[key_b], 0.7, 1.45, ds.W_IN - 1.4, face)

    s = content(prs, T["s7_h"], foot, p, face); p += 1
    ds.txt(s, T["s7_note"], 0.6, 1.2, ds.W_IN - 1.2, 0.5, size=13, color="sub", face=face)
    table2(s, T["s7_rows"], 0.7, 2.0, ds.W_IN - 1.4, face)

    # OSS coverage (classic + AI pentest OSS), two cards
    s = content(prs, T["soss_h"], foot, p, face); p += 1
    ds.txt(s, T["soss_note"], 0.6, 1.2, ds.W_IN - 1.2, 0.5, size=13, color="sub", face=face)
    cw = (ds.W_IN - 1.2 - 0.3) / 2
    ds.card(s, 0.6, 1.9, cw, 3.9, T["soss_std_h"], T["soss_std"], color="blue", hs=15, bs=12, face=face)
    ds.card(s, 0.6 + cw + 0.3, 1.9, cw, 3.9, T["soss_ai_h"], T["soss_ai"], color="teal", hs=15, bs=12, face=face)

    s = content(prs, T["sops_h"], foot, p, face); p += 1
    bullets(s, T["sops"], 0.7, 1.45, ds.W_IN - 1.4, face)

    s = content(prs, T["sai_h"], foot, p, face); p += 1
    bullets(s, T["sai"], 0.7, 1.45, ds.W_IN - 1.4, face)

    s = content(prs, T["s8_h"], foot, p, face); p += 1
    bullets(s, T["s8"], 0.7, 1.45, ds.W_IN - 1.4, face)

    name = "claude-agent-poc-capabilities" + ("" if lang == "ja" else "_EN") + ".pptx"
    prs.save(f"{OUT}/{name}")
    print("saved", name, "slides:", len(prs.slides._sldIdLst))


build("ja")
build("en")
