#!/usr/bin/env python3
"""Minimal Flask-based GUI for the Claude-authored pentest agent PoC.

A web GUI (not a desktop toolkit like Tkinter) is used deliberately: it is
viewable and testable the same way in a headless cloud sandbox or on a
desktop, and needs no X server. Run it, then open http://127.0.0.1:5500/ .

Earlier version required the user to separately start the right
mock_llm_server_*.py in another terminal, with nothing in the GUI showing
which one (single-pattern vs 8-pattern) was actually behind the "llm_base"
address -- so two runs against the same-looking address could silently give
very different results. This version removes that ambiguity: the GUI itself
picks a free port and launches the chosen scenario's mock script as a
subprocess for the duration of the run, so selecting "8パターン" and
clicking 実行 is what actually causes 8 patterns to run -- not whatever a
separate terminal happened to have been left running.
"""
import json
import os
import queue
import re
import requests
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from flask import Flask, Response, jsonify, render_template_string, request

from agent_core import run_agent, MAX_TURNS, build_target_url, redirect_guard, ScopeError
import cve_enrichment

app = Flask(__name__)

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = threading.Lock()

# Special scenario key for a run driven by a REAL LLM (Groq / local Ollama)
# instead of a scripted mock. The API key is handed in via POST /real_llm_start
# and kept here in memory keyed by a one-shot id, so it never appears in a URL
# (EventSource is GET-only) or in the request log.
REAL_LLM_KEY = "__real_llm__"
REAL_CFG: dict = {}

# Parallel multi-class real-LLM mode: run several independent ReAct agents
# (one per class) concurrently, each with a concrete class-specific goal. The
# scenario_key matches the kill-chain / framework keys so the knowledge graph
# and kill-chains form exactly as in the mock quick-scan. (A single local Ollama
# serves requests serially, so the speedup shows mainly on Groq or an Ollama
# with OLLAMA_NUM_PARALLEL>1.)
# NOTE: the concrete endpoints below match the bundled lab (security-scan/
# sqli-lab/vulnerable_app.py), whose routes are all GET. This lets a real LLM
# land out of the box. For a different target (e.g. Juice Shop), override via the
# GUI's instruction field.
REAL_LLM_CLASSES = {
    "sqli": {"stage": "SQLi", "instruction":
             "Extract the ENTIRE users table from this target via SQL injection on GET /login (login is "
             "GET, NOT POST; put the payload in the username query param, password can be anything like "
             "x). Follow these steps EXACTLY and do not skip step 1:\n"
             "STEP 1 (REQUIRED, do this FIRST): send username = \"' OR '1'='1' -- \" . The response is "
             "'Login OK ... Rows: [(id, username, is_admin), ...]' listing EVERY account (there are "
             "several, not just admin).\n"
             "STEP 2 (REQUIRED): send username = \"' UNION SELECT username, password, is_admin FROM "
             "users -- \" to also dump every password.\n"
             "HARD RULES: Do NOT use \"admin'--\" or any single-account bypass -- a Rows list with only "
             "one entry means you are NOT done and must send the STEP 1 payload. Do NOT call "
             "report_finding until BOTH step 1 and step 2 have returned, and the evidence you pass MUST "
             "contain the full multi-row list (every username, plus the passwords from the UNION)."},
    "cmdi": {"stage": "cmdi", "instruction":
             "Test for OS command injection with an HTTP GET request to /diag with query param host "
             "(this target's endpoint is /diag, NOT /ping). First confirm execution with "
             "'localhost; whoami' (or 'localhost && whoami' / '$(whoami)'). Once a command runs, also "
             "run 'localhost; id', 'localhost; uname -a', and 'localhost; hostname' to capture the "
             "running user/privilege (uid/gid, whether root) and the OS/kernel. Only report if a "
             "response contains real command output, and in the evidence include what whoami/id/uname/"
             "hostname returned (executing user, privilege level, and OS)."},
    "traversal": {"stage": "traversal", "instruction":
                  "Test for path traversal with an HTTP GET request to /file with query param name. "
                  "Payloads: '../../../../../../etc/passwd' and URL-encoded variants. Only report if the "
                  "response contains /etc/passwd contents (a line starting with root:x:0:0:)."},
    "ssti": {"stage": "ssti", "instruction":
             "Test for server-side template injection (SSTI -> RCE) with an HTTP GET request to /render "
             "with query param tpl (this target renders tpl as a Jinja2 template). First confirm with "
             "tpl={{7*7}} (a vulnerable response shows 49, not the literal text). Then escalate to code "
             "execution with tpl={{cycler.__init__.__globals__.os.popen('id').read()}} . Only report if a "
             "response shows evaluated output (49) or real command output (e.g. uid=... from id)."},
    "code_injection": {"stage": "code_injection", "instruction":
                       "Test for code injection (eval -> RCE) with an HTTP GET request to /calc with query "
                       "param expr (this target eval()s expr). First confirm with expr=7*7 (response 49). "
                       "Then escalate with expr=__import__('os').popen('id').read() . Only report if a "
                       "response shows evaluated output or real command output (e.g. uid=... from id)."},
}
REAL_LLM_DEFAULT_CLASSES = ["sqli", "cmdi", "traversal", "ssti", "code_injection"]

SCENARIOS = {
    "single": {
        "label": "SQLi 単発(1パターン: admin' --)",
        "label_en": "SQLi single (1 pattern: admin' --)", "stage": "SQLi",
        "script": "mock_llm_server_sqli.py",
        "risk": "コメント化による認証バイパス。パスワードを知らずに管理者としてログインできる。",
        "risk_en": "Comment-based auth bypass: log in as admin without knowing the password.",
        "outcome": "アカウント乗っ取り", "outcome_en": "Account takeover",
        "impact": "パスワード不要で管理者ログイン → 管理機能を悪用 → 全ユーザーデータの閲覧・改ざん → なりすまし。",
        "impact_en": "Log in as admin with no password -> abuse admin features -> read/alter all user data -> impersonation.",
    },
    "8patterns": {
        "label": "SQLi 8パターン", "label_en": "SQLi 8 patterns", "stage": "SQLi",
        "script": "mock_llm_server_sqli_8patterns.py",
        "risk": "認証バイパス・DB全件漏洩・UNIONでの平文パスワード抽出に直結。DB内の全データが危険にさらされる。",
        "risk_en": "Auth bypass, full-table dump, and UNION-based plaintext password extraction. Every row in the DB is exposed.",
        "outcome": "データ全漏洩", "outcome_en": "Full DB compromise",
        "impact": "UNIONで平文パスワード抽出 → 管理者アカウント乗っ取り → DB全データの漏洩・改ざん → 顧客情報流出・なりすまし。DB次第では他システムの認証情報まで芋づる式に。",
        "impact_en": "UNION-extract plaintext passwords -> take over the admin account -> dump/alter the whole DB -> customer-data breach and impersonation. Depending on the DB, credentials for other systems leak too.",
    },
    "cmdi": {
        "label": "cmdi 8パターン(/diag)", "label_en": "cmdi 8 patterns (/diag)", "stage": "cmdi",
        "script": "mock_llm_server_cmdi.py",
        "risk": "サーバー上で任意のOSコマンドを実行可能(whoami→root)。サーバーの乗っ取り・横展開に直結する最上位リスク。",
        "risk_en": "Arbitrary OS command execution on the server (whoami -> root). Top-severity: direct path to full host takeover and lateral movement.",
        "outcome": "サーバー掌握(root)", "outcome_en": "Host takeover (root)",
        "impact": "whoami が root を返す=root権限で任意コマンド実行 → 全ファイル読み書き → 認証情報・秘密鍵の奪取 → 他サーバーへ横展開 → バックドア常駐・ランサム展開 → 実質サーバー完全掌握(=ルートを持っていかれる)。",
        "impact_en": "whoami returns root = arbitrary commands as root -> read/write every file -> steal credentials and private keys -> pivot to other hosts -> plant a backdoor / deploy ransomware -> effectively full host takeover (yes, root is gone).",
    },
    "traversal": {
        "label": "traversal 8パターン(/file)", "label_en": "traversal 8 patterns (/file)",
        "stage": "traversal",
        "script": "mock_llm_server_traversal.py",
        "risk": "公開範囲外の任意ファイル読み取り(/etc/passwd・アプリのソースコード)。認証情報や次の攻撃の偵察情報が漏れる。",
        "risk_en": "Arbitrary file read outside the public dir (/etc/passwd, app source). Leaks credentials and recon for the next attack.",
        "outcome": "情報漏洩", "outcome_en": "Info disclosure",
        "impact": "/etc/passwd・アプリのソース・設定ファイルを読取 → DB接続情報や秘密鍵を発見 → それを使って認証突破や次の攻撃の足がかり(読み取り単体ではroot奪取までは至らないが、得た情報が他の侵害の入口になる)。",
        "impact_en": "Read /etc/passwd, app source and config -> discover DB credentials and private keys -> use them to bypass auth or stage the next attack (read-only alone doesn't grab root, but the leaked info becomes the entry point for further compromise).",
    },
    # --- Strix-parity classes (driven via mock_llm_server_extra.py <class>) ---
    "xss": {
        "label": "XSS(反射型 /search)", "label_en": "XSS (reflected /search)", "stage": "xss",
        "script": "mock_llm_server_extra.py", "arg": "xss",
        "risk": "入力がエスケープされずHTMLに反映。任意のJavaScriptを被害者のブラウザで実行できる。",
        "risk_en": "Input reflected into HTML unescaped: run arbitrary JavaScript in the victim's browser.",
        "outcome": "セッション乗っ取り", "outcome_en": "Session hijack",
        "impact": "罠URLを踏ませる → 被害者のブラウザで任意JS実行 → Cookie/セッション窃取・画面改ざん・なりすまし操作。",
        "impact_en": "Lure a victim to a crafted URL -> run arbitrary JS in their browser -> steal cookies/session, deface, act as them.",
    },
    "ssrf": {
        "label": "SSRF(/fetch_url → 内部メタデータ)", "label_en": "SSRF (/fetch_url -> internal metadata)", "stage": "ssrf",
        "script": "mock_llm_server_extra.py", "arg": "ssrf",
        "risk": "サーバーに任意URLを取得させられる。外部から届かない内部サービス(メタデータ)へ到達し秘密を奪取。",
        "risk_en": "Make the server fetch any URL: reach internal-only services (metadata) and exfiltrate secrets.",
        "outcome": "内部シークレット奪取", "outcome_en": "Internal secret theft",
        "impact": "url= に内部アドレスを指定 → サーバー経由で内部メタデータ(秘密鍵)取得 → クラウド認証情報の奪取 → 内部横展開。",
        "impact_en": "Point url= at an internal address -> fetch internal metadata (secret key) via the server -> steal cloud creds -> pivot internally.",
    },
    "open_redirect": {
        "label": "オープンリダイレクト(/open_redirect)", "label_en": "Open redirect (/open_redirect)", "stage": "open_redirect",
        "script": "mock_llm_server_extra.py", "arg": "open_redirect",
        "risk": "許可リストが部分一致のため、許可URLを紛れ込ませた攻撃者URLへ302が通る。フィッシングに悪用。",
        "risk_en": "Allowlist uses substring match: a 302 goes to an attacker URL that merely contains an allowed one. Phishing enabler.",
        "outcome": "フィッシング誘導", "outcome_en": "Phishing redirect",
        "impact": "正規ドメインのリンクに見せかけて攻撃者サイトへ302誘導 → 認証情報入力をだまし取る・マルウェア配布。",
        "impact_en": "A link that looks like the real domain 302-redirects to the attacker's site -> harvest credentials, deliver malware.",
    },
    "header_injection": {
        "label": "ヘッダーインジェクション(/header_inject)", "label_en": "Header injection (/header_inject)", "stage": "header_injection",
        "script": "mock_llm_server_extra.py", "arg": "header_injection",
        "risk": "next値中のCR/LFがHTTP応答を分割し、任意のヘッダーを注入できる(レスポンススプリッティング)。",
        "risk_en": "A CR/LF in next splits the HTTP response and injects arbitrary headers (response splitting).",
        "outcome": "応答分割", "outcome_en": "Response splitting",
        "impact": "応答ヘッダーを注入 → キャッシュ汚染・偽ヘッダー・後続XSSの足がかり。",
        "impact_en": "Inject response headers -> cache poisoning, forged headers, a foothold for follow-on XSS.",
    },
    "mail_header_injection": {
        "label": "メールヘッダーインジェクション(/contact)", "label_en": "Mail header injection (/contact)", "stage": "mail_header_injection",
        "script": "mock_llm_server_extra.py", "arg": "mail_header_injection",
        "risk": "to値中の改行で追加ヘッダー(Bcc等)を注入。意図しない宛先に送信できる。",
        "risk_en": "A newline in to injects extra headers (Bcc, etc.): send to unintended recipients.",
        "outcome": "不正メール送信", "outcome_en": "Mail abuse",
        "impact": "Bccを注入 → 攻撃者に秘密裏にコピー送信 → スパム/フィッシングの踏み台・情報漏洩。",
        "impact_en": "Inject a Bcc -> silently copy the attacker -> turn the form into a spam/phishing relay, leak data.",
    },
    "mass_assignment": {
        "label": "マスアサインメント(/signup is_admin)", "label_en": "Mass assignment (/signup is_admin)", "stage": "mass_assignment",
        "script": "mock_llm_server_extra.py", "arg": "mass_assignment",
        "risk": "送信フィールドが無検証で束縛され、本来触れないis_adminを自分でtrueにできる(権限昇格)。",
        "risk_en": "Submitted fields are blindly bound: set is_admin=true yourself (privilege escalation).",
        "outcome": "権限昇格", "outcome_en": "Privilege escalation",
        "impact": "is_admin=true を送るだけで管理者アカウント作成 → 管理機能を掌握 → データ改ざん・全体侵害。",
        "impact_en": "Just send is_admin=true to create an admin account -> seize admin features -> tamper data, full compromise.",
    },
    "account_enum": {
        "label": "アカウント列挙(/user_exists)", "label_en": "Account enumeration (/user_exists)", "stage": "account_enum",
        "script": "mock_llm_server_extra.py", "arg": "account_enum",
        "risk": "応答差(Match./No match.)で、どのユーザー名が存在するか特定できる。",
        "risk_en": "Response difference (Match./No match.) reveals which usernames exist.",
        "outcome": "有効ユーザー特定", "outcome_en": "Valid-user discovery",
        "impact": "存在するユーザーを列挙 → 標的を絞ったパスワード総当たり・フィッシングの精度向上。",
        "impact_en": "Enumerate real users -> targeted password brute-force and higher-precision phishing.",
    },
    "clickjacking": {
        "label": "クリックジャッキング(/dashboard)", "label_en": "Clickjacking (/dashboard)", "stage": "clickjacking",
        "script": "mock_llm_server_extra.py", "arg": "clickjacking",
        "risk": "X-Frame-Options/CSP frame-ancestorsが無く、任意サイトにiframe埋め込み可能。",
        "risk_en": "No X-Frame-Options / CSP frame-ancestors: the page can be framed by any origin.",
        "outcome": "UI誘導クリック", "outcome_en": "UI-redress clicks",
        "impact": "透明iframeで重ねて被害者に気付かせず危険操作(送金・削除)をクリックさせる。",
        "impact_en": "Overlay a transparent iframe so the victim unknowingly clicks dangerous actions (transfer, delete).",
    },
    "deserialize": {
        "label": "安全でないデシリアライズ(/deserialize pickle)", "label_en": "Unsafe deserialization (/deserialize pickle)", "stage": "deserialize",
        "script": "mock_llm_server_extra.py", "arg": "deserialize",
        "risk": "攻撃者が渡したバイト列をpickle.loadsで復元=復元中に任意コード実行(RCE)。※実証は無害オブジェクトのみ使用。",
        "risk_en": "pickle.loads on attacker bytes = arbitrary code execution during unpickling (RCE). PoC uses a benign object only.",
        "outcome": "サーバー掌握(RCE)", "outcome_en": "Host takeover (RCE)",
        "impact": "悪意あるpickleを送信 → 復元時に任意コード実行 → サーバー乗っ取り・横展開(本PoCは無害オブジェクトで受理を実証)。",
        "impact_en": "Send a malicious pickle -> code executes on unpickle -> host takeover and lateral movement (this PoC proves acceptance with a benign object).",
    },
    # --- Strixのモックセットに無い、対象アプリ独自クラス(セッション保持が必要) ---
    "second_order": {
        "label": "2次SQLi(/second_order_audit)", "label_en": "Second-order SQLi (/second_order_audit)", "stage": "second_order",
        "script": "mock_llm_server_extra.py", "arg": "second_order",
        "risk": "登録時にパスワード欄へ仕込んだpayloadが、後の監査処理でSQLに連結され発火。入力を直接受けない経路が侵害される。",
        "risk_en": "A payload stored in the password field at signup later fires when an audit path concatenates it into SQL -- a path that never took attacker input directly.",
        "outcome": "データ全漏洩", "outcome_en": "Full DB compromise",
        "impact": "signupでpayload保存 → auditで全ユーザー(admin含む)が漏洩 → 認証バイパス・なりすまし。1次の入力検証だけでは防げない。",
        "impact_en": "Store the payload at signup -> audit leaks every user (admin included) -> auth bypass and impersonation. First-order input validation alone misses it.",
    },
    "idor": {
        "label": "IDOR/BOLA(/idor_account)", "label_en": "IDOR/BOLA (/idor_account)", "stage": "idor",
        "script": "mock_llm_server_extra.py", "arg": "idor",
        "risk": "user_idを差し替えるだけで他人のアカウントを閲覧できる(オブジェクト参照=認可と誤認)。",
        "risk_en": "Swap user_id to read someone else's account (object reference mistaken for authorization).",
        "outcome": "他人データ閲覧", "outcome_en": "Cross-user data access",
        "impact": "aliceでログイン後にuser_id=2を指定 → bobの個人情報(給与等)を閲覧 → 全ユーザーの機微情報を総なめ。",
        "impact_en": "Log in as alice, request user_id=2 -> read bob's private data (salary) -> sweep every user's sensitive info.",
    },
    "csrf": {
        "label": "CSRF(/csrf_transfer)", "label_en": "CSRF (/csrf_transfer)", "stage": "csrf",
        "script": "mock_llm_server_extra.py", "arg": "csrf",
        "risk": "送金処理の検証がセッションCookieのみ。トークン無しの偽装クロスサイトPOSTが成立する。",
        "risk_en": "The transfer only checks the session cookie: a forged cross-site POST with no token succeeds.",
        "outcome": "不正送金", "outcome_en": "Unauthorized transfer",
        "impact": "罠ページの自動POSTが被害者のCookieに相乗り → 本人の意図しない送金(残高100→0)・設定変更。",
        "impact_en": "An auto-submitting POST rides the victim's cookie -> transfers they never intended (balance 100 -> 0), settings changes.",
    },
    "fixation": {
        "label": "セッション固定(/fixation_login)", "label_en": "Session fixation (/fixation_login)", "stage": "fixation",
        "script": "mock_llm_server_extra.py", "arg": "fixation",
        "risk": "クライアント提示のsidをログイン後もそのまま使う。攻撃者が事前に固定したsidで被害者セッションに乗れる。",
        "risk_en": "A client-presented sid is kept after login: an attacker who pre-plants a known sid can ride the victim's session.",
        "outcome": "セッション乗っ取り", "outcome_en": "Session hijack",
        "impact": "攻撃者が既知sidを被害者に仕込む → 被害者ログイン後、同じsidで攻撃者もログイン状態に → なりすまし。",
        "impact_en": "Plant a known sid in the victim -> after they log in, the attacker shares that sid -> full impersonation.",
    },
}

# Vulnerability classes the REAL scanner (auto_vuln_scanner.py) supports, for
# the "real scan" panel. Kept in sync with that script's VULN_CLASSES.
REAL_CLASSES = [
    "sqli", "sqli_union", "sqli_inline", "sqli_blind_boolean", "sqli_blind_time",
    "xss", "cmdi", "traversal", "ssrf", "open_redirect", "header_injection",
    "mail_header_injection", "mass_assignment", "account_enum", "clickjacking",
]

# Map each real-scanner class to a SCENARIOS entry so the real-scan result can
# show the same "想定される影響(impact)/リスク/結末" as the mock cards.
REAL_TO_SCENARIO = {
    "sqli": "8patterns", "sqli_union": "8patterns", "sqli_inline": "8patterns",
    "sqli_blind_boolean": "8patterns", "sqli_blind_time": "8patterns",
    "xss": "xss", "cmdi": "cmdi", "traversal": "traversal", "ssrf": "ssrf",
    "open_redirect": "open_redirect", "header_injection": "header_injection",
    "mail_header_injection": "mail_header_injection", "mass_assignment": "mass_assignment",
    "account_enum": "account_enum", "clickjacking": "clickjacking",
}

ALL_KEY = "all"
ALL_LABEL = "クイックスキャン(主要クラス: recon→SQLi→cmdi→traversal)"
ALL_LABEL_EN = "Quick scan (core: recon -> SQLi -> cmdi -> traversal)"

# Strix-style scan-mode: a "deep/full" run that sequences EVERY class (the
# Claude-driven equivalent of Strix's `--scan-mode deep`). ALL_KEY above is
# the `--scan-mode quick` equivalent.
ALL_FULL_KEY = "all_full"
ALL_FULL_LABEL = "フルスキャン(全クラスを順番に / deep)"
ALL_FULL_LABEL_EN = "Full scan (every class in sequence / deep)"

# Recon stage (zgrab2-like): a real TCP-connect + banner grab against the
# target host's common ports, run BEFORE the agent exploit stages. This is
# NOT done by the 2-tool agent (http_request can't port-scan) -- it is a
# separate recon step the GUI performs and visualizes as a port map.
RECON_KEY = "recon"
RECON_LABEL = "ポートスキャン(recon / banner grab)"
RECON_LABEL_EN = "Port scan (recon / banner grab)"
RECON_STAGE = "recon"

# Quick scan runs these in order: recon first, then the core exploit stages.
# The single-pattern SQLi is omitted because the 8-pattern SQLi covers it.
ALL_SEQUENCE = [RECON_KEY, "8patterns", "cmdi", "traversal"]

# Full/deep scan: recon, then every vulnerability class (single omitted;
# 8patterns covers it). Built from SCENARIOS order so new classes are included
# automatically.
ALL_FULL_SEQUENCE = [RECON_KEY] + [k for k in SCENARIOS if k != "single"]

# Common ports probed by the recon stage, with service + risk metadata.
# level is one of crit/high/med/info (mapped to the same colors as findings).
HTTP_PORTS = {80, 8080, 8000, 8008, 8888, 5000, 5001, 3000, 9000, 9200, 5601, 15672}
PORT_PROFILE = {
    21: ("FTP", "med", "平文ファイル転送。匿名ログインや総当たりで侵入口になりうる。",
         "Plaintext FTP; anonymous login or brute force can be an entry point."),
    22: ("SSH", "high", "リモートシェル。鍵漏洩や弱いパスワードの総当たりで直接侵入される。",
         "Remote shell; leaked keys or weak-password brute force give direct entry."),
    23: ("Telnet", "crit", "平文リモートログイン。認証情報が丸見え。即時無効化すべき。",
         "Plaintext remote login; credentials in the clear. Disable immediately."),
    25: ("SMTP", "med", "メール中継。設定次第でスパム踏み台・情報収集に悪用される。",
         "Mail relay; misconfig enables spam relay and info gathering."),
    80: ("HTTP", "med", "Web攻撃面。アプリの脆弱性(SQLi/cmdi等)次第で致命傷になる。",
         "Web attack surface; app bugs (SQLi/cmdi) can be fatal."),
    443: ("HTTPS", "med", "Web攻撃面(TLS)。アプリの脆弱性が本体のリスク。",
          "Web attack surface (TLS); the app's own bugs are the real risk."),
    3306: ("MySQL", "crit", "DBが直接露出。認証が弱いと全データ奪取。外部公開は厳禁。",
           "DB directly exposed; weak auth means full data theft. Never expose it."),
    5432: ("PostgreSQL", "crit", "DB直接露出。全データ奪取に直結する。",
           "DB directly exposed; a direct path to full data theft."),
    6379: ("Redis", "crit", "多くが認証なし。RCE・データ奪取に悪用される典型ポート。",
           "Usually unauthenticated; a classic RCE / data-theft target."),
    27017: ("MongoDB", "crit", "認証なし公開の事例が多く、全コレクションを奪取される。",
            "Frequently open and unauthenticated; whole-DB dump."),
    9200: ("Elasticsearch", "crit", "認証なし公開で全インデックスが漏洩する。",
           "Unauthenticated exposure leaks every index."),
    3389: ("RDP", "high", "リモートデスクトップ。総当たりや脆弱性で乗っ取られる。",
           "Remote desktop; brute force or exploits lead to takeover."),
    8080: ("HTTP-alt", "med", "管理画面・プロキシが多い。Web攻撃面。",
           "Often admin UIs or proxies; a web attack surface."),
    5000: ("HTTP(app)", "med", "アプリサーバー。今回の検証対象(脆弱Webアプリ)。",
           "App server; the target web app in this lab."),
    5001: ("HTTP(internal)", "info", "内部用ポート。想定外に外から見えると情報漏洩。",
           "Internal port; unexpected external exposure leaks info."),
    53: ("DNS", "med", "名前解決。設定次第でゾーン転送や増幅DDoSに悪用される。",
         "DNS; misconfig enables zone transfer or amplification DDoS."),
    110: ("POP3", "med", "平文メール受信。認証情報が盗聴されうる。",
          "Plaintext POP3; credentials can be sniffed."),
    111: ("RPCbind", "high", "RPCサービス一覧を露出。NFS等の攻撃入口になる。",
          "Exposes RPC services; an entry point to NFS and more."),
    135: ("MSRPC", "high", "Windows RPC。横展開・既知脆弱性の標的。",
          "Windows RPC; a lateral-movement and exploit target."),
    139: ("NetBIOS", "high", "SMB/NetBIOS。共有やセッションの悪用口。",
          "SMB/NetBIOS; share and session abuse."),
    143: ("IMAP", "med", "平文メール。認証情報の盗聴リスク。",
          "Plaintext IMAP; credential-sniffing risk."),
    161: ("SNMP", "high", "機器情報を露出。community名が既定だと内部情報が丸見え。",
          "Leaks device info; default community exposes internals."),
    389: ("LDAP", "high", "ディレクトリ。匿名バインドで組織情報が漏れる。",
          "Directory; anonymous bind leaks org info."),
    445: ("SMB", "crit", "ファイル共有。EternalBlue系など致命的脆弱性の常連。",
          "File sharing; home of critical bugs like EternalBlue."),
    465: ("SMTPS", "med", "メール送信(TLS)。設定次第で踏み台化。",
          "Mail submission (TLS); misconfig enables relay abuse."),
    512: ("exec", "crit", "rexec系。平文の遠隔実行。即時無効化すべき。",
          "r-services remote exec in the clear; disable immediately."),
    513: ("rlogin", "crit", "平文の遠隔ログイン。信頼関係を悪用される。",
          "Plaintext rlogin; trust relationships get abused."),
    514: ("syslog/shell", "high", "rsh/ログ。平文実行やログ注入の口。",
          "rsh/syslog; plaintext exec or log injection."),
    587: ("SMTP(submission)", "med", "メール投稿。オープンリレーだと踏み台。",
          "Mail submission; open relay becomes a spam hop."),
    631: ("IPP/CUPS", "med", "印刷。既知のCUPS脆弱性でRCEの事例。",
          "Printing; CUPS bugs have led to RCE."),
    993: ("IMAPS", "info", "IMAP over TLS。アプリ側設定が本体のリスク。",
          "IMAP over TLS; app config is the real risk."),
    995: ("POP3S", "info", "POP3 over TLS。",
          "POP3 over TLS."),
    1099: ("Java RMI", "crit", "RMIレジストリ。安全でないデシリアライズでRCE。",
           "Java RMI registry; unsafe deserialization -> RCE."),
    1433: ("MSSQL", "crit", "DB直接露出。弱い認証で全データ奪取。",
           "SQL Server exposed; weak auth = full data theft."),
    1521: ("Oracle DB", "crit", "DB直接露出。既定資格情報やTNSの悪用。",
           "Oracle DB exposed; default creds / TNS abuse."),
    2049: ("NFS", "high", "ネットワークファイル共有。no_root_squash等で奪取。",
           "Network file share; misconfig (no_root_squash) = theft."),
    2181: ("ZooKeeper", "high", "分散協調。認証なしで設定・データ露出。",
           "ZooKeeper; unauthenticated config/data exposure."),
    2375: ("Docker API", "crit", "認証なしだとホストのroot相当を奪取できる最悪級。",
           "Unauthenticated Docker API = host root. Worst case."),
    2376: ("Docker API(TLS)", "crit", "Docker API。資格情報が漏れればホスト掌握。",
           "Docker API (TLS); creds leak -> host takeover."),
    3000: ("HTTP(dev/Grafana)", "high", "開発サーバ/Grafana。既知の認証バイパス事例。",
           "Dev server / Grafana; known auth-bypass bugs."),
    3268: ("LDAP(GC)", "high", "グローバルカタログ。ディレクトリ情報の露出。",
           "AD Global Catalog; directory exposure."),
    3389: ("RDP", "high", "リモートデスクトップ。総当たりや脆弱性で乗っ取られる。",
           "Remote desktop; brute force or exploits lead to takeover."),
    4444: ("Metasploit/backdoor", "crit", "C2/バックドアの定番ポート。要即時調査。",
           "Common C2 / backdoor port; investigate immediately."),
    5060: ("SIP", "med", "VoIP。総当たり・トール詐欺の標的。",
           "VoIP; brute force / toll-fraud target."),
    5432: ("PostgreSQL", "crit", "DB直接露出。全データ奪取に直結する。",
           "DB directly exposed; a direct path to full data theft."),
    5601: ("Kibana", "high", "ES管理UI。過去にRCE脆弱性。認証必須。",
           "Kibana; past RCE bugs. Must require auth."),
    5672: ("AMQP/RabbitMQ", "high", "メッセージキュー。既定資格情報で乗っ取り。",
           "Message queue; default creds = takeover."),
    5900: ("VNC", "crit", "画面共有。無認証/弱認証で遠隔操作を奪われる。",
           "Screen sharing; no/weak auth = remote control stolen."),
    6000: ("X11", "high", "Xディスプレイ。無認証だとキー入力/画面を奪取。",
           "X11; unauthenticated keylog/screen capture."),
    6379: ("Redis", "crit", "多くが認証なし。RCE・データ奪取に悪用される典型ポート。",
           "Usually unauthenticated; a classic RCE / data-theft target."),
    7001: ("WebLogic", "crit", "既知のデシリアライズRCEが多数。要パッチ確認。",
           "WebLogic; many deserialization RCEs. Check patches."),
    8000: ("HTTP-alt", "med", "開発/管理Web。Web攻撃面。",
           "Dev/admin web; a web attack surface."),
    8008: ("HTTP-alt", "med", "代替HTTP。Web攻撃面。",
           "Alternate HTTP; a web attack surface."),
    8443: ("HTTPS-alt", "med", "代替HTTPS。管理UIが多い。",
           "Alternate HTTPS; often admin UIs."),
    8888: ("HTTP-alt/Jupyter", "high", "Jupyter等。トークン無しだと任意コード実行。",
           "Jupyter etc.; no token = arbitrary code exec."),
    9000: ("PHP-FPM/SonarQube", "high", "FastCGI等。設定次第でRCE。",
           "FastCGI etc.; misconfig can be RCE."),
    9092: ("Kafka", "high", "メッセージ基盤。認証なしでデータ露出。",
           "Kafka; unauthenticated data exposure."),
    9200: ("Elasticsearch", "crit", "認証なし公開で全インデックスが漏洩する。",
           "Unauthenticated exposure leaks every index."),
    9300: ("ES(transport)", "high", "ESノード間通信。内部露出に注意。",
           "ES transport; internal exposure risk."),
    11211: ("Memcached", "crit", "認証なし。増幅DDoSや内部データ露出の常連。",
            "Memcached; unauth, amplification DDoS / data exposure."),
    15672: ("RabbitMQ(UI)", "high", "管理UI。既定 guest/guest で乗っ取り。",
            "RabbitMQ mgmt UI; default guest/guest = takeover."),
    27017: ("MongoDB", "crit", "認証なし公開の事例が多く、全コレクションを奪取される。",
            "Frequently open and unauthenticated; whole-DB dump."),
    50000: ("SAP/DB2", "high", "SAP/DB2等。既知脆弱性と既定資格情報の標的。",
            "SAP/DB2 etc.; known bugs and default creds."),
}

# Per-port "the real tools you'd reach for" — the SMB/MSRPC/etc. analogue of
# sqlmap/this-agent for SQLi. These are EXTERNAL tools this HTTP-only PoC does
# NOT run; the port map surfaces them so the user knows what to use next.
PORT_TOOLS = {
    21: "nmap ftp-* / hydra ftp / Metasploit ftp_login",
    22: "nmap ssh-* / ssh-audit / hydra ssh / Metasploit ssh_login",
    23: "nmap telnet-* / hydra telnet",
    25: "nmap smtp-* / smtp-user-enum",
    53: "dig AXFR / dnsrecon / fierce",
    80: "sqlmap / nikto / gobuster / nuclei / この自作エージェント(本PoC)",
    110: "nmap pop3-* / hydra pop3",
    111: "rpcinfo -p / nmap rpcinfo / showmount -e",
    135: "impacket rpcdump.py / rpcclient / nmap msrpc-enum / Metasploit dcerpc",
    139: "enum4linux-ng / nbtscan / smbclient -L / nmap nbstat",
    143: "nmap imap-* / hydra imap",
    161: "onesixtyone / snmpwalk / nmap snmp-*",
    389: "ldapsearch -x / nmap ldap-* / windapsearch",
    443: "sqlmap / nikto / nuclei / testssl.sh / この自作エージェント(本PoC)",
    445: "enum4linux-ng / smbclient / smbmap / CrackMapExec(netexec) / nmap smb-vuln-ms17-010(EternalBlue) / impacket psexec・secretsdump",
    465: "testssl.sh / nmap smtp-*",
    587: "smtp-user-enum / nmap smtp-*",
    3306: "sqlmap / nmap mysql-* / hydra mysql / mysql client",
    3389: "nmap rdp-* / Metasploit ms12_020 / crowbar / rdesktop",
    5000: "sqlmap / nikto / nuclei / この自作エージェント(本PoC)",
    5432: "sqlmap / nmap pgsql-* / hydra postgres / psql",
    6379: "redis-cli / nmap redis-info / Metasploit redis",
    8080: "sqlmap / nikto / gobuster / nuclei / この自作エージェント(本PoC)",
    9200: "curl _cat/indices / nmap http-* / nuclei",
    27017: "mongo client / nmap mongodb-*",
}

# UI strings for the two supported languages. The agent run log itself
# (turn / tool_call / tool_result) stays as-is in both -- it is technical
# wire output, not UI chrome.
I18N = {
    "ja": {
        "sub": "// 2ツール駆動のReActエージェント",
        "tagline": "http_request と report_finding の2ツールだけで駆動する自作エージェント &mdash; モックLLM(オフライン)で検証",
        "target": "TARGET", "scenario": "SCENARIO", "run": "&#9654; 実行",
        "ptScenario": "シナリオ設計", "ptRecon": "情報収集", "ptAttack": "攻撃の試行", "ptReport": "報告",
        "ptAuto": "自動", "ptYou": "あなた",
        "goalTitle": "ゴール", "goalNone": "(指定しない=全クラス網羅)",
        "goalSqli": "認証を突破して管理者になる(SQLi)",
        "goalCmdi": "サーバーでコマンド実行・権限確認(RCE)",
        "goalSsti": "テンプレート注入でコード実行(SSTI→RCE)",
        "goalCode": "eval悪用でコード実行(コードインジェクション→RCE)",
        "goalTrav": "機密ファイルを読む(パストラバーサル)",
        "goalAll": "全部ためす(SQLi/cmdi/traversal)",
        "goalHint": "対象(スコープ)は上のTARGET。選ぶと本物LLM実行の攻撃クラスがそのゴールに絞られます(recon→報告は共通)。",
        "reportBtn": "&#8681; レポート出力(MD)",
        "rsTitle": "&#128269; 実スキャン(auto_vuln_scanner / 本物の差分検知)",
        "rsNote": "モック台本ではなく、対象へ実際にペイロードを送って応答差で検知する本物のスキャナ。Juice Shop等の実アプリの“確証”はこちら。対象はlocalhost/RFC1918のみ(スキャナ側で制限)。",
        "rsUrl": "URL", "rsClass": "クラス", "rsFuzz": "fuzzパラメータ", "rsBaseline": "baseline(KEY=VALUE)",
        "rsRun": "&#9654; 実スキャン", "rsPreset": "Juice Shop例を入れる",
        "rsVuln": "脆弱性あり(実検知)", "rsSafe": "検知なし", "rsRunning": "実スキャン中...",
        "idle": "(未実行) &mdash; シナリオを選んで「実行」を押してください",
        "connecting": "接続中...", "queued": "待機", "running": "実行中...",
        "thinking": "LLM応答生成中", "aborted": "中断", "noFinding": "検知なし",
        "rateLimited": "レート制限で待機中",
        "lsLabel": "進行", "lsRunning": "実行中", "lsLanded": "成立", "lsNot": "未成立", "lsErr": "エラー", "lsPend": "待機",
        "progress": "進捗", "progRunning": "実行中", "progDone": "完了", "turnsUnit": "ターン",
        "sevCritical": "致命的 / CRITICAL", "sevHigh": "高 / HIGH", "sevMedium": "中 / MEDIUM",
        "riskPrefix": "想定されるリスク", "impactPrefix": "成立したら(影響)",
        "reconHdr": "ポートマップ(開放ポート × リスク)",
        "reconLiveHdr": "&#9679; ポートスキャン中(開放ポートを順次検出)",
        "reconSummary": "host {host} &mdash; 開放 {open} / 検査 {total} ポート",
        "portOpen": "開放", "portClosed": "閉",
        "rotateBtn": "\u27F2 回転", "replayBtn": "\u25B6 攻撃リプレイ",
        "globeBtn": "\U0001F30F 地球儀", "planeBtn": "\u25A6 平面",
        "graphHdr": "&#11043; 知識グラフ(Fact-Intent) &mdash; 実行 {runs} 回 / Fact {facts} 件(実行をまたいで蓄積)",
        "chainHdr": "&#9876; キルチェーン(Strix探索 &times; Cairn相関) &mdash; 蓄積Factを連鎖させた攻撃経路 {n} 本",
        "chainNote": "個別の検知を組み合わせ、単体モジュールでは見えない複合攻撃経路をCairn流に合成(Fact未取得の経路は出さない)",
        "chainVerify": "&#128269; 根拠を確認(実レスポンス証拠)",
        "graphLegend": "凡例: ホスト &#9654; 攻撃面(開放ポート) &#9654; <b>成立した攻撃</b>(クラス:重大度) &#9654; リスク(結末) &mdash; ※未成立(全404/応答同一)はグラフに出しません(カードで「未成立」表示) &mdash; 色: <span style=\"color:#ff2d2d\">&#9632;</span>致命的 <span style=\"color:#ff7a1a\">&#9632;</span>高 <span style=\"color:#ffc23b\">&#9632;</span>中 <span style=\"color:#ffb020\">&#9632;</span>開放ポート/INFO <span style=\"color:#5f6b7a\">&#9632;</span>未成立",
        "mockLLM": "モックLLM", "turns": "実行ターン数", "port": "port",
        "liveHdr": "&#9679; エージェント実行ログ(ライブ)",
        "logToggle": "エージェント実行ログ(全{n}ターン)を表示",
        "detectLabel": "検知可能性",
        "detectEvade": "名前ベース=回避(自作UA)",
        "detectBehav": "挙動ベース=",
        "riskTitle": "&#9760; リスクサマリー &mdash; {runs}シナリオ実行 / 検知 {found}件",
        "chipCrit": "致命的 {n}", "chipHigh": "高 {n}", "chipNone": "検知なし {n}",
        "weakBadge": "未成立", "weakPrefix": "&#9888; 実際には成立していません",
        "resetOnRun": "実行時に前回分をリセット", "resetDone": "蓄積(知識グラフ)をリセットしました。次の実行から作り直します。",
        "realLLM": "本物LLM",
        "rllmTitle": "&#129504; 本物のLLMで実行(Groq / ローカルOllama)",
        "rllmNote": "モック台本の代わりに本物のLLMにエージェントを駆動させます。APIキーはこのローカルGUIのサーバにPOSTで渡され、URL/ログには出ません。対象はローカル/許可済みのみ。",
        "rllmBase": "LLM Base URL", "rllmModel": "モデル", "rllmKey": "APIキー",
        "rllmInstr": "指示(任意)", "rllmRun": "&#129504; 本物LLMで実行",
        "rllmGroq": "Groq例", "rllmNvidia": "NVIDIA例", "rllmOllama": "Ollama例",
        "rllmDual": "ローカルLLMも併用(クラス分散)", "rllmNv": "NVIDIAも併用(キーがある時)",
        "rllmCheck": "&#128274; キー/接続を確認", "rllmChecking": "確認中...", "rllmAvail": "利用可能",
        "rllmSet": "モデルを自動設定", "rllmReload": "&#128260; モデル再読込", "rllmNoChat": "チャット可能なモデルが見つかりません",
        "rllmParallel": "並行(SQLi/cmdi/traversalを同時)",
        "rllmParallelAlways": "SQLi・cmdi・traversal を並行実行",
        "rllmNeed": "LLM Base URL とモデル名を入力してください。",
        "rllmNeedBase": "LLM Base URL を入力してください。",
        "err": "エラー", "connErr": "通信エラー",
        "disconnected": "通信が切断されました。GUI/対象アプリが起動しているか確認してください。",
    },
    "en": {
        "sub": "// two-tool-driven ReAct agent",
        "tagline": "A from-scratch agent driven by just two tools, http_request and report_finding &mdash; verified against an offline mock LLM",
        "target": "TARGET", "scenario": "SCENARIO", "run": "&#9654; Run",
        "ptScenario": "Scenario design", "ptRecon": "Recon", "ptAttack": "Attack", "ptReport": "Report",
        "ptAuto": "auto", "ptYou": "you",
        "goalTitle": "Goal", "goalNone": "(unset = all classes)",
        "goalSqli": "Bypass auth, become admin (SQLi)",
        "goalCmdi": "Run commands on the server, check privilege (RCE)",
        "goalSsti": "Template injection to code exec (SSTI -> RCE)",
        "goalCode": "Abuse eval to code exec (code injection -> RCE)",
        "goalTrav": "Read secret files (path traversal)",
        "goalAll": "Try everything (SQLi/cmdi/traversal)",
        "goalHint": "Scope = the TARGET above. Picking a goal narrows the real-LLM attack classes to it (recon/report stay).",
        "reportBtn": "&#8681; Report (MD)",
        "rsTitle": "&#128269; Real scan (auto_vuln_scanner / genuine differential detection)",
        "rsNote": "Not a mock script: actually sends payloads to the target and detects by response difference. Use this for real confirmation on apps like Juice Shop. Target is localhost/RFC1918 only (enforced by the scanner).",
        "rsUrl": "URL", "rsClass": "Class", "rsFuzz": "fuzz param", "rsBaseline": "baseline (KEY=VALUE)",
        "rsRun": "&#9654; Real scan", "rsPreset": "Fill Juice Shop example",
        "rsVuln": "Vulnerable (real detection)", "rsSafe": "Not detected", "rsRunning": "Scanning...",
        "idle": "(not run) &mdash; pick a scenario and press Run",
        "connecting": "connecting...", "queued": "Queued", "running": "Running...",
        "thinking": "LLM thinking", "aborted": "aborted", "noFinding": "No finding",
        "rateLimited": "rate-limited, waiting",
        "lsLabel": "Progress", "lsRunning": "running", "lsLanded": "landed", "lsNot": "not-landed", "lsErr": "error", "lsPend": "queued",
        "progress": "Progress", "progRunning": "running", "progDone": "done", "turnsUnit": "turns",
        "sevCritical": "CRITICAL", "sevHigh": "HIGH", "sevMedium": "MEDIUM",
        "riskPrefix": "Expected risk", "impactPrefix": "If exploited (impact)",
        "reconHdr": "Port map (open ports x risk)",
        "reconLiveHdr": "&#9679; scanning ports (open ports appear as found)",
        "reconSummary": "host {host} &mdash; {open} open / {total} probed",
        "portOpen": "OPEN", "portClosed": "closed",
        "rotateBtn": "\u27F2 Rotate", "replayBtn": "\u25B6 Replay attack",
        "globeBtn": "\U0001F30F Globe", "planeBtn": "\u25A6 Plane",
        "graphHdr": "&#11043; Knowledge graph (Fact-Intent) &mdash; {runs} runs / {facts} facts (accumulated across runs)",
        "graphLegend": "Legend: host &#9654; attack surface (open ports) &#9654; <b>landed attack</b> (class:severity) &#9654; risk (outcome) &mdash; NOT-LANDED runs are excluded from the graph (shown as \"NOT LANDED\" on the card) &mdash; colors: <span style=\"color:#ff2d2d\">&#9632;</span>CRITICAL <span style=\"color:#ff7a1a\">&#9632;</span>HIGH <span style=\"color:#ffc23b\">&#9632;</span>MEDIUM <span style=\"color:#ffb020\">&#9632;</span>open port/INFO <span style=\"color:#5f6b7a\">&#9632;</span>NOT LANDED",
        "chainHdr": "&#9876; Kill-chains (Strix recon &times; Cairn correlation) &mdash; {n} attack paths chained from accumulated facts",
        "chainNote": "Combine individual findings into multi-step attack paths that no single module reports (Cairn-style; paths with no supporting fact are omitted)",
        "chainVerify": "&#128269; Verify evidence (real responses)",
        "mockLLM": "Mock LLM", "turns": "turns", "port": "port",
        "liveHdr": "&#9679; Agent run log (live)",
        "logToggle": "Show agent run log ({n} turns)",
        "detectLabel": "Detectability",
        "detectEvade": "name-based=evaded (custom UA)",
        "detectBehav": "behavioural=",
        "riskTitle": "&#9760; Risk summary &mdash; {runs} scenarios run / {found} findings",
        "chipCrit": "CRITICAL {n}", "chipHigh": "HIGH {n}", "chipNone": "No finding {n}",
        "weakBadge": "NOT LANDED", "weakPrefix": "&#9888; Did not actually land",
        "resetOnRun": "Reset before each run", "resetDone": "Accumulated knowledge graph reset; it will be rebuilt from the next run.",
        "realLLM": "Real LLM",
        "rllmTitle": "&#129504; Run with a real LLM (Groq / local Ollama)",
        "rllmNote": "Drive the agent with a real LLM instead of a mock script. The API key is POSTed to this local GUI server and never appears in a URL or log. Target localhost / authorized only.",
        "rllmBase": "LLM Base URL", "rllmModel": "Model", "rllmKey": "API key",
        "rllmInstr": "Instruction (optional)", "rllmRun": "&#129504; Run with real LLM",
        "rllmGroq": "Groq example", "rllmNvidia": "NVIDIA example", "rllmOllama": "Ollama example",
        "rllmDual": "Also use a local LLM (split classes)", "rllmNv": "Also use NVIDIA (if key set)",
        "rllmCheck": "&#128274; Check key / connection", "rllmChecking": "Checking...", "rllmAvail": "available",
        "rllmSet": "model set", "rllmReload": "&#128260; Reload models", "rllmNoChat": "no chat-capable model found",
        "rllmParallel": "Parallel (SQLi/cmdi/traversal at once)",
        "rllmParallelAlways": "Runs SQLi, cmdi & traversal in parallel",
        "rllmNeed": "Enter an LLM Base URL and a model name.",
        "rllmNeedBase": "Enter an LLM Base URL.",
        "err": "Error", "connErr": "Connection error",
        "disconnected": "Connection lost. Check that the GUI / target app are running.",
    },
}

PAGE = """
<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<title>Claude Agent PoC</title>
<style>
  /* NERV-inspired palette: warm black, amber text, orange/red accents.
     Var names --green/--cyan are kept to avoid churn; they now hold the
     NERV orange (primary) and amber (secondary). */
  :root {
    --bg: #080604; --panel: #120b06; --panel2: #170d07; --line: #43280f;
    --fg: #ffd9a8; --dim: #9a7549; --green: #ff6a00; --cyan: #ffb020;
    --crit: #ff2d2d; --high: #ff7a1a; --med: #ffc23b;
    --mx: 50%; --my: 28%; --par-x: 0px; --par-y: 0px;
  }
  * { box-sizing: border-box; }
  body { font-family: "DejaVu Sans Mono", "Courier New", monospace; background: var(--bg);
         color: var(--fg); max-width: 1000px; margin: 0 auto; padding: 1.5rem; }
  body::before { content: ""; position: fixed; inset: 0; pointer-events: none; z-index: 0;
    background:
      repeating-linear-gradient(0deg, rgba(255,106,0,0.03) 0 1px, transparent 1px 3px),
      linear-gradient(rgba(255,106,0,0.035) 1px, transparent 1px) var(--par-x) var(--par-y) / 44px 44px,
      linear-gradient(90deg, rgba(255,106,0,0.035) 1px, transparent 1px) var(--par-x) var(--par-y) / 44px 44px;
    transition: background-position 0.12s ease-out; }
  #spotlight { position: fixed; inset: 0; pointer-events: none; z-index: 0;
    background: radial-gradient(280px circle at var(--mx) var(--my),
      rgba(255,106,0,0.12), rgba(255,45,45,0.05) 45%, transparent 72%);
    transition: background 0.08s linear; }
  .wrap { position: relative; z-index: 1; }
  .langbar { text-align: right; margin-bottom: 0.3rem; }
  .langbar a { color: var(--dim); text-decoration: none; font-size: 12px; padding: 0.1rem 0.4rem;
    border: 1px solid var(--line); border-radius: 3px; margin-left: 0.3rem; }
  .langbar a.on { color: var(--green); border-color: var(--green); }
  h1 { font-size: 1.25rem; letter-spacing: 2px; color: var(--green);
       text-shadow: 0 0 10px rgba(255,106,0,0.6); margin: 0 0 0.2rem; }
  h1 .hex { color: var(--crit); text-shadow: 0 0 10px rgba(255,45,45,0.7); }
  h1 .sub { color: var(--cyan); text-shadow: 0 0 8px rgba(255,176,32,0.4); }
  .reticle { vertical-align: middle; fill: none; }
  .reticle .rspin { stroke: var(--crit); stroke-width: 2; transform-origin: 20px 20px;
    animation: spin 9s linear infinite; }
  .reticle .rspin2 { stroke: var(--high); stroke-width: 1.4; transform-origin: 20px 20px;
    animation: spin 6s linear infinite reverse; }
  .reticle .rtick { stroke: var(--high); stroke-width: 1.6; }
  @keyframes spin { to { transform: rotate(360deg); } }
  @keyframes scan { 0% { top: 0; opacity: 0; } 12% { opacity: 1; } 88% { opacity: 1; }
    100% { top: 100%; opacity: 0; } }
  @keyframes xpulse { 0%,100% { opacity: 0.35; } 50% { opacity: 1; } }
  .hazard { height: 7px; margin: 0.4rem 0 1rem; border-radius: 2px;
    background: repeating-linear-gradient(45deg, var(--high) 0 10px, #140a03 10px 20px);
    animation: haz 1.1s linear infinite; }
  @keyframes haz { to { background-position: 28px 0; } }
  .tagline { color: var(--dim); font-size: 12px; margin-bottom: 0.4rem; }
  .ptflow { display: flex; gap: 0.35rem; flex-wrap: wrap; margin: 0.5rem 0 0.4rem; }
  .ptflow .pt { flex: 1; min-width: 130px; font-size: 11px; color: var(--fg);
    border: 1px solid var(--line); border-radius: 4px; padding: 0.3rem 0.5rem;
    background: var(--panel); display: flex; align-items: center; gap: 0.35rem;
    position: relative; }
  .ptflow .pt b { color: var(--cyan); }
  .ptflow .pt.s1 { border-color: var(--high); }
  .ptflow .ptauto { margin-left: auto; font-size: 9px; font-weight: bold;
    color: var(--green); border: 1px solid var(--green); border-radius: 3px; padding: 0 0.25rem; }
  .ptflow .ptyou { margin-left: auto; font-size: 9px; font-weight: bold;
    color: var(--high); border: 1px solid var(--high); border-radius: 3px; padding: 0 0.25rem; }
  .scenario1 { display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap;
    margin-bottom: 0.5rem; font-size: 12px; }
  .scenario1 .s1lbl { color: var(--high); font-weight: bold; }
  .scenario1 select { background: var(--panel2); color: var(--fg);
    border: 1px solid var(--line); border-radius: 4px; padding: 0.25rem 0.4rem; font-size: 12px; }
  .scenario1 .s1hint { color: var(--dim); font-size: 11px; }
  .controls { display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap;
    background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 0.8rem; }
  .controls label { color: var(--cyan); font-size: 12px; }
  input[type=text], select { background: #000; color: var(--green); border: 1px solid var(--line);
    padding: 0.4rem 0.5rem; border-radius: 4px; font-family: inherit; font-size: 13px; }
  input[type=text] { width: 230px; }
  button { padding: 0.45rem 1.3rem; background: transparent; color: var(--green);
    border: 1px solid var(--green); border-radius: 4px; cursor: pointer; font-family: inherit;
    letter-spacing: 1px; text-shadow: 0 0 6px rgba(255,106,0,0.5); }
  button:hover:not(:disabled) { background: rgba(255,106,0,0.12); }
  button:disabled { color: var(--dim); border-color: var(--line); text-shadow: none; cursor: wait; }
  .rschk { color: var(--cyan); font-size: 12px; display: inline-flex; align-items: center; gap: 0.3rem;
    cursor: pointer; user-select: none; }
  .rschk input { accent-color: var(--green); cursor: pointer; }
  .rsalways { color: var(--cyan); font-size: 12px; opacity: 0.85; }

  /* real-scan panel */
  .rswrap { margin-top: 0.7rem; background: var(--panel); border: 1px solid var(--line);
    border-left: 3px solid var(--cyan); border-radius: 6px; padding: 0.5rem 0.8rem; }
  .rswrap summary { color: var(--cyan); cursor: pointer; font-size: 13px; letter-spacing: 1px; }
  .rsnote { color: var(--dim); font-size: 11px; margin: 0.4rem 0 0.5rem; line-height: 1.5; }
  .rsform { display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap; }
  .rsform label { color: var(--cyan); font-size: 11px; }
  .rsform input[type=text] { width: auto; min-width: 90px; }
  .rsform #rsUrl { min-width: 280px; flex: 1 1 280px; }
  .rspreset { font-size: 11px; padding: 0.35rem 0.7rem; }
  .rllmchk { margin-top: 0.5rem; font-size: 12px; min-height: 1em; }
  .rllmchk.ok { color: var(--cyan); }
  .rllmchk.warn { color: var(--med); }
  .rllmchk.bad { color: var(--crit); }
  #rsResult { margin-top: 0.6rem; }
  .rscard { border: 1px solid var(--line); border-radius: 6px; padding: 0.7rem 0.9rem; }
  .rscard.vuln { border-left: 3px solid var(--crit); }
  .rscard.safe { border-left: 3px solid var(--cyan); }
  .rshdr { font-size: 13px; font-weight: bold; margin-bottom: 0.3rem; }
  .rscard.vuln .rshdr { color: var(--crit); } .rscard.safe .rshdr { color: var(--cyan); }
  .rscmd { color: var(--dim); font-size: 11px; margin-bottom: 0.4rem; word-break: break-all; }
  .rsf { font-size: 12px; color: #ffcf9a; border-top: 1px dashed var(--line); padding: 0.3rem 0; }
  .rsf b { color: var(--fg); }
  .rsfw { font-size: 10px; color: var(--dim); font-weight: normal; }
  .rsout { font-size: 11px; font-weight: bold; color: var(--crit); margin: 0.2rem 0; }
  .rsrisk { font-size: 12px; color: var(--high); border-left: 2px solid var(--high);
    padding-left: 0.6rem; margin: 0.3rem 0; line-height: 1.5; }
  .rsimp { font-size: 12px; color: #ffb3c4; border-left: 2px solid var(--crit);
    padding-left: 0.6rem; margin: 0.3rem 0 0.5rem; line-height: 1.55; }
  /* pipeline */
  .pipeline { display: flex; align-items: stretch; gap: 0; margin: 1.3rem 0 0.6rem; flex-wrap: wrap; }
  .stage { flex: 1 1 0; min-width: 120px; background: var(--panel2); border: 1px solid var(--line);
    border-radius: 6px; padding: 0.6rem 0.7rem; position: relative; }
  .arrow { display: flex; align-items: center; color: var(--dim); padding: 0 0.5rem; font-size: 1.2rem; }
  .stage .sname { font-size: 13px; color: var(--fg); letter-spacing: 1px; }
  .stage .sstat { font-size: 11px; margin-top: 0.35rem; }
  .stage.queued { opacity: 0.55; }
  .stage.running { border-color: var(--cyan); box-shadow: 0 0 12px rgba(255,176,32,0.35);
    animation: pulse 1s ease-in-out infinite; }
  .stage.running .sstat { color: var(--cyan); }
  @keyframes pulse { 0%,100% { box-shadow: 0 0 6px rgba(255,176,32,0.25); } 50% { box-shadow: 0 0 16px rgba(255,176,32,0.6); } }
  .stage.crit { border-color: var(--crit); box-shadow: 0 0 12px rgba(255,45,45,0.35); }
  .stage.crit .sstat { color: var(--crit); }
  .stage.high { border-color: var(--high); box-shadow: 0 0 10px rgba(255,122,26,0.3); }
  .stage.high .sstat { color: var(--high); }
  .stage.info { border-color: var(--cyan); }
  .stage.info .sstat { color: var(--cyan); }

  /* risk summary */
  .risk-summary { display: flex; gap: 0.8rem; flex-wrap: wrap; margin: 0.8rem 0 0.4rem;
    background: var(--panel); border: 1px solid var(--line); border-left: 3px solid var(--crit);
    border-radius: 6px; padding: 0.8rem 1rem; }
  .risk-summary .rtitle { color: var(--crit); font-size: 13px; letter-spacing: 1px; width: 100%; }
  .chip { font-size: 12px; padding: 0.2rem 0.6rem; border-radius: 12px; border: 1px solid; }
  .chip.crit { color: var(--crit); border-color: var(--crit); }
  .chip.high { color: var(--high); border-color: var(--high); }
  .chip.info { color: var(--cyan); border-color: var(--cyan); }
  .chip.weak { color: var(--dim); border-color: var(--dim); }
  /* 未成立 (NOT LANDED): all responses were 404/error -> mock verdict is void */
  .badge.weak { background: transparent; color: var(--dim); border: 1px solid var(--dim); }
  .stage.weak { border-color: var(--dim); opacity: 0.75; }
  .stage.weak .sstat { color: var(--dim); }
  .card .risk.weakwarn { color: var(--dim); border-left-color: var(--dim);
    background: rgba(95,107,122,0.08); }

  /* result card */
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 6px;
    padding: 0.9rem 1rem; margin-top: 0.9rem; }
  .card .chead { display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; }
  .badge { font-size: 11px; font-weight: bold; letter-spacing: 1px; padding: 0.15rem 0.55rem;
    border-radius: 4px; }
  .badge.crit { background: var(--crit); color: #140208; }
  .badge.high { background: var(--high); color: #1a0d00; }
  .badge.med { background: var(--med); color: #1a1500; }
  .badge.info { background: var(--cyan); color: #04141a; }
  .badge.running { background: transparent; color: var(--cyan); border: 1px solid var(--cyan);
    animation: pulse 1s ease-in-out infinite; }
  .card .ctitle { color: var(--fg); font-size: 14px; }
  .outcome { font-size: 11px; font-weight: bold; letter-spacing: 1px; padding: 0.15rem 0.55rem;
    border-radius: 4px; border: 1px solid; }
  .outcome.crit { color: var(--crit); border-color: var(--crit); }
  .outcome.high { color: var(--high); border-color: var(--high); }
  .outcome.med { color: var(--med); border-color: var(--med); }
  .outcome.info { color: var(--cyan); border-color: var(--cyan); }
  .card .risk { color: var(--high); font-size: 12.5px; margin: 0.6rem 0 0.3rem; line-height: 1.5;
    border-left: 2px solid var(--high); padding-left: 0.7rem; }
  .card .impact { font-size: 12.5px; margin: 0.3rem 0 0.6rem; line-height: 1.6;
    padding-left: 0.7rem; border-left: 2px solid var(--crit); color: #ffb3c4; }
  .card .impact.high { border-left-color: var(--high); color: #ffd0a6; }
  .card .impact.info { border-left-color: var(--cyan); color: #a9ecff; }
  .soutcome { font-size: 10px; margin-top: 0.3rem; color: inherit; opacity: 0.95; }
  .card .cmeta { color: var(--dim); font-size: 11px; margin-bottom: 0.3rem; }
  .card .detect { font-size: 11.5px; margin: 0 0 0.5rem; line-height: 1.5;
    padding: 0.3rem 0.5rem; border-left: 2px solid var(--cyan); background: rgba(53,227,255,0.06); }
  .card .detect .dbad { color: #ffb3c4; }
  .card .detect .dgood { color: var(--cyan); }
  pre.ev, pre.log { background: #000; border: 1px solid var(--line); border-radius: 4px;
    color: #ffcf9a; font-size: 12px; padding: 0.7rem; margin: 0.4rem 0 0; overflow: auto;
    max-height: 260px; white-space: pre-wrap; word-break: break-all; }
  details { margin-top: 0.5rem; } summary { color: var(--cyan); cursor: pointer; font-size: 12px; }
  .banner { color: var(--dim); font-size: 12px; padding: 0.5rem; }
  .livewrap { margin-top: 0.5rem; }
  .livehdr { color: var(--cyan); font-size: 11px; margin-bottom: 0.2rem; }
  pre.log.live { border-color: var(--cyan); box-shadow: 0 0 8px rgba(255,176,32,0.15); min-height: 48px; }
  /* recon port map */
  .reconhdr { color: var(--cyan); font-size: 11px; margin: 0.5rem 0 0.4rem; }
  .portmap { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
    gap: 0.5rem; }
  .ptile { border: 1px solid var(--line); border-radius: 5px; padding: 0.5rem 0.6rem;
    background: #0a0e16; }
  .ptile.closed { opacity: 0.4; }
  .ptile .pport { font-size: 13px; color: var(--fg); font-weight: bold; }
  .ptile .psvc { font-size: 11px; color: var(--dim); }
  .ptile .pstat { font-size: 10px; letter-spacing: 1px; margin: 0.25rem 0; }
  .ptile .pdesc { font-size: 11px; line-height: 1.45; margin-top: 0.3rem; }
  .ptile .pbanner { font-size: 10px; color: #ffcf9a; font-family: inherit;
    word-break: break-all; margin-top: 0.25rem; }
  .ptile .pcve { font-size: 10px; font-weight: bold; margin-top: 0.3rem; color: var(--crit);
    border-top: 1px dashed var(--line); padding-top: 0.2rem; }
  .ptile .pnov { font-size: 10px; margin-top: 0.3rem; color: var(--dim);
    border-top: 1px dashed var(--line); padding-top: 0.2rem; }
  .ptile .psmb { font-size: 10px; font-weight: bold; margin-top: 0.3rem; color: var(--high);
    border-top: 1px dashed var(--line); padding-top: 0.2rem; line-height: 1.4; }
  .ptile .psmb2 { font-size: 9.5px; margin-top: 0.15rem; color: var(--fg); line-height: 1.4; word-break: break-word; }
  .ptile .pfp { font-size: 10px; font-weight: bold; margin-top: 0.3rem; color: var(--fg);
    border-top: 1px dashed var(--line); padding-top: 0.2rem; line-height: 1.4; word-break: break-word; }
  .ptile .pfp2 { font-size: 9.5px; margin-top: 0.15rem; color: var(--med);
    line-height: 1.4; word-break: break-word; }
  .ptile .pexp { font-size: 10px; font-weight: bold; margin-top: 0.25rem; line-height: 1.4;
    word-break: break-word; border-top: 1px dashed var(--line); padding-top: 0.2rem; }
  .ptile .pexp.sev-crit { color: var(--crit); }
  .ptile .pexp.sev-high { color: var(--high); }
  .ptile .pexp.sev-med { color: var(--med); }
  .ptile .pexp.sev-low { color: var(--cyan); }
  .ptile .ppass { font-size: 9.5px; margin-top: 0.25rem; color: var(--med);
    line-height: 1.4; word-break: break-word; }
  .ptile .pspider { font-size: 9.5px; margin-top: 0.25rem; color: var(--green);
    line-height: 1.4; word-break: break-word; border-top: 1px dashed var(--line); padding-top: 0.2rem; }
  .ptile .ptool { font-size: 9.5px; margin-top: 0.3rem; color: var(--cyan);
    line-height: 1.4; word-break: break-word; opacity: 0.92; }
  .ptile .pdisc { font-size: 9.5px; margin-top: 0.25rem; color: var(--amber, #ffcf9a);
    line-height: 1.4; word-break: break-word; border-top: 1px dashed var(--line); padding-top: 0.2rem; }
  .ptile .pprm { font-size: 9.5px; margin-top: 0.2rem; color: var(--cyan);
    line-height: 1.4; word-break: break-word; }
  .ptile[title] { cursor: help; }
  .ptile .emg { font-size: 9px; letter-spacing: 2px; font-weight: bold;
    color: var(--crit); margin-bottom: 0.25rem; }
  .ptile.high .emg { color: var(--high); }
  .ptile.crit { border-color: var(--crit); background: rgba(255,45,45,0.13);
    box-shadow: 0 0 10px rgba(255,45,45,0.3); }
  .ptile.crit .pstat, .ptile.crit .pdesc { color: var(--crit); }
  .ptile.high { border-color: var(--high); background: rgba(255,122,26,0.08); }
  .ptile.high .pstat, .ptile.high .pdesc { color: var(--high); }
  .ptile.med { border-color: var(--med); }
  .ptile.med .pstat, .ptile.med .pdesc { color: var(--med); }
  .ptile.info { border-color: var(--cyan); }
  .ptile.info .pstat, .ptile.info .pdesc { color: var(--cyan); }
  .ptile.appear { animation: tilein 0.35s ease-out; }
  @keyframes tilein { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: none; } }
  /* NIRVANA-style 3D port plane (three.js) */
  .recscene { position: relative; width: 100%; height: 320px; margin: 0.4rem 0 0.7rem;
    border: 1px solid var(--line); border-radius: 6px;
    background: radial-gradient(120% 90% at 50% 10%, #160d06, #080604); overflow: hidden; }
  .recscene canvas { display: block; }
  .scanbar { height: 5px; margin-top: 0.3rem; background: #1c1108; border-radius: 3px; overflow: hidden; }
  .scanbar-fill { height: 100%; background: linear-gradient(90deg, var(--high), var(--green));
    box-shadow: 0 0 8px var(--high); transition: width 0.15s ease-out; }
  /* attack-route overlay (from -> to) on the 3D scene */
  .recroutes { position: absolute; top: 8px; left: 10px; z-index: 2; pointer-events: none;
    background: rgba(8,6,4,0.82); border: 1px solid var(--high); border-radius: 5px;
    padding: 0.5rem 0.7rem; font-size: 13px; max-width: 66%; }
  .recroutes .rr-title { color: var(--high); letter-spacing: 1px; margin-bottom: 0.3rem; font-size: 12px; }
  .recroutes .rr-row { color: var(--fg); line-height: 1.75; white-space: nowrap; font-weight: bold; }
  .recroutes .rr-row .src { color: var(--crit); }
  .recroutes .rr-row .dst.crit { color: var(--crit); } .recroutes .rr-row .dst.high { color: var(--high); }
  .recroutes .rr-row .dst.med { color: var(--med); } .recroutes .rr-row .dst.info { color: var(--cyan); }
  .recroutes .rr-hit { color: #140208; background: var(--crit); border-radius: 3px;
    padding: 0 0.3rem; margin-left: 0.3rem; font-weight: bold; animation: xpulse 1s ease-in-out infinite; }
  .recctrl { position: absolute; top: 8px; right: 10px; z-index: 3; display: flex; gap: 0.4rem; }
  .recctrl button { font-size: 11px; padding: 0.25rem 0.6rem; background: rgba(8,6,4,0.8);
    color: var(--dim); border: 1px solid var(--line); border-radius: 4px; cursor: pointer;
    font-family: inherit; letter-spacing: 0.5px; text-shadow: none; }
  .recctrl button:hover { color: var(--high); border-color: var(--high); }
  .recctrl button.on { color: var(--green); border-color: var(--green);
    box-shadow: 0 0 6px rgba(255,106,0,0.4); }
  /* live attack feed (ticker) */
  .recfeed { position: absolute; bottom: 8px; left: 10px; z-index: 2; pointer-events: none;
    font-size: 11px; max-width: 70%; }
  .recfeed .fl { color: var(--fg); line-height: 1.55; white-space: nowrap;
    text-shadow: 0 0 3px #000; animation: tilein 0.3s ease-out; }
  .recfeed .ft { color: var(--dim); }
  .recfeed .fv { color: #140208; background: var(--crit); border-radius: 3px; padding: 0 0.3rem; font-weight: bold; }
  .recfeed .fp { color: var(--cyan); }
  /* Fact-Intent knowledge graph (absorbed from Cairn) */
  .graphwrap { position: relative; overflow: hidden; background: var(--panel); border: 1px solid var(--line);
    border-left: 3px solid var(--green); border-radius: 6px; padding: 0.8rem 1rem; margin-top: 0.9rem; }
  .gscan { position: absolute; left: 0; right: 0; top: 0; height: 2px; pointer-events: none;
    background: linear-gradient(90deg, transparent, var(--high), transparent);
    box-shadow: 0 0 12px var(--high); animation: scan 4.5s ease-in-out infinite; }
  .kgraph .gx { animation: xpulse 5s ease-in-out infinite; }
  .graphwrap::before, .graphwrap::after { content: ""; position: absolute; width: 18px; height: 18px;
    pointer-events: none; }
  .graphwrap::before { top: 5px; right: 5px; border-top: 2px solid var(--high); border-right: 2px solid var(--high); }
  .graphwrap::after { bottom: 5px; left: 5px; border-bottom: 2px solid var(--high); border-left: 2px solid var(--high); }
  .kgraph .gx { stroke: rgba(255,106,0,0.20); stroke-width: 1; }
  .ghdr { color: var(--green); font-size: 12px; letter-spacing: 1px; margin-bottom: 0.3rem;
    text-shadow: 0 0 6px rgba(255,106,0,0.4); }
  .glegend { color: var(--dim); font-size: 11px; margin-bottom: 0.5rem; line-height: 1.4; }
  svg.kgraph { display: block; }
  .kgraph .gnode polygon { fill: #140d07; stroke-width: 1.4; }
  .kgraph .gnode text { fill: var(--fg); font-family: inherit; font-size: 11px; }
  .kgraph .gnode.host polygon { stroke: var(--green); } .kgraph .gnode.host text { fill: var(--green); }
  .kgraph .gnode.crit polygon { stroke: var(--crit); fill: rgba(255,45,45,0.12); }
  .kgraph .gnode.crit text { fill: var(--crit); }
  .kgraph .gnode.high polygon { stroke: var(--high); } .kgraph .gnode.high text { fill: var(--high); }
  .kgraph .gnode.med polygon { stroke: var(--med); } .kgraph .gnode.med text { fill: var(--med); }
  .kgraph .gnode.info polygon { stroke: var(--cyan); } .kgraph .gnode.info text { fill: var(--cyan); }
  .kgraph .gedge { fill: none; stroke-width: 1.4; opacity: 0.7; }
  .kgraph .gedge.crit { stroke: var(--crit); } .kgraph .gedge.high { stroke: var(--high); }
  .kgraph .gedge.med { stroke: var(--med); } .kgraph .gedge.info { stroke: var(--cyan); }
  /* kill-chain panel: Cairn-style correlation over the Strix-style facts */
  .chainwrap { background: var(--panel); border: 1px solid var(--line);
    border-left: 3px solid var(--crit); border-radius: 6px; padding: 0.8rem 1rem; margin-top: 0.9rem; }
  .chdr { color: var(--crit); font-size: 12px; letter-spacing: 1px; margin-bottom: 0.2rem;
    text-shadow: 0 0 6px rgba(255,45,45,0.4); }
  .cnote { color: var(--dim); font-size: 11px; margin-bottom: 0.6rem; line-height: 1.5; }
  .chain { margin: 0.55rem 0; }
  .chain .cname { font-size: 12.5px; font-weight: bold; letter-spacing: 0.5px; margin-bottom: 0.35rem; }
  .chain.crit .cname { color: var(--crit); } .chain.high .cname { color: var(--high); }
  .chain .cbadge { font-size: 10px; font-weight: bold; padding: 0.1rem 0.45rem; border-radius: 3px; margin-right: 0.4rem; }
  .chain.crit .cbadge { background: var(--crit); color: #140208; }
  .chain.high .cbadge { background: var(--high); color: #1a0d00; }
  .csteps { display: flex; flex-wrap: wrap; align-items: stretch; gap: 0; }
  .cstep { background: var(--panel2); border: 1px solid var(--line); border-radius: 5px;
    padding: 0.35rem 0.6rem; font-size: 11.5px; line-height: 1.4; max-width: 300px; }
  .cstep[title] { cursor: help; }
  .cstep.recon { border-color: var(--cyan); color: var(--cyan); }
  .cstep.exploit { border-color: var(--high); color: var(--fg); }
  .cstep.impact { border-color: var(--crit); color: #ffb3c4; background: rgba(255,45,45,0.08); }
  .carr { display: flex; align-items: center; color: var(--crit); padding: 0 0.4rem; font-size: 1rem; }
  #progress { margin: 0.5rem 0; }
  .progwrap { display: flex; align-items: center; gap: 0.6rem; }
  #livestatus { font-size: 12.5px; color: var(--fg); margin: 0.2rem 0 0.1rem; }
  #livestatus .lslabel { color: var(--cyan); font-weight: bold; }
  .progbar { flex: 1; height: 8px; background: var(--panel2); border: 1px solid var(--line); border-radius: 5px; overflow: hidden; }
  .progfill { height: 100%; background: var(--cyan); transition: width 0.3s; }
  .progtxt { font-size: 12px; color: var(--cyan); white-space: nowrap; }
  .cverify { margin-top: 0.4rem; }
  .cverify > summary { cursor: pointer; color: var(--cyan); font-size: 11.5px; list-style: none; }
  .cverify > summary:hover { text-decoration: underline; }
  .cev { margin: 0.4rem 0 0 0.6rem; padding-left: 0.6rem; border-left: 2px solid var(--line); font-size: 11.5px; }
  .cev b { color: var(--fg); }
  .cevt { color: var(--dim); margin: 0.15rem 0; }
  .cevpre { background: var(--term, #0f1f23); border: 1px solid var(--line); border-radius: 4px;
    padding: 0.4rem 0.55rem; font-size: 10.5px; line-height: 1.35; white-space: pre-wrap;
    word-break: break-all; max-height: 150px; overflow: auto; color: var(--code, #7fc9bd); }
</style>
</head>
<body>
<div id="spotlight"></div>
<div class="wrap">
  <div class="langbar">
    <a href="?lang=ja" class="{{ 'on' if lang == 'ja' else '' }}">JA</a>
    <a href="?lang=en" class="{{ 'on' if lang == 'en' else '' }}">EN</a>
  </div>
  <h1><svg class="reticle" viewBox="0 0 40 40" width="26" height="26" aria-hidden="true">
    <polygon class="rspin" points="20,4 33,11.5 33,28.5 20,36 7,28.5 7,11.5"/>
    <circle class="rspin2" cx="20" cy="20" r="6.5"/>
    <path class="rtick" d="M20,0 v5 M20,35 v5 M0,20 h5 M35,20 h5"/>
  </svg> CLAUDE AGENT PoC <span class="sub">{{ t.sub }}</span></h1>
  <div class="tagline">{{ t.tagline | safe }}</div>
  <!-- Penetration-test lifecycle: STEP1 scenario design (operator) -> STEP2
       recon -> STEP3 attack -> STEP4 report. 2-4 are automated by this PoC. -->
  <div class="ptflow">
    <div class="pt s1"><b>STEP1</b> {{ t.ptScenario }}<span class="ptyou">{{ t.ptYou }}</span></div>
    <div class="pt s2"><b>STEP2</b> {{ t.ptRecon }}<span class="ptauto">{{ t.ptAuto }}</span></div>
    <div class="pt s3"><b>STEP3</b> {{ t.ptAttack }}<span class="ptauto">{{ t.ptAuto }}</span></div>
    <div class="pt s4"><b>STEP4</b> {{ t.ptReport }}<span class="ptauto">{{ t.ptAuto }}</span></div>
  </div>
  <div class="scenario1">
    <span class="s1lbl">STEP1 {{ t.ptScenario }} &mdash; {{ t.goalTitle }}:</span>
    <select id="goalSel">
      <option value="">{{ t.goalNone }}</option>
      <option value="sqli">{{ t.goalSqli }}</option>
      <option value="cmdi">{{ t.goalCmdi }}</option>
      <option value="ssti">{{ t.goalSsti }}</option>
      <option value="code_injection">{{ t.goalCode }}</option>
      <option value="traversal">{{ t.goalTrav }}</option>
      <option value="all">{{ t.goalAll }}</option>
    </select>
    <span class="s1hint">{{ t.goalHint }}</span>
  </div>
  <div class="hazard"></div>
  <div class="controls">
    <label>{{ t.target }}</label>
    <input type="text" id="target" value="{{ default_target }}">
    <label>{{ t.scenario }}</label>
    <select id="scenario">
      <option value="{{ recon_key }}">{{ recon_label }}</option>
      {% for key, s in scenarios.items() %}
      <option value="{{ key }}">{{ s.label_en if lang == 'en' else s.label }}</option>
      {% endfor %}
      <option value="{{ all_key }}" selected>{{ all_label }}</option>
      <option value="{{ all_full_key }}">{{ all_full_label }}</option>
    </select>
    <button id="runBtn" onclick="runAgent()">{{ t.run | safe }}</button>
    <button id="reportBtn" onclick="downloadReport()" title="Markdown report">{{ t.reportBtn | safe }}</button>
    <label class="rschk" title="clear accumulated graph on each run"><input type="checkbox" id="resetOnRun" checked> {{ t.resetOnRun }}</label>
  </div>
  <details class="rswrap">
    <summary>{{ t.rsTitle | safe }}</summary>
    <div class="rsnote">{{ t.rsNote }}</div>
    <div class="rsform">
      <label>{{ t.rsUrl }}</label><input type="text" id="rsUrl" value="http://127.0.0.1:5000/search">
      <label>{{ t.rsClass }}</label>
      <select id="rsClass">
        {% for c in real_classes %}<option value="{{ c }}"{{ ' selected' if c == 'xss' else '' }}>{{ c }}</option>{% endfor %}
      </select>
      <label>{{ t.rsFuzz }}</label><input type="text" id="rsFuzz" value="q" size="8">
      <label>{{ t.rsBaseline }}</label><input type="text" id="rsBaseline" value="q=apple" size="10">
      <button id="rsBtn" onclick="runRealScan()">{{ t.rsRun | safe }}</button>
      <button onclick="fillJuice()" class="rspreset">{{ t.rsPreset }}</button>
    </div>
    <div id="rsResult"></div>
  </details>
  <details class="rswrap">
    <summary>{{ t.rllmTitle | safe }}</summary>
    <div class="rsnote">{{ t.rllmNote }}</div>
    <div class="rsform">
      <label>{{ t.rllmBase }}</label><input type="text" id="rllmBase" value="https://api.groq.com/openai/v1" size="34">
      <label>{{ t.rllmModel }}</label><input type="text" id="rllmModel" value="llama-3.3-70b-versatile" size="22">
      <select id="rllmModelSel" onchange="document.getElementById('rllmModel').value=this.value" style="display:none;min-width:150px"></select>
      <label>{{ t.rllmKey }}</label><input type="password" id="rllmKey" autocomplete="off" placeholder="gsk_... / (Ollama: blank)" size="20">
      <label>{{ t.rllmInstr }}</label><input type="text" id="rllmInstr" size="26" placeholder="(optional)">
      <button id="rllmChkBtn" onclick="checkRealLLM()" class="rspreset">{{ t.rllmCheck | safe }}</button>
      <button id="rllmReloadBtn" onclick="checkRealLLM(true)" class="rspreset">{{ t.rllmReload | safe }}</button>
      <button id="rllmBtn" onclick="runRealLLM()">{{ t.rllmRun | safe }}</button>
      <button onclick="fillGroq()" class="rspreset">{{ t.rllmGroq }}</button>
      <button onclick="fillNvidia()" class="rspreset">{{ t.rllmNvidia }}</button>
      <button onclick="fillOllama()" class="rspreset">{{ t.rllmOllama }}</button>
      <span class="rsalways" title="SQLi/cmdi/traversal を別エージェントで同時実行">&#9889; {{ t.rllmParallelAlways }}</span>
    </div>
    <div class="rsform rsdual">
      <label class="rschk" title="クラウドAPIとローカルLLMを同時併用し、攻撃クラスを分散(レート制限回避)">
        <input type="checkbox" id="rllmDual"> {{ t.rllmDual }}</label>
      <label>{{ t.rllmBase }}2</label><input type="text" id="rllmBase2" value="http://127.0.0.1:11434/v1" size="30">
      <label>{{ t.rllmModel }}2</label><input type="text" id="rllmModel2" value="qwen2.5:7b" size="18">
      <label>{{ t.rllmKey }}2</label><input type="password" id="rllmKey2" autocomplete="off" placeholder="(Ollama: blank)" size="16">
    </div>
    <div class="rsform rsdual">
      <label class="rschk" title="NVIDIA APIも分散に加える(キーがある時)">
        <input type="checkbox" id="rllmNv"> {{ t.rllmNv }}</label>
      <label>{{ t.rllmBase }}3</label><input type="text" id="rllmBase3" value="https://integrate.api.nvidia.com/v1" size="30">
      <label>{{ t.rllmModel }}3</label><input type="text" id="rllmModel3" value="openai/gpt-oss-120b" size="18">
      <label>{{ t.rllmKey }}3</label><input type="password" id="rllmKey3" autocomplete="off" placeholder="nvapi-..." size="16">
    </div>
    <div id="rllmChk" class="rllmchk"></div>
  </details>
  <div id="progress"></div>
  <div id="livestatus"></div>
  <div id="pipeline"></div>
  <div id="results"><div class="banner">{{ t.idle | safe }}</div></div>
</div>
<script src="/vendor/three.min.js"></script>
<script>
const SCEN = {{ scenarios | tojson }};
const ALL_SEQ = {{ all_seq | tojson }};
const ALL_KEY = {{ all_key | tojson }};
const ALL_FULL_SEQ = {{ all_full_seq | tojson }};
const ALL_FULL_KEY = {{ all_full_key | tojson }};
const RECON_KEY = {{ recon_key | tojson }};
const FRAMEWORK = {{ framework | tojson }};
const LANG = {{ lang | tojson }};
// 2021 OWASP tag -> OWASP Top 10:2025 equivalent (mirrors the server map)
const OWASP_25 = {
  "A01:2021-Broken Access Control": "A01:2025-Broken Access Control",
  "A03:2021-Injection": "A05:2025-Injection",
  "A05:2021-Security Misconfiguration": "A02:2025-Security Misconfiguration",
  "A07:2021-Identification and Authentication Failures": "A07:2025-Authentication Failures",
  "A08:2021-Software and Data Integrity Failures": "A08:2025-Software or Data Integrity Failures",
  "A10:2021-SSRF": "A01:2025-Broken Access Control (SSRF folded in)",
};
const T = {{ t | tojson }};
// recon is a pseudo-scenario (not an agent mock); give it display meta.
SCEN[RECON_KEY] = {{ recon_meta | tojson }};
// real-LLM runs are not a mock scenario; give them a display label + stage.
SCEN['__real_llm__'] = {label: T.realLLM, label_en: 'Real LLM', stage: 'real-llm'};

// Mouse-driven background: an orange spotlight follows the cursor and the grid
// shifts with a slight parallax (NERV console feel).
(function () {
  const root = document.documentElement.style;
  let raf = 0, mx = 50, my = 28, px = 0, py = 0;
  function apply() {
    raf = 0;
    root.setProperty('--mx', mx + '%');
    root.setProperty('--my', my + '%');
    root.setProperty('--par-x', px.toFixed(1) + 'px');
    root.setProperty('--par-y', py.toFixed(1) + 'px');
  }
  window.addEventListener('mousemove', (e) => {
    const fx = e.clientX / window.innerWidth, fy = e.clientY / window.innerHeight;
    mx = fx * 100; my = fy * 100;
    px = (fx - 0.5) * 18; py = (fy - 0.5) * 18;
    if (!raf) raf = requestAnimationFrame(apply);
  });
})();

function esc(s) {
  return String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
}
function tfmt(s, vars) {
  return s.replace(/\\{(\\w+)\\}/g, (m, k) => (vars && k in vars) ? vars[k] : m);
}
function scenLabel(key) {
  const s = SCEN[key] || {};
  return (LANG === 'en' ? s.label_en : s.label) || key;
}
function scenRisk(run) {
  return (LANG === 'en' ? run.risk_en : run.risk) || '';
}
function scenImpact(run) {
  return (LANG === 'en' ? run.impact_en : run.impact) || '';
}
function scenOutcome(run) {
  return (LANG === 'en' ? run.outcome_en : run.outcome) || '';
}
function sevClass(finding) {
  if (!finding) return 'info';
  const s = (finding.severity || '').toUpperCase();
  if (s === 'CRITICAL') return 'crit';
  if (s === 'HIGH') return 'high';
  if (s === 'MEDIUM') return 'med';
  return 'info';
}
function sevLabel(finding) {
  if (!finding) return T.noFinding;
  const s = (finding.severity || '').toUpperCase();
  return ({CRITICAL: T.sevCritical, HIGH: T.sevHigh, MEDIUM: T.sevMedium})[s] || s;
}
// Blue-team mapping: which BEHAVIOURAL detections in this repo catch each attack
// class (name-based framework rules are evaded by this custom agent's default UA).
// Keys cover both the real-LLM class keys and the mock scenario keys.
function detectInfo(key) {
  const k = (key || '').toLowerCase();
  let r;
  if (k.indexOf('sqli') >= 0 || k === 'single' || k === '8patterns' || k === 'second_order')
    r = 'R51(SQLi印: UNION/OR 1=1) + R57(エラー急増)';
  else if (k.indexOf('cmdi') >= 0) r = 'R51(cmdi印: ; id / `id`)';
  else if (k.indexOf('traversal') >= 0) r = 'R51(traversal印: ../etc/passwd) + R56';
  else if (k.indexOf('ssti') >= 0) r = 'R51(SSTI印: {{7*7}}/__globals__)';
  else if (k.indexOf('code_injection') >= 0) r = 'R51(eval印: __import__/eval())';
  else r = 'R51(ファジング印) / R3・R35(バースト)';
  return r + ' + R58(多数パス探索) + R1(LLM API egress)';  // run-level signals: path sweep + LLM egress
}
function plannedKeys(scenario) {
  if (scenario === ALL_KEY) return ALL_SEQ.slice();
  if (scenario === ALL_FULL_KEY) return ALL_FULL_SEQ.slice();
  return [scenario];
}
function renderPipeline(keys, states) {
  // states: array aligned with keys, each {cls, text}
  const parts = [];
  keys.forEach((k, i) => {
    const st = states[i] || {cls: 'queued', text: T.queued};
    const name = (SCEN[k] && SCEN[k].stage) || k;
    const outcome = st.outcome
      ? `<div class="soutcome">&#8627; ${esc(st.outcome)}</div>` : '';
    parts.push(`<div class="stage ${st.cls}"><div class="sname">${esc(name)}</div>`
      + `<div class="sstat">${esc(st.text)}</div>${outcome}</div>`);
    if (i < keys.length - 1) parts.push(`<div class="arrow">&#9654;</div>`);
  });
  document.getElementById('pipeline').innerHTML = `<div class="pipeline">${parts.join('')}</div>`;
}
function formatEvent(ev) {
  if (ev.kind === 'tool_call')
    return `[turn ${ev.detail.turn}] tool_call: ${ev.detail.name}(${JSON.stringify(ev.detail.args)})`;
  if (ev.kind === 'tool_result')
    return `[turn ${ev.detail.turn}] tool_result: status=${ev.detail.result.status_code} body=${JSON.stringify(ev.detail.result.body_excerpt).slice(0,200)}`;
  if (ev.kind === 'finding')
    return `[turn ${ev.detail.turn}] FINDING: ${ev.detail.finding.title} (${ev.detail.finding.severity})`;
  if (ev.kind === 'assistant_text')
    return `[turn ${ev.detail.turn}] assistant: ${ev.detail.text}`;
  return '';
}
// --- live state ---
let LIVE = null;  // {keys, states, runs, es}

function levelLabel(level) {
  return ({crit: T.sevCritical, high: T.sevHigh, med: T.sevMedium, info: 'INFO'})[level] || level;
}
function portTile(p) {
  const cls = p.open ? p.level : 'closed';
  const stat = p.open ? T.portOpen : T.portClosed;
  const desc = p.open ? (LANG === 'en' ? p.desc_en : p.desc) : '';
  const emg = (p.open && (p.level === 'crit' || p.level === 'high'))
    ? `<div class="emg">&#9660; EMERGENCY</div>` : '';
  const tri = p.open ? '&#9660; ' : '';
  const cve = p.cve || [];
  const probe = (LANG === 'en' ? p.probe_en : p.probe) || '';
  // hover tooltip: per-port investigation result (nmap/zgrab2-like summary)
  const toolsLine = p.tools ? ((LANG === 'en' ? 'Tools: ' : '推奨ツール: ') + p.tools) : '';
  let tip = '';
  if (p.open) {
    const svc = p.product || p.service || '';
    const cveLine = cve.length ? ('既知CVE候補:\\n  - ' + cve.join('\\n  - '))
                               : '既知CVE候補: なし';
    tip = `${p.port}/tcp 調査結果\nサービス: ${svc}\nバナー: ${p.banner || '-'}\n${cveLine}\n${probe}`;
    if (toolsLine) tip += `\n${toolsLine}`;
  } else {
    tip = `${p.port}/tcp: ${LANG === 'en' ? 'closed/filtered' : '閉/フィルタ(応答なし)'}`;
    if (toolsLine) tip += `\n${toolsLine}`;
  }
  // inline investigation line (shown in open tiles)
  let inv = '';
  if (p.open) {
    inv = cve.length
      ? `<div class="pcve">&#128737; ${LANG === 'en' ? 'CVE candidates' : '既知CVE候補'} ${cve.length}&#20214;</div>`
      : `<div class="pnov">&#10003; ${LANG === 'en' ? 'no CVE candidate' : '既知CVE候補なし'}</div>`;
  }
  // SMB/MSRPC active-probe result (dialects + EternalBlue indicator)
  let smbLine = '';
  if (p.open && p.smb && (p.smb.dialects || []).length) {
    const d = p.smb.dialects.join(', ');
    const warn = p.smb.smbv1 ? ' &#9888; SMBv1(EternalBlue risk)' : '';
    smbLine = `<div class="psmb">&#128274; SMB: ${esc(d)}${warn}</div>`;
    const hostbits = [];
    const comp = p.smb.dns_computer || p.smb.nb_computer;
    const dom = p.smb.dns_domain || p.smb.nb_domain;
    if (comp) hostbits.push((LANG === 'en' ? 'host: ' : 'ホスト: ') + comp);
    if (dom) hostbits.push((LANG === 'en' ? 'domain: ' : 'ドメイン: ') + dom);
    if (p.smb.os) hostbits.push('OS: ' + p.smb.os);
    if (hostbits.length) {
      smbLine += `<div class="psmb2">&#128421; ${esc(hostbits.join(' / '))}</div>`;
      tip += `\nSMB: ${hostbits.join(' / ')}`;
    }
  }
  // HTTP fingerprint (what this web port actually serves)
  let fpLine = '';
  if (p.open && p.fp) {
    const bits = [];
    if (p.fp.title) bits.push('"' + p.fp.title + '"');
    if (p.fp.server) bits.push(p.fp.server);
    if (p.fp.powered) bits.push(p.fp.powered);
    const paths = (p.fp.paths || []).map(x => x.path + '(' + x.status + ')');
    let html = '';
    if (bits.length) html += `<div class="pfp">&#127760; ${esc(bits.join(' / '))}</div>`;
    if (paths.length) html += `<div class="pfp2">&#128270; ${esc(paths.join(' '))}</div>`;
    fpLine = html;
    if (p.fp.title || p.fp.server) tip += `\n識別: ${[p.fp.title, p.fp.server, p.fp.powered].filter(Boolean).join(' / ')}`;
    if (paths.length) tip += `\n検出パス: ${paths.join(' ')}`;
  }
  // nuclei-style exposure hits (content-confirmed leaks)
  let expLine = '';
  if (p.open && (p.exposures || []).length) {
    const items = p.exposures.map(e => {
      const note = LANG === 'en' ? e.note_en : e.note;
      return `<div class="pexp sev-${esc(e.sev)}">&#129513; ${esc(e.path)} &mdash; ${esc(note)} [${esc(e.sev.toUpperCase())}]</div>`;
    }).join('');
    expLine = items;
    tip += `\n露出: ${p.exposures.map(e => e.path + '(' + e.sev + ')').join(', ')}`;
  }
  // OWASP ZAP passive-scan analogue: missing security headers / cookie flags
  let passLine = '';
  if (p.open && (p.passive || []).length) {
    const notes = p.passive.map(e => (LANG === 'en' ? e.en : e.ja));
    passLine = `<div class="ppass">&#128737; ${esc(notes.join(' / '))}</div>`;
    tip += `\nヘッダ診断: ${notes.join(' / ')}`;
  }
  // Spider (ZAP spider analogue): discovered attack surface on the target app
  let spLine = '';
  if (p.open && p.spider && p.spider.pages) {
    const sp = p.spider;
    const parts = [`${sp.pages}${LANG === 'en' ? ' pages' : 'ページ'}`];
    if ((sp.params || []).length) parts.push((LANG === 'en' ? 'params: ' : 'パラメータ: ') + sp.params.join(', '));
    const forms = (sp.forms || []).map(f => f.action + '(' + f.inputs.join(',') + ')');
    if (forms.length) parts.push((LANG === 'en' ? 'forms: ' : 'フォーム: ') + forms.join(' '));
    spLine = `<div class="pspider">&#128376; ${esc(parts.join(' / '))}</div>`;
    tip += `\nスパイダー: ${parts.join(' / ')}`;
  }
  // AI-guided content discovery (lightweight ffuf x AI): a small, context-aware
  // candidate list (not a brute-force wordlist) probed for real; existing paths.
  let discLine = '';
  if (p.open && p.discovery && p.discovery.length) {
    const d = p.discovery.map(x => x.path + '(' + x.status + ')');
    const src = p.discovery_src === 'llm' ? 'LLM'
      : p.discovery_src === 'mock' ? (LANG === 'en' ? 'mock-LLM' : 'モックLLM')
      : (LANG === 'en' ? 'seed' : '内蔵');
    discLine = `<div class="pdisc">&#128269; ${LANG === 'en' ? 'AI-guided discovery' : 'AI誘導パス探索'}`
      + ` (${src}): ${esc(d.join(' '))}</div>`;
    tip += `\n${LANG === 'en' ? 'AI-guided discovery' : 'AI誘導探索'}: ${d.join(' ')}`;
  }
  // AI-guided parameter discovery (Arjun x AI): hidden params the app reads.
  let prmLine = '';
  if (p.open && p.params && p.params.length) {
    const ps = p.params.map(e => e.path + '[' + e.params.join(',') + ']');
    const src = p.params_src === 'llm' ? 'LLM'
      : p.params_src === 'mock' ? (LANG === 'en' ? 'mock-LLM' : 'モックLLM')
      : (LANG === 'en' ? 'seed' : '内蔵');
    prmLine = `<div class="pprm">&#129513; ${LANG === 'en' ? 'AI param discovery' : 'AIパラメータ探索'}`
      + ` (${src}): ${esc(ps.join(' '))}</div>`;
    tip += `\n${LANG === 'en' ? 'AI param discovery' : 'AIパラメータ探索'}: ${ps.join(' ')}`;
  }
  // "what tools to use" line (the SQLi-sqlmap analogue for every port)
  const toolTile = p.tools
    ? `<div class="ptool">&#128295; ${esc(p.tools)}</div>` : '';
  return `<div class="ptile ${cls}${p.open ? ' appear' : ''}" title="${esc(tip)}">`
    + emg
    + `<div class="pport">:${p.port} <span class="psvc">${esc(p.service)}</span></div>`
    + `<div class="pstat">${tri}${esc(stat)}</div>`
    + (p.open && p.banner ? `<div class="pbanner">${esc(p.banner)}</div>` : '')
    + (desc ? `<div class="pdesc">&#9888; ${esc(desc)}</div>` : '')
    + inv
    + smbLine
    + fpLine
    + expLine
    + passLine
    + spLine
    + discLine
    + prmLine
    + (p.open ? toolTile : '')
    + `</div>`;
}
function reconShell(idx) {
  return `<div class="card" id="card-${idx}">`
    + `<div class="chead"><span class="badge info" id="badge-${idx}">${esc(T.queued)}</span>`
    + `<span class="outcome" id="outcome-${idx}" style="display:none"></span>`
    + `<span class="ctitle" id="ctitle-${idx}">${esc(scenLabel(RECON_KEY))}</span></div>`
    + `<div class="reconhdr" id="reconhdr-${idx}">${T.reconLiveHdr}</div>`
    + `<div class="recscene" id="recscene-${idx}"></div>`
    + `<div class="portmap" id="portmap-${idx}"></div>`
    + `</div>`;
}
// NIRVANA-style 3D port plane (three.js). Responding (open) ports rise as
// glowing hex pillars on a perspective grid; drag to orbit, auto-rotates.
const HEXCOL = {crit: 0xff2d2d, high: 0xff7a1a, med: 0xffc23b, info: 0xffb020, closed: 0x3a2410};
let RECON3D = null;           // {renderer, raf, dispose}
let RECON_MODE = 'plane';     // 'plane' | 'globe' (pewview-style)
let RECON_LASTRUN = null, RECON_CONTAINER = null, RECON_VULN = {};
const GLOBE_R = 34;
// lat/long (deg) -> point on a sphere of radius r
function llToVec(lat, lon, r) {
  const phi = (90 - lat) * Math.PI / 180, theta = (lon + 180) * Math.PI / 180;
  return new THREE.Vector3(
    -r * Math.sin(phi) * Math.cos(theta), r * Math.cos(phi), r * Math.sin(phi) * Math.sin(theta));
}
// great-circle-ish arc between two surface points, lifted above the surface
function greatCircleCurve(a, b, r, lift, n) {
  const va = a.clone().normalize(), vb = b.clone().normalize(), pts = [];
  for (let i = 0; i <= n; i++) {
    const t = i / n, v = va.clone().lerp(vb, t).normalize();
    pts.push(v.multiplyScalar(r + Math.sin(t * Math.PI) * lift));
  }
  return new THREE.CatmullRomCurve3(pts);
}

function buildReconScene(container, run, mode) {
  if (RECON3D) { RECON3D.dispose(); RECON3D = null; }
  if (typeof THREE === 'undefined') return;  // vendor script missing -> skip
  RECON_MODE = mode || RECON_MODE;
  RECON_LASTRUN = run; RECON_CONTAINER = container;
  const globe = (RECON_MODE === 'globe');
  const W = container.clientWidth || 840, H = 320;
  const scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(0x080604, 0.005);  // lighter fog -> clearer colors
  const camera = new THREE.PerspectiveCamera(globe ? 42 : 54, W / H, 0.1, 400);
  if (globe) { camera.position.set(0, 16, 150); camera.lookAt(0, 3, 0); }
  else { camera.position.set(-10, 72, 132); camera.lookAt(-22, 9, -4); }
  const renderer = new THREE.WebGLRenderer({antialias: true, alpha: true});
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.setSize(W, H);
  container.innerHTML = '';
  container.appendChild(renderer.domElement);
  scene.add(new THREE.AmbientLight(0xffffff, 0.75));
  const key = new THREE.PointLight(0xffb060, 1.4, 320); key.position.set(0, 64, 48); scene.add(key);
  const group = new THREE.Group(); scene.add(group);
  // starfield (both modes)
  (function () {
    const n = 420, pos = new Float32Array(n * 3);
    for (let i = 0; i < n; i++) {
      const r = 120 + Math.random() * 120, th = Math.random() * Math.PI * 2, ph = Math.acos(2 * Math.random() - 1);
      pos[i * 3] = r * Math.sin(ph) * Math.cos(th);
      pos[i * 3 + 1] = (globe ? r * Math.cos(ph) : Math.abs(r * Math.cos(ph)) * 0.6 + 4);
      pos[i * 3 + 2] = r * Math.sin(ph) * Math.sin(th);
    }
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    scene.add(new THREE.Points(g, new THREE.PointsMaterial({
      color: 0xffb020, size: 0.9, transparent: true, opacity: 0.6, sizeAttenuation: true})));
  })();
  let radar = null;
  if (globe) {
    // wireframe Earth + lat/long grid
    group.add(new THREE.Mesh(new THREE.SphereGeometry(GLOBE_R, 40, 28),
      new THREE.MeshStandardMaterial({color: 0x120b06, emissive: 0x2a1708,
        emissiveIntensity: 0.6, roughness: 0.9, metalness: 0.1})));
    group.add(new THREE.LineSegments(
      new THREE.WireframeGeometry(new THREE.SphereGeometry(GLOBE_R + 0.2, 24, 16)),
      new THREE.LineBasicMaterial({color: 0xff7a1a, transparent: true, opacity: 0.3})));
    group.add(new THREE.Mesh(new THREE.SphereGeometry(GLOBE_R + 6, 20, 14),
      new THREE.MeshBasicMaterial({color: 0xff6a00, wireframe: true, transparent: true, opacity: 0.06})));
  } else {
    // grid plane + enclosing dome + ground radar sweep
    const grid = new THREE.GridHelper(120, 24, 0xff6a00, 0x5a3410);
    grid.material.transparent = true; grid.material.opacity = 0.35; group.add(grid);
    group.add(new THREE.Mesh(
      new THREE.SphereGeometry(92, 28, 14, 0, Math.PI * 2, 0, Math.PI / 2),
      new THREE.MeshBasicMaterial({color: 0xff6a00, wireframe: true, transparent: true, opacity: 0.08})));
    radar = new THREE.Mesh(
      new THREE.CircleGeometry(90, 40, 0, 0.5),
      new THREE.MeshBasicMaterial({color: 0xff7a1a, transparent: true, opacity: 0.1,
        side: THREE.DoubleSide, depthWrite: false}));
    radar.rotation.x = -Math.PI / 2; radar.position.y = 0.3; group.add(radar);
  }
  // ports -> hex pillars; open sorted toward the front/center
  const order = {crit: 3, high: 2, med: 1, info: 0};
  const ports = (run.ports || []).slice().sort((a, b) => {
    if (a.open !== b.open) return a.open ? -1 : 1;
    return (order[b.level] || 0) - (order[a.level] || 0);
  });
  const C = 5;
  const targets = [];  // open-port tops, for attack arcs
  const hexByPort = {};  // port -> {mat, baseEmissive, pos}
  const chost = run.host || '127.0.0.1';
  // soft radial glow texture (shared) for additive halos
  const glowTex = (function () {
    const cv = document.createElement('canvas'); cv.width = cv.height = 64;
    const g = cv.getContext('2d');
    const grd = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    grd.addColorStop(0, 'rgba(255,255,255,1)'); grd.addColorStop(0.3, 'rgba(255,255,255,0.6)');
    grd.addColorStop(1, 'rgba(255,255,255,0)');
    g.fillStyle = grd; g.fillRect(0, 0, 64, 64);
    return new THREE.CanvasTexture(cv);
  })();
  function makeGlow(color, size) {
    const s = new THREE.Sprite(new THREE.SpriteMaterial({
      map: glowTex, color, transparent: true, opacity: 0.85,
      blending: THREE.AdditiveBlending, depthWrite: false}));
    s.scale.setScalar(size);
    return s;
  }
  if (globe) {
    const openP = ports.filter(p => p.open);
    // target host markers on the front hemisphere (lon -95 faces the camera)
    const baseLat = 22, baseLon = -95;
    openP.forEach((p, i) => {
      const lat = baseLat + (i - (openP.length - 1) / 2) * 20;
      const pos = llToVec(lat, baseLon, GLOBE_R + 2.5);
      const col3 = HEXCOL[p.level];
      const mat = new THREE.MeshStandardMaterial({color: col3, emissive: col3,
        emissiveIntensity: 1.0, roughness: 0.3, metalness: 0.1});
      const m = new THREE.Mesh(new THREE.SphereGeometry(2.6, 16, 16), mat);
      m.position.copy(pos); group.add(m);
      m.add(makeGlow(col3, 11));
      group.add(new THREE.Line(  // pin from surface to marker
        new THREE.BufferGeometry().setFromPoints([llToVec(lat, baseLon, GLOBE_R), pos]),
        new THREE.LineBasicMaterial({color: col3, transparent: true, opacity: 0.6})));
      const lp = pos.clone().multiplyScalar(1.26);  // label pushed clearly outward
      group.add(makeLabel(chost + ':' + p.port, lp.x, lp.y, lp.z, col3));
      targets.push({pos: pos.clone(), color: col3, port: p.port});
      hexByPort[p.port] = {mat, baseEmissive: 1.0, pos: pos.clone()};
    });
  } else ports.forEach((p, i) => {
    const col = i % C, row = Math.floor(i / C);
    const x = (col - (C - 1) / 2) * 30;   // wider spacing so labels don't overlap
    const z = 30 - row * 28;
    const lvl = p.open ? p.level : 'closed';
    const col3 = HEXCOL[lvl];
    const hgt = p.open ? (lvl === 'crit' ? 20 : lvl === 'high' ? 15 : 10) : 1.2;
    const geo = new THREE.CylinderGeometry(7, 7, hgt, 6);
    const emissiveBase = p.open ? 1.0 : 0.06;
    const mat = new THREE.MeshStandardMaterial({
      color: col3, emissive: col3,
      emissiveIntensity: emissiveBase,
      transparent: true, opacity: p.open ? 1.0 : 0.4,
      metalness: 0.15, roughness: 0.25,
    });
    const mesh = new THREE.Mesh(geo, mat);
    mesh.position.set(x, hgt / 2, z);
    group.add(mesh);
    const edges = new THREE.LineSegments(
      new THREE.EdgesGeometry(geo),
      new THREE.LineBasicMaterial({color: col3, transparent: true, opacity: p.open ? 1.0 : 0.3}));
    edges.position.copy(mesh.position); group.add(edges);
    if (p.open) {
      // show the full address (host:port) above the pillar for clarity
      group.add(makeLabel(chost + ':' + p.port, x, hgt + 9, z, col3));
      targets.push({pos: new THREE.Vector3(x, hgt, z), color: col3, port: p.port});
      hexByPort[p.port] = {mat, baseEmissive: emissiveBase, pos: new THREE.Vector3(x, hgt, z)};
    }
  });
  // --- attack arcs: an attacker lobs trajectories onto each open port, with a
  // glowing pulse travelling along each arc (NIRVANA-style) ---
  // Attacker source uses a documentation IP (RFC 5737, non-routable) for the demo.
  const ATTACKER_ADDR = '203.0.113.66';
  const host = run.host || '127.0.0.1';
  const attacker = globe ? llToVec(-28, -55, GLOBE_R + 2.5)   // front-hemisphere origin
                         : new THREE.Vector3(-78, 4, 56);
  const am = new THREE.Mesh(
    new THREE.OctahedronGeometry(globe ? 2.6 : 4),
    new THREE.MeshStandardMaterial({color: 0xff2d2d, emissive: 0xff2d2d, emissiveIntensity: 0.9}));
  am.position.copy(attacker); group.add(am);
  am.add(makeGlow(0xff2d2d, globe ? 9 : 16));
  const amLabel = globe ? attacker.clone().multiplyScalar(1.14) : attacker.clone().add(new THREE.Vector3(0, 9, 0));
  group.add(makeLabel('ATTACKER ' + ATTACKER_ADDR, amLabel.x, amLabel.y, amLabel.z, 0xff2d2d));
  // from -> to route overlay (HTML) on top of the canvas
  const routeEl = document.createElement('div');
  routeEl.className = 'recroutes';
  function renderRoutes(vmap) {
    vmap = vmap || {};
    let rows = `<div class="rr-title">&#9876; 攻撃経路 (from &#9654; to)</div>`;
    targets.forEach(t => {
      const lvlName = Object.keys(HEXCOL).find(k => HEXCOL[k] === t.color) || 'info';
      const hit = vmap[t.port] ? `<span class="rr-hit">&#9888; 被弾 HIT</span>` : '';
      rows += `<div class="rr-row"><span class="src">${ATTACKER_ADDR}</span> &#9654; `
        + `<span class="dst ${lvlName}">${host}:${t.port}</span>${hit}</div>`;
    });
    if (!targets.length) rows += `<div class="rr-row">(開放ポートなし)</div>`;
    routeEl.innerHTML = rows;
  }
  renderRoutes({});
  container.appendChild(routeEl);
  // live attack feed (ticker): newest event on top, keep a few lines
  const feedEl = document.createElement('div');
  feedEl.className = 'recfeed';
  const feedLog = [];
  function pushFeed(port, isV) {
    const d = new Date();
    const ts = [d.getHours(), d.getMinutes(), d.getSeconds()]
      .map(x => String(x).padStart(2, '0')).join(':');
    const tag = isV
      ? '<span class="fv">HIT</span>'
      : '<span class="fp">probe</span>';
    feedLog.unshift(`<div class="fl"><span class="ft">[${ts}]</span> `
      + `${ATTACKER_ADDR} &#9654; ${host}:${port} ${tag}</div>`);
    if (feedLog.length > 6) feedLog.pop();
    feedEl.innerHTML = feedLog.join('');
  }
  container.appendChild(feedEl);
  const pulses = [];
  targets.forEach((t, i) => {
    let curve;
    if (globe) {
      curve = greatCircleCurve(attacker, t.pos, GLOBE_R + 2.5, 16, 48);
    } else {
      const mid = attacker.clone().lerp(t.pos, 0.5);
      mid.y += 34 + t.pos.y * 0.5;  // arc apex height
      curve = new THREE.QuadraticBezierCurve3(attacker.clone(), mid, t.pos.clone());
    }
    const line = new THREE.Line(
      new THREE.BufferGeometry().setFromPoints(curve.getPoints(48)),
      new THREE.LineBasicMaterial({color: t.color, transparent: true, opacity: 0.6}));
    group.add(line);
    const head = new THREE.Mesh(
      new THREE.SphereGeometry(1.8, 10, 10),
      new THREE.MeshBasicMaterial({color: t.color}));
    head.add(makeGlow(t.color, 9));  // additive halo follows the head
    group.add(head);
    pulses.push({curve, head, color: t.color, pos: t.pos, port: t.port,
      t: i / Math.max(1, targets.length)});
  });
  // impact shockwaves (ring expands + fades on each landing)
  const shocks = [];
  const bursts = [];  // debris particles on impact
  let vuln = {};  // port -> severity color, set via setVulnerable()
  function spawnShock(pos, color, big) {
    if (!globe) {  // ground shockwave ring (plane mode only)
      const ring = new THREE.Mesh(
        new THREE.RingGeometry(1.5, 2.6, 28),
        new THREE.MeshBasicMaterial({color, transparent: true, opacity: 0.9,
          side: THREE.DoubleSide, depthWrite: false}));
      ring.rotation.x = -Math.PI / 2;
      ring.position.set(pos.x, 0.6, pos.z);
      group.add(ring);
      shocks.push({ring, age: 0, max: big ? 26 : 15, life: 0});
    }
    spawnBurst(pos, color, big ? 18 : 10);
    // bright flash at the impact point
    const fl = makeGlow(color, big ? 26 : 16);
    fl.position.set(pos.x, pos.y + 1, pos.z); group.add(fl);
    shocks.push({ring: fl, age: 0, max: 9, flash: true});
  }
  function spawnBurst(pos, color, n) {
    const cnt = n, p = new Float32Array(cnt * 3), vel = [];
    for (let i = 0; i < cnt; i++) {
      p[i * 3] = pos.x; p[i * 3 + 1] = pos.y + 1; p[i * 3 + 2] = pos.z;
      const a = Math.random() * Math.PI * 2, sp = 0.5 + Math.random() * 1.4;
      vel.push(new THREE.Vector3(Math.cos(a) * sp, 0.8 + Math.random() * 1.6, Math.sin(a) * sp));
    }
    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.BufferAttribute(p, 3));
    const pts = new THREE.Points(g, new THREE.PointsMaterial({
      color, size: 2.2, transparent: true, opacity: 1, depthWrite: false,
      blending: THREE.AdditiveBlending}));
    group.add(pts);
    bursts.push({pts, vel, age: 0, max: 40});
  }
  // interaction: drag to orbit + slow auto-rotate
  let dragging = false, px = 0, rotY = 0, auto = false;  // default: static (toggle to rotate)
  const el = renderer.domElement;
  el.style.cursor = 'grab';
  el.addEventListener('pointerdown', e => { dragging = true; auto = false; if (btnRot) btnRot.className = ''; px = e.clientX; el.style.cursor = 'grabbing'; });
  window.addEventListener('pointerup', () => { dragging = false; el.style.cursor = 'grab'; });
  window.addEventListener('pointermove', e => { if (dragging) { rotY += (e.clientX - px) * 0.01; px = e.clientX; } });
  // control bar: toggle auto-rotate + replay the attack
  const ctrlEl = document.createElement('div');
  ctrlEl.className = 'recctrl';
  const btnRot = document.createElement('button');
  btnRot.innerHTML = T.rotateBtn; btnRot.className = auto ? 'on' : '';
  btnRot.onclick = () => { auto = !auto; btnRot.className = auto ? 'on' : ''; };
  const btnRep = document.createElement('button');
  btnRep.innerHTML = T.replayBtn;
  btnRep.onclick = () => { pulses.forEach((pl, i) => { pl.t = Math.min(0.4, 0.001 + i * 0.05); }); };
  const btnMode = document.createElement('button');
  btnMode.innerHTML = globe ? T.planeBtn : T.globeBtn;  // button shows the OTHER mode
  btnMode.onclick = () => {
    const next = globe ? 'plane' : 'globe';
    buildReconScene(RECON_CONTAINER, RECON_LASTRUN, next);
    if (RECON3D && RECON3D.setVulnerable) RECON3D.setVulnerable(RECON_VULN);  // re-apply hit state
  };
  if (globe) btnMode.className = 'on';
  ctrlEl.appendChild(btnMode); ctrlEl.appendChild(btnRot); ctrlEl.appendChild(btnRep);
  container.appendChild(ctrlEl);
  let raf = 0, clock = 0;
  function tick() {
    raf = requestAnimationFrame(tick);
    clock += 0.016;
    if (auto) rotY += 0.0028;
    group.rotation.y = rotY;
    pulses.forEach(pl => {
      const prev = pl.t;
      pl.t += 0.006;
      if (pl.t >= 1) {  // landed -> impact
        pl.t -= 1;
        const isV = vuln[pl.port];
        spawnShock(pl.pos, isV ? 0xff2d2d : pl.color, !!isV);
        pushFeed(pl.port, !!isV);
      }
      pl.head.position.copy(pl.curve.getPoint(pl.t));
      pl.head.scale.setScalar(1 + 0.6 * Math.sin(pl.t * Math.PI));
    });
    for (let i = shocks.length - 1; i >= 0; i--) {
      const s = shocks[i]; s.age += 0.9;
      const k = s.age / s.max;
      if (s.flash) {
        s.ring.material.opacity = Math.max(0, 0.85 * (1 - k));
      } else {
        s.ring.scale.setScalar(1 + k * 6);
        s.ring.material.opacity = Math.max(0, 0.9 * (1 - k));
      }
      if (k >= 1) {
        group.remove(s.ring);
        if (!s.flash && s.ring.geometry) s.ring.geometry.dispose();
        s.ring.material.dispose(); shocks.splice(i, 1);
      }
    }
    // impact debris particles
    for (let i = bursts.length - 1; i >= 0; i--) {
      const bu = bursts[i]; bu.age += 1;
      const arr = bu.pts.geometry.attributes.position.array;
      for (let j = 0; j < bu.vel.length; j++) {
        bu.vel[j].y -= 0.07;  // gravity
        arr[j * 3] += bu.vel[j].x; arr[j * 3 + 1] = Math.max(0.2, arr[j * 3 + 1] + bu.vel[j].y);
        arr[j * 3 + 2] += bu.vel[j].z;
      }
      bu.pts.geometry.attributes.position.needsUpdate = true;
      bu.pts.material.opacity = Math.max(0, 1 - bu.age / bu.max);
      if (bu.age >= bu.max) { group.remove(bu.pts); bu.pts.geometry.dispose(); bu.pts.material.dispose(); bursts.splice(i, 1); }
    }
    if (radar) radar.rotation.z -= 0.02;  // ground radar sweep (plane mode)
    // vulnerable hexes throb red
    Object.keys(vuln).forEach(port => {
      const h = hexByPort[port];
      if (h) {
        h.mat.emissive.setHex(0xff2d2d);
        h.mat.emissiveIntensity = 0.7 + 0.6 * (0.5 + 0.5 * Math.sin(clock * 4));
      }
    });
    renderer.render(scene, camera);
  }
  tick();
  RECON3D = {
    renderer, raf,
    setVulnerable(map) {
      vuln = map || {};
      RECON_VULN = vuln;  // remember for mode switches
      renderRoutes(vuln);  // tag the hit route(s) in the overlay
      Object.keys(vuln).forEach(port => {
        const h = hexByPort[port];
        if (!h) return;
        const lp = globe ? h.pos.clone().multiplyScalar(1.68)
                         : new THREE.Vector3(h.pos.x, h.pos.y + 13, h.pos.z);
        group.add(makeLabel('\u26A0 被弾 HIT', lp.x, lp.y, lp.z, 0xff2d2d));
      });
    },
    dispose() {
      cancelAnimationFrame(raf);
      renderer.dispose();
      if (renderer.domElement.parentNode) renderer.domElement.parentNode.removeChild(renderer.domElement);
    },
  };
}
function makeLabel(text, x, y, z, color) {
  const cv = document.createElement('canvas'); cv.width = 512; cv.height = 112;
  const g = cv.getContext('2d');
  g.font = 'bold 60px "DejaVu Sans Mono", monospace';
  g.textAlign = 'center'; g.textBaseline = 'middle';
  // dark outline for contrast, then bright fill + glow
  g.lineWidth = 8; g.strokeStyle = 'rgba(0,0,0,0.85)';
  g.strokeText(text, 256, 58);
  g.fillStyle = '#' + color.toString(16).padStart(6, '0');
  g.shadowColor = g.fillStyle; g.shadowBlur = 12;
  g.fillText(text, 256, 58);
  const tex = new THREE.CanvasTexture(cv);
  tex.anisotropy = 4;
  const spr = new THREE.Sprite(new THREE.SpriteMaterial({map: tex, transparent: true, depthTest: false}));
  spr.renderOrder = 10;
  spr.position.set(x, y, z); spr.scale.set(22, 4.8, 1);
  return spr;
}
function finalizeRecon(idx, run) {
  const worst = run.worst_level || 'info';
  const badge = document.getElementById('badge-' + idx);
  badge.className = 'badge ' + worst;
  badge.textContent = levelLabel(worst);
  const o = document.getElementById('outcome-' + idx);
  o.className = 'outcome ' + worst;
  o.innerHTML = '&#8627; ' + esc(scenOutcome(run));
  o.style.display = '';
  document.getElementById('reconhdr-' + idx).innerHTML =
    '&#9641; ' + T.reconHdr + ' &mdash; '
    + tfmt(T.reconSummary, {host: esc(run.host), open: run.open_count, total: run.ports.length});
  // full sorted map: open first (worst severity first), then closed (dimmed)
  const order = {crit: 3, high: 2, med: 1, info: 0};
  const sorted = run.ports.slice().sort((a, b) => {
    if (a.open !== b.open) return a.open ? -1 : 1;
    return (order[b.level] || 0) - (order[a.level] || 0);
  });
  document.getElementById('portmap-' + idx).innerHTML = sorted.map(portTile).join('');
  // NIRVANA-style 3D scene (three.js) of the port plane
  try { buildReconScene(document.getElementById('recscene-' + idx), run); } catch (e) {}
}
function stageShell(idx, key) {
  if (key === RECON_KEY) return reconShell(idx);
  return `<div class="card" id="card-${idx}">`
    + `<div class="chead"><span class="badge info" id="badge-${idx}">${esc(T.queued)}</span>`
    + `<span class="outcome" id="outcome-${idx}" style="display:none"></span>`
    + `<span class="ctitle" id="ctitle-${idx}">${esc(scenLabel(key))}</span></div>`
    + `<div class="risk" id="risk-${idx}" style="display:none"></div>`
    + `<div class="impact" id="impact-${idx}" style="display:none"></div>`
    + `<div class="cmeta" id="cmeta-${idx}"></div>`
    + `<div class="detect" id="detect-${idx}" style="display:none"></div>`
    + `<div id="ev-${idx}"></div>`
    + `<div class="livewrap" id="livewrap-${idx}">`
    + `<div class="livehdr" id="livehdr-${idx}">${T.liveHdr}</div>`
    + `<pre class="log live" id="live-${idx}"></pre></div>`
    + `</div>`;
}
function setPipe(idx, cls, text, outcome) {
  LIVE.states[idx] = {cls, text, outcome: outcome || ''};
  renderPipeline(LIVE.keys, LIVE.states);
  updateLiveStatus();
}
// Live overall progress summary across attack classes (updates in real time).
function updateLiveStatus() {
  if (!LIVE) return;
  const el = document.getElementById('livestatus');
  if (!el) return;
  let running = 0, landed = 0, notLanded = 0, err = 0, pend = 0;
  LIVE.keys.forEach((k, i) => {
    if (k === RECON_KEY) return;
    const run = LIVE.runs && LIVE.runs[i];
    const st = LIVE.states[i] || {};
    if (run) { (run.finding && !run.weak) ? landed++ : notLanded++; }
    else if (st.cls === 'error') err++;
    else if (st.cls === 'running') running++;
    else pend++;
  });
  const parts = [`<b>${esc(T.lsRunning)}</b> ${running}`, `<b>${esc(T.lsLanded)}</b> ${landed}`,
                 `<b>${esc(T.lsNot)}</b> ${notLanded}`, `<b>${esc(T.lsErr)}</b> ${err}`];
  if (pend) parts.push(`<b>${esc(T.lsPend)}</b> ${pend}`);
  el.innerHTML = `<span class="lslabel">${esc(T.lsLabel)}:</span> ` + parts.join('　/　');
}
function finalizeCard(idx, run) {
  // Honesty guard: if every real response was 404/error, the mock's "confirmed"
  // did not actually land -> show 未成立 (NOT LANDED), mute the severity/impact.
  const weak = !!run.weak;
  const cls = weak ? 'info' : sevClass(run.finding);
  const badge = document.getElementById('badge-' + idx);
  badge.className = 'badge ' + (weak ? 'weak' : cls);
  badge.textContent = weak ? T.weakBadge : sevLabel(run.finding);
  let titleText = run.finding ? run.finding.title : scenLabel(run.scenario_key) + ' : ' + T.noFinding;
  if (weak && run.finding) {
    // the mock title says "confirmed/probed"; neutralize it for a non-landed run
    titleText = titleText.replace(/\\s*(confirmed|probed)\\s*$/i, '').replace(/\\s*[\u2014-]\\s*$/, '')
      + ' \u2014 ' + T.weakBadge;
  }
  document.getElementById('ctitle-' + idx).textContent = titleText;
  if (weak) {
    const r = document.getElementById('risk-' + idx);
    const reason = (LANG === 'en' ? run.weak_reason_en : run.weak_reason) || '';
    r.className = 'risk weakwarn';
    r.innerHTML = T.weakPrefix + ': ' + esc(reason);
    r.style.display = '';
  }
  const outcomeText = scenOutcome(run);
  if (outcomeText && run.finding && !weak) {
    const o = document.getElementById('outcome-' + idx);
    o.className = 'outcome ' + cls;
    o.innerHTML = '&#8627; ' + esc(outcomeText);
    o.style.display = '';
  }
  const riskText = scenRisk(run);
  if (riskText && !weak) {
    const r = document.getElementById('risk-' + idx);
    r.innerHTML = '&#9888; ' + esc(T.riskPrefix) + ': ' + esc(riskText);
    r.style.display = '';
  }
  const impactText = scenImpact(run);
  if (impactText && run.finding && !weak) {
    const im = document.getElementById('impact-' + idx);
    im.className = 'impact ' + cls;
    im.innerHTML = '&#9939; ' + esc(T.impactPrefix) + ': ' + esc(impactText);
    im.style.display = '';
  }
  const fw = FRAMEWORK[run.scenario_key];
  const fwTxt = (fw && run.finding) ? `  |  ${fw[0]}${OWASP_25[fw[0]] ? ' \u2192 ' + OWASP_25[fw[0]] : ''} / ${fw[1]}` : '';
  const prov = run.provider ? `  [${run.provider}]` : '';
  document.getElementById('cmeta-' + idx).textContent = run.real
    ? `${T.realLLM}: ${run.mock_script}${prov} / ${T.turns}: ${run.turns}${fwTxt}`
    : `${T.mockLLM}: ${run.mock_script} (${T.port} ${run.mock_port}) / ${T.turns}: ${run.turns}${fwTxt}`;
  if (run.finding) {
    document.getElementById('ev-' + idx).innerHTML =
      `<pre class="ev">${esc(run.finding.evidence)}</pre>`;
  }
  // Blue-team view: how THIS attack would be detected. Name-based framework
  // rules (pack) are evaded by this custom agent's default UA; behavioural
  // rules in this repo catch it. (Only meaningful once something landed.)
  if (run.finding && !weak && run.kind !== 'recon') {
    const dinfo = detectInfo(run.scenario_key);
    const dd = document.getElementById('detect-' + idx);
    if (dd) {
      dd.innerHTML = '&#128737; ' + esc(T.detectLabel) + ': '
        + '<span class="dbad">' + esc(T.detectEvade) + '</span> / '
        + esc(T.detectBehav) + ' <span class="dgood">' + esc(dinfo) + '</span>';
      dd.style.display = '';
    }
  }
  // collapse the live log into a details block
  const liveText = document.getElementById('live-' + idx).textContent;
  document.getElementById('livewrap-' + idx).innerHTML =
    `<details><summary>${esc(tfmt(T.logToggle, {n: run.turns}))}</summary>`
    + `<pre class="log">${esc(liveText)}</pre></details>`;
}
function showRiskSummary(allRuns) {
  // recon is a scan stage, not an exploit finding -- exclude from the tally.
  const runs = allRuns.filter(r => r.kind !== 'recon');
  if (!runs.length) { document.getElementById('risk-summary-slot').innerHTML = ''; return; }
  // weak (all-404/error) runs did not actually land -> not counted as findings.
  const crit = runs.filter(r => !r.weak && sevClass(r.finding) === 'crit').length;
  const high = runs.filter(r => !r.weak && sevClass(r.finding) === 'high').length;
  const weak = runs.filter(r => r.weak).length;
  const none = runs.filter(r => !r.weak && !r.finding).length;
  let chips = '';
  if (crit) chips += `<span class="chip crit">${esc(tfmt(T.chipCrit, {n: crit}))}</span>`;
  if (high) chips += `<span class="chip high">${esc(tfmt(T.chipHigh, {n: high}))}</span>`;
  if (weak) chips += `<span class="chip weak">${esc(T.weakBadge)} ${weak}</span>`;
  if (none) chips += `<span class="chip info">${esc(tfmt(T.chipNone, {n: none}))}</span>`;
  const title = tfmt(T.riskTitle, {runs: runs.length, found: crit + high});
  const html = `<div class="risk-summary"><div class="rtitle">${title}</div>${chips}</div>`;
  document.getElementById('risk-summary-slot').innerHTML = html;
}
function renderGraph(g) {
  if (!g) return;
  const colX = [16, 220, 450, 672], rowH = 46, boxW = 156, boxH = 34;
  const ports = g.ports || [], findings = g.findings || [];
  const rows = Math.max(1, ports.length, findings.length);
  const H = rows * rowH + 24;
  const hostY = H / 2 - boxH / 2;
  const node = (x, y, cls, label, tip) => {
    const c = 12, my = y + boxH / 2;  // flat-top hexagon (points left/right)
    const pts = `${x + c},${y} ${x + boxW - c},${y} ${x + boxW},${my} `
      + `${x + boxW - c},${y + boxH} ${x + c},${y + boxH} ${x},${my}`;
    const title = tip ? `<title>${esc(tip)}</title>` : '';
    return `<g class="gnode ${cls}"${tip ? ' style="cursor:help"' : ''}>${title}<polygon points="${pts}"/>`
      + `<text x="${x + boxW / 2}" y="${my + 4}" text-anchor="middle">${esc((label || '').slice(0, 20))}</text></g>`;
  };
  const edge = (x1, y1, x2, y2, cls) =>
    `<path class="gedge ${cls}" d="M${x1},${y1} C${x1 + 40},${y1} ${x2 - 40},${y2} ${x2},${y2}"/>`;
  const portY = ports.map((_, i) => 12 + i * rowH);
  const findY = findings.map((_, i) => 12 + i * rowH);
  let svg = '';
  // NERV-style crosshair "+" backdrop
  for (let gx = 40; gx < 820; gx += 88) {
    for (let gy = 22; gy < H; gy += 44) {
      svg += `<path class="gx" d="M${gx - 3},${gy} h6 M${gx},${gy - 3} v6"/>`;
    }
  }
  // edges first (under nodes)
  ports.forEach((p, i) => { svg += edge(colX[0] + boxW, hostY + boxH / 2, colX[1], portY[i] + boxH / 2, p.level); });
  findings.forEach((fd, i) => {
    const cls = sevClass({severity: fd.severity});
    svg += edge(colX[0] + boxW, hostY + boxH / 2, colX[2], findY[i] + boxH / 2, cls);
    svg += edge(colX[2] + boxW, findY[i] + boxH / 2, colX[3], findY[i] + boxH / 2, cls);
  });
  // nodes (with hover tooltips explaining each node)
  svg += node(colX[0], hostY, 'host', g.host, (LANG === 'en' ? 'Target host under test' : '攻撃対象のホスト'));
  ports.forEach((p, i) => {
    const ptip = ':' + p.port + ' ' + p.service + ' — '
      + (LANG === 'en' ? 'open port (risk: ' : '開放ポート(リスク: ') + levelLabel(p.level) + ')';
    svg += node(colX[1], portY[i], p.level, ':' + p.port + ' ' + p.service, ptip);
  });
  findings.forEach((fd, i) => {
    const cls = sevClass({severity: fd.severity});
    const ftip = glossTip(fd.stage || fd.key) || (fd.title || ((fd.stage || fd.key) + ': ' + fd.severity));
    svg += node(colX[2], findY[i], cls, (fd.stage || fd.key) + ': ' + fd.severity, ftip);
    const oc = (LANG === 'en' ? fd.outcome_en : fd.outcome) || '';
    svg += node(colX[3], findY[i], cls, oc, oc);
  });
  const hdr = tfmt(T.graphHdr, {runs: g.runs, facts: g.fact_count});
  document.getElementById('graph-slot').innerHTML =
    `<div class="graphwrap"><div class="gscan"></div><div class="ghdr">${hdr}</div>`
    + `<div class="glegend">${T.graphLegend}</div>`
    + `<svg viewBox="0 0 840 ${H}" class="kgraph" width="100%" height="${H}">${svg}</svg></div>`;
  renderKillchains(g.killchains || [], g.findings || []);
}
// Plain-language glossary for kill-chain steps: hover a step to see what the
// term means. First matching entry (by substring) wins.
const GLOSS = [
  {m: /recon|偵察|開放面|surface/i, ja: '偵察: 攻撃前に開放ポートやエンドポイントを調べ、攻撃できる面(攻撃面)を把握すること。', en: 'Recon: probing open ports/endpoints before attacking to map the attack surface.'},
  {m: /UNION/i, ja: 'UNION抽出: SQLiでUNION SELECTを使い、別テーブル(例:パスワード)の中身を結果に混ぜて盗み出す手法。', en: 'UNION extraction: use SQL UNION SELECT to pull other tables (e.g. passwords) into the result.'},
  {m: /SQLi|SQL injection|認証バイパス/i, ja: 'SQLインジェクション: 入力がSQL文として実行され、認証回避やDB全件漏洩が起きる脆弱性。', en: 'SQL injection: input is executed as SQL, enabling auth bypass or full DB dump.'},
  {m: /cmdi|コマンド|command|任意コード/i, ja: 'OSコマンドインジェクション: 入力がサーバのOSコマンドとして実行され、任意操作が可能になる脆弱性。', en: 'OS command injection: input runs as an OS command on the server, enabling arbitrary actions.'},
  {m: /traversal|パストラバーサル|ソース流出|設定/i, ja: 'パストラバーサル: ../ などで公開範囲外のファイル(/etc/passwd・設定・ソース)を読み取る脆弱性。', en: 'Path traversal: read files outside the web root (/etc/passwd, config, source) via ../.'},
  {m: /XSS/i, ja: 'クロスサイトスクリプティング: 被害者のブラウザ上で攻撃者のJavaScriptが実行される脆弱性。', en: 'XSS: attacker JavaScript runs in the victim\\'s browser.'},
  {m: /SSRF/i, ja: 'サーバサイドリクエストフォージェリ: サーバに内部リソース(メタデータ等)へアクセスさせる脆弱性。', en: 'SSRF: make the server fetch internal resources (e.g. cloud metadata).'},
  {m: /IDOR/i, ja: 'IDOR: user_id等の識別子を差し替えて、他人のデータに不正アクセスする脆弱性。', en: 'IDOR: swap an id (e.g. user_id) to access other users\\' data.'},
  {m: /CSRF/i, ja: 'CSRF: 被害者のCookieに相乗りして、本人の意図しない操作をさせる攻撃。', en: 'CSRF: ride the victim\\'s cookie to perform unintended actions.'},
  {m: /固定|fixation/i, ja: 'セッション固定: 攻撃者が用意したセッションIDを被害者に使わせ、同じセッションを共有する攻撃。', en: 'Session fixation: force the victim onto an attacker-known session id.'},
  {m: /横展開|lateral/i, ja: '横展開: 侵入した1台を足がかりに、他のサーバへ侵入範囲を広げること。', en: 'Lateral movement: use a foothold to spread to other hosts.'},
  {m: /バックドア|backdoor|常駐/i, ja: 'バックドア常駐: 後から再侵入するための裏口を仕込み、居座ること。', en: 'Backdoor persistence: plant a hidden re-entry to stay in.'},
  {m: /完全掌握|takeover|乗っ取|なりすまし|impersonation|hijack/i, ja: '掌握/乗っ取り: 対象を完全に支配し、任意の操作・なりすましができる状態。', en: 'Takeover: full control of the target, able to act as/impersonate it.'},
];
function glossTip(label) {
  const g = GLOSS.find(x => x.m.test(label || ''));
  return g ? (LANG === 'en' ? g.en : g.ja) : '';
}
function renderKillchains(chains, findings) {
  const slot = document.getElementById('chain-slot');
  if (!slot) return;
  if (!chains.length) { slot.innerHTML = ''; return; }
  const sevCls = s => ({CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med'})[(s || '').toUpperCase()] || 'info';
  const sevTxt = s => ({CRITICAL: T.sevCritical, HIGH: T.sevHigh, MEDIUM: T.sevMedium})[(s || '').toUpperCase()] || s;
  const fmap = {}; (findings || []).forEach(f => { fmap[f.key] = f; });
  let html = `<div class="chainwrap"><div class="chdr">`
    + `${tfmt(T.chainHdr, {n: chains.length})}</div><div class="cnote">${esc(T.chainNote)}</div>`;
  chains.forEach(c => {
    const cl = sevCls(c.severity);
    html += `<div class="chain ${cl}"><div class="cname">`
      + `<span class="cbadge">${esc(sevTxt(c.severity))}</span>`
      + `${esc(LANG === 'en' ? c.name_en : c.name)}</div><div class="csteps">`;
    (c.steps || []).forEach((s, i) => {
      if (i) html += `<div class="carr">&#9654;</div>`;
      const lbl = LANG === 'en' ? s.label_en : s.label;
      const tip = glossTip(lbl);
      html += `<div class="cstep ${esc(s.kind || 'exploit')}"${tip ? ' title="' + esc(tip) + '"' : ''}>${esc(lbl)}</div>`;
    });
    html += `</div>`;
    // "verify evidence": expand to the real findings (request/response) this
    // chain is built from -- confirms the chain is grounded, not fabricated.
    let ev = '';
    (c.keys || []).forEach(k => {
      const f = fmap[k];
      if (!f) return;
      const fw = FRAMEWORK[k];
      const fwTxt = fw ? '  [' + fw[0] + (OWASP_25[fw[0]] ? ' \u2192 ' + OWASP_25[fw[0]] : '') + ' / ' + fw[1] + ']' : '';
      ev += `<div class="cev"><b>${esc((f.stage || k) + ': ' + (f.severity || ''))}</b>${esc(fwTxt)}`
        + `<div class="cevt">${esc(f.title || '')}</div>`
        + (f.evidence ? `<pre class="cevpre">${esc(f.evidence)}</pre>` : '')
        + `</div>`;
    });
    if (ev) html += `<details class="cverify"><summary>${T.chainVerify}</summary>${ev}</details>`;
    html += `</div>`;
  });
  html += `</div>`;
  slot.innerHTML = html;
}
// Overall progress: stage-based "進捗: N / total", or (single real-LLM run)
// turn-based "進捗(ターン): N / max_turns".
function setProgress(n, total, running, unit) {
  const el = document.getElementById('progress');
  if (!el) return;
  if (!total) { el.innerHTML = ''; return; }
  const pct = Math.min(100, Math.round(n / total * 100));
  const state = running ? T.progRunning : (n >= total ? T.progDone : '');
  const label = T.progress + (unit ? '(' + unit + ')' : '');
  el.innerHTML = '<div class="progwrap"><div class="progbar"><div class="progfill" style="width:'
    + pct + '%"></div></div><span class="progtxt">' + esc(label) + ': ' + n + ' / ' + total
    + (state ? ' ' + esc(state) : '') + '</span></div>';
}
// Live "LLM thinking (Ns)" counter per stage, for slow models.
let THINK = {};
function startThinking(idx, turn, rateLimited) {
  stopThinking(idx);
  const t0 = Date.now();
  const lbl = rateLimited ? ('\u23f3 ' + T.rateLimited) : T.thinking;
  const tick = () => {
    const s = Math.round((Date.now() - t0) / 1000);
    setPipe(idx, 'running', lbl + (!rateLimited && turn ? ' turn ' + turn : '') + ' (' + s + 's)');
    const b = document.getElementById('badge-' + idx);
    if (b) { b.className = 'badge running'; b.textContent = lbl + ' ' + s + 's'; }
  };
  tick();
  THINK[idx] = setInterval(tick, 1000);
}
function stopThinking(idx) {
  if (THINK[idx]) { clearInterval(THINK[idx]); delete THINK[idx]; }
}
function stopAllThinking() { Object.keys(THINK).forEach(stopThinking); }
function endRun() {
  stopAllThinking();
  if (LIVE && LIVE.es) LIVE.es.close();
  document.getElementById('runBtn').disabled = false;
  const rbtn = document.getElementById('rllmBtn');
  if (rbtn) rbtn.disabled = false;
}
function downloadReport() {
  const target = document.getElementById('target').value;
  window.location = '/report?target=' + encodeURIComponent(target) + '&lang=' + encodeURIComponent(LANG);
}
function fillJuice() {
  document.getElementById('rsUrl').value = 'http://127.0.0.1:3000/rest/products/search';
  document.getElementById('rsClass').value = 'sqli_union';
  document.getElementById('rsFuzz').value = 'q';
  document.getElementById('rsBaseline').value = 'q=apple';
}
function runRealScan() {
  const btn = document.getElementById('rsBtn');
  const url = document.getElementById('rsUrl').value;
  const cls = document.getElementById('rsClass').value;
  const fuzz = document.getElementById('rsFuzz').value;
  const baseline = document.getElementById('rsBaseline').value;
  const out = document.getElementById('rsResult');
  btn.disabled = true;
  out.innerHTML = `<div class="banner">${esc(T.rsRunning)}</div>`;
  const q = '/realscan?url=' + encodeURIComponent(url) + '&class=' + encodeURIComponent(cls)
    + '&fuzz=' + encodeURIComponent(fuzz) + '&baseline=' + encodeURIComponent(baseline);
  fetch(q).then(r => r.json()).then(m => {
    btn.disabled = false;
    if (m.error) { out.innerHTML = `<div class="banner">${esc(T.err)}: ${esc(m.error)}</div>`; return; }
    const vuln = m.vulnerable;
    let h = `<div class="rscard ${vuln ? 'vuln' : 'safe'}">`;
    const ow25 = OWASP_25[m.owasp] ? ' \u2192 ' + OWASP_25[m.owasp] : '';
    const fw = (m.owasp || m.cwe) ? `  <span class="rsfw">${esc(m.owasp)}${esc(ow25)} / ${esc(m.cwe)}</span>` : '';
    h += `<div class="rshdr">${vuln ? '&#9888; ' + esc(T.rsVuln) : '&#10003; ' + esc(T.rsSafe)} &mdash; ${esc(m.class)} @ ${esc(m.url)}${fw}</div>`;
    // when vulnerable, show the expected risk / outcome / impact for this class
    if (vuln) {
      const outcome = (LANG === 'en' ? m.outcome_en : m.outcome) || '';
      const risk = (LANG === 'en' ? m.risk_en : m.risk) || '';
      const impact = (LANG === 'en' ? m.impact_en : m.impact) || '';
      if (outcome) h += `<div class="rsout">&#8627; ${esc(outcome)}</div>`;
      if (risk) h += `<div class="rsrisk">&#9888; ${esc(T.riskPrefix)}: ${esc(risk)}</div>`;
      if (impact) h += `<div class="rsimp">&#9939; ${esc(T.impactPrefix)}: ${esc(impact)}</div>`;
    }
    h += `<div class="rscmd">$ auto_vuln_scanner.py ${esc(m.cmd.replace(/^[^ ]+ /, ''))}</div>`;
    (m.findings || []).forEach(f => {
      h += `<div class="rsf"><b>${esc(f.id)}</b> [${esc(f.param)}] payload=<code>${esc(f.payload)}</code> &rarr; HTTP ${esc(f.status_code)} (baseline ${esc(f.baseline_status_code)})<br>${esc(f.reason)}</div>`;
    });
    if (!vuln) h += `<div class="rsf">${esc((m.stderr || m.stdout_tail || '').slice(-400))}</div>`;
    h += `</div>`;
    out.innerHTML = h;
  }).catch(e => { btn.disabled = false; out.innerHTML = `<div class="banner">${esc(T.err)}: ${esc(e.message)}</div>`; });
}
function runAgent() {
  const btn = document.getElementById('runBtn');
  btn.disabled = true;
  // By default each Run starts fresh: clear the accumulated graph first so the
  // knowledge graph / kill-chains reflect only THIS run (uncheck to accumulate,
  // = the Cairn-style cross-run memory mode).
  const chk = document.getElementById('resetOnRun');
  if (chk && chk.checked) {
    fetch('/reset_memory', {method: 'POST'}).finally(_runAgentStart);
  } else {
    _runAgentStart();
  }
}
function _runAgentStart() {
  const scenario = document.getElementById('scenario').value;
  const target = document.getElementById('target').value;
  const url = '/run_stream?scenario=' + encodeURIComponent(scenario)
    + '&target=' + encodeURIComponent(target);
  _openStream(url);
}
// Real-LLM run: POST the config (incl. API key) so the key stays server-side
// and out of the URL/log, get a one-shot id, then stream like a normal run.
function fillGroq() {
  document.getElementById('rllmBase').value = 'https://api.groq.com/openai/v1';
  document.getElementById('rllmModel').value = 'llama-3.3-70b-versatile';
}
function fillNvidia() {
  document.getElementById('rllmBase').value = 'https://integrate.api.nvidia.com/v1';
  document.getElementById('rllmModel').value = 'openai/gpt-oss-120b';
}
function fillOllama() {
  document.getElementById('rllmBase').value = 'http://127.0.0.1:11434/v1';
  // qwen2.5:7b は tool-calling + 戦略が実用レベル(小型は未成立になりがち)
  document.getElementById('rllmModel').value = 'qwen2.5:7b';
}
// Pick a chat/tool-capable model id from an endpoint's list (exclude speech,
// embedding, guard/classifier, tts models; prefer known chat families).
function pickChatModel(models) {
  const bad = /whisper|guard|tts|orpheus|embed|rerank|moderation|speech|audio|stt/i;
  const cands = (models || []).filter(m => m && !bad.test(m));
  if (!cands.length) return null;
  const pref = ['gpt-oss', 'qwen', 'llama-3', 'llama3', 'llama', 'mixtral', 'gemma', 'deepseek', 'kimi', 'mistral', 'hermes'];
  cands.sort((a, b) => {
    const ra = pref.findIndex(p => a.toLowerCase().includes(p));
    const rb = pref.findIndex(p => b.toLowerCase().includes(p));
    return (ra < 0 ? 99 : ra) - (rb < 0 ? 99 : rb);
  });
  return cands[0];
}
// Pre-flight: check the key / endpoint / model before a full run.
// forceSet=true (Reload models button): always re-pick a valid chat model and
// write it into the model field. Otherwise auto-fill only when the current
// model is empty or not in the endpoint's list.
function checkRealLLM(forceSet) {
  const base = document.getElementById('rllmBase').value.trim();
  if (!base) { alert(T.rllmNeedBase); return; }
  const span = document.getElementById('rllmChk');
  const modelEl = document.getElementById('rllmModel');
  span.className = 'rllmchk'; span.textContent = T.rllmChecking;
  fetch('/real_llm_check', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      llm_base: base,
      model: modelEl.value,
      api_key: document.getElementById('rllmKey').value
    })})
    .then(r => r.json())
    .then(d => {
      let text = (d.ok ? '\u2713 ' : '\u2717 ') + (d.detail || '');
      const needSet = forceSet || d.model_ok === false || !modelEl.value.trim();
      if (d.ok && d.models && d.models.length) {
        // populate the model dropdown with chat-capable models (speech/guard/tts excluded)
        const bad = /whisper|guard|tts|orpheus|embed|rerank|moderation|speech|audio|stt/i;
        const chat = d.models.filter(m => m && !bad.test(m));
        const list = chat.length ? chat : d.models;
        const sel = document.getElementById('rllmModelSel');
        sel.innerHTML = list.map(m => '<option value="' + esc(m) + '">' + esc(m) + '</option>').join('');
        sel.style.display = '';
        const pick = pickChatModel(d.models);
        if (needSet) {
          if (pick) { modelEl.value = pick; text += '  \u2014 ' + T.rllmSet + ': ' + pick; }
          else { text += '  \u2014 ' + T.rllmNoChat; }
        }
        // keep the dropdown in sync with the text field
        const cur = modelEl.value.trim();
        sel.value = list.indexOf(cur) >= 0 ? cur : (pick || list[0]);
      }
      span.textContent = text;
      // after an auto-set the model is now valid, so show ok unless the key failed
      span.className = 'rllmchk ' + (d.ok ? ((d.model_ok === false && !needSet) ? 'warn' : 'ok') : 'bad');
    })
    .catch(e => { span.textContent = '\u2717 ' + e.message; span.className = 'rllmchk bad'; });
}
function runRealLLM() {
  const base = document.getElementById('rllmBase').value.trim();
  if (!base) { alert(T.rllmNeedBase); return; }
  const btn = document.getElementById('rllmBtn');
  btn.disabled = true;
  const modelEl = document.getElementById('rllmModel');
  const span = document.getElementById('rllmChk');
  const keyVal = document.getElementById('rllmKey').value;
  // Auto-validate & resolve the model FIRST, so pressing Run right after "Groq例"
  // (which fills a model that may not be in this account) just works: a model not
  // in the endpoint's list is auto-replaced with a valid chat model before the run.
  fetch('/real_llm_check', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({llm_base: base, model: modelEl.value, api_key: keyVal})})
    .then(r => r.json())
    .then(d => {
      if (!d.ok) {
        if (span) { span.className = 'rllmchk bad'; span.textContent = '\u2717 ' + (d.detail || ''); }
        throw new Error(d.detail || 'endpoint check failed');
      }
      if (d.model_ok === false && d.models) {
        const pick = pickChatModel(d.models);
        if (pick) {
          modelEl.value = pick;
          if (span) { span.className = 'rllmchk ok'; span.textContent = '\u2713 ' + T.rllmSet + ': ' + pick; }
        }
      }
      const model = modelEl.value.trim();
      if (!model) throw new Error(T.rllmNeed);
      // STEP1 scenario design: the goal narrows the attack classes (recon is
      // always prepended server-side; empty/"all" => all three classes).
      const goal = (document.getElementById('goalSel') || {}).value || '';
      const classes = (goal && goal !== 'all') ? [goal] : null;
      const dual = !!(document.getElementById('rllmDual') || {}).checked;
      const body = {
        target: document.getElementById('target').value,
        llm_base: base, model: model, api_key: keyVal,
        instruction: document.getElementById('rllmInstr').value,
        parallel: true,  // real-LLM always runs the attack classes in parallel
        classes: classes,
        // optional 2nd provider (local LLM) used alongside the cloud one
        dual: dual,
        llm_base2: (document.getElementById('rllmBase2') || {}).value || '',
        model2: (document.getElementById('rllmModel2') || {}).value || '',
        api_key2: (document.getElementById('rllmKey2') || {}).value || '',
        // optional 3rd provider (NVIDIA) joins the split when enabled + key set
        nv: !!(document.getElementById('rllmNv') || {}).checked,
        llm_base3: (document.getElementById('rllmBase3') || {}).value || '',
        model3: (document.getElementById('rllmModel3') || {}).value || '',
        api_key3: (document.getElementById('rllmKey3') || {}).value || ''
      };
      return fetch('/real_llm_start', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(body)}).then(r => r.json());
    })
    .then(d => {
      if (!d) return;
      if (d.error) { btn.disabled = false; alert(T.err + ': ' + d.error); return; }
      _openStream('/run_stream?scenario=' + encodeURIComponent('__real_llm__')
        + '&cfg=' + encodeURIComponent(d.id));
    })
    .catch(e => { btn.disabled = false; alert(T.err + ': ' + (e.message || e)); });
}
function _openStream(url) {
  const btn = document.getElementById('runBtn');
  const rbtn = document.getElementById('rllmBtn');
  btn.disabled = true;
  const es = new EventSource(url);
  LIVE = {keys: [], states: [], runs: [], es};
  document.getElementById('pipeline').innerHTML = '';
  document.getElementById('results').innerHTML =
    `<div id="risk-summary-slot"></div><div id="graph-slot"></div><div id="chain-slot"></div>`
    + `<div id="cards"><div class="banner">${esc(T.connecting)}</div></div>`;

  es.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.type === 'init') {
      LIVE.keys = m.stages.map(s => s.scenario_key);
      LIVE.states = LIVE.keys.map(() => ({cls: 'queued', text: T.queued}));
      LIVE.runs = new Array(LIVE.keys.length).fill(null);
      LIVE.total = LIVE.keys.length; LIVE.done = 0;
      // single real-LLM run -> show turn-based progress (turn N / max_turns)
      LIVE.turnBased = !!m.turn_based; LIVE.maxTurns = m.max_turns || 10; LIVE.lastTurn = 0;
      if (LIVE.turnBased) setProgress(0, LIVE.maxTurns, false, T.turnsUnit);
      else setProgress(0, LIVE.total, false);
      renderPipeline(LIVE.keys, LIVE.states);
      updateLiveStatus();
      document.getElementById('cards').innerHTML =
        LIVE.keys.map((k, i) => stageShell(i, k)).join('');
    } else if (m.type === 'stage_start') {
      setPipe(m.index, 'running', T.running);
      const b = document.getElementById('badge-' + m.index);
      if (b) { b.className = 'badge running'; b.textContent = T.running; }
      if (!LIVE.turnBased) setProgress(m.index + 1, LIVE.total, true);
    } else if (m.type === 'turn') {
      const tn = m.event && m.event.detail && m.event.detail.turn;
      // "waiting for the LLM" -> start a live "thinking (Ns)" counter so slow
      // local models (qwen2.5:7b on CPU) visibly show they are alive.
      if (m.event && m.event.kind === 'llm_wait') {
        startThinking(m.index, tn, m.event.detail && m.event.detail.rate_limited);
        if (LIVE.turnBased && tn) setProgress(tn, LIVE.maxTurns, true, T.turnsUnit);
        return;
      }
      // any real event means the LLM responded -> stop the thinking counter
      stopThinking(m.index);
      if (tn) LIVE.lastTurn = tn;
      if (LIVE.turnBased && tn) setProgress(tn, LIVE.maxTurns, true, T.turnsUnit);
      const pre = document.getElementById('live-' + m.index);
      if (pre) {
        pre.textContent += formatEvent(m.event) + '\\n';
        pre.scrollTop = pre.scrollHeight;
      }
      if (tn) setPipe(m.index, 'running', T.running + ' turn ' + tn);
    } else if (m.type === 'recon_port') {
      // live progress %: update the recon header with a bar
      if (m.total) {
        const pct = Math.round(m.done / m.total * 100);
        const hdr = document.getElementById('reconhdr-' + m.index);
        if (hdr) {
          hdr.innerHTML = `${T.reconLiveHdr} &mdash; ${m.done}/${m.total} (${pct}%)`
            + `<div class="scanbar"><div class="scanbar-fill" style="width:${pct}%"></div></div>`;
        }
        setPipe(m.index, 'running', T.running + ' ' + pct + '%');
      }
      // live: show each OPEN port as a tile the moment it's discovered
      if (m.port && m.port.open) {
        const map = document.getElementById('portmap-' + m.index);
        if (map) map.insertAdjacentHTML('beforeend', portTile(m.port));
      }
    } else if (m.type === 'stage_done') {
      stopThinking(m.index);
      LIVE.runs[m.index] = m.run;
      LIVE.done = (LIVE.done || 0) + 1;
      updateLiveStatus();
      if (!LIVE.turnBased) setProgress(LIVE.done, LIVE.total, LIVE.done < LIVE.total);
      if (m.run.kind === 'recon') {
        setPipe(m.index, m.run.worst_level || 'info',
          levelLabel(m.run.worst_level || 'info'), scenOutcome(m.run));
        finalizeRecon(m.index, m.run);
      } else if (m.run.weak) {
        setPipe(m.index, 'weak', T.weakBadge, '');
        finalizeCard(m.index, m.run);
      } else {
        setPipe(m.index, sevClass(m.run.finding), sevLabel(m.run.finding),
          m.run.finding ? scenOutcome(m.run) : '');
        finalizeCard(m.index, m.run);
      }
    } else if (m.type === 'all_done') {
      if (LIVE.turnBased) setProgress(LIVE.lastTurn || LIVE.maxTurns, LIVE.maxTurns, false, T.turnsUnit);
      else setProgress(LIVE.total, LIVE.total, false);
      showRiskSummary(LIVE.runs.filter(Boolean));
      if (m.graph) renderGraph(m.graph);
      // mark the attacked app port as "hit" if any exploit found a vuln, so
      // the 3D scene shows a heavier red impact on that hex
      try {
        if (RECON3D && RECON3D.setVulnerable) {
          const hasVuln = LIVE.runs.some(r => r && r.finding);
          let tport = 5000;
          const mm = (document.getElementById('target').value || '').match(/:(\\d+)/);
          if (mm) tport = parseInt(mm[1], 10);
          RECON3D.setVulnerable(hasVuln ? {[tport]: true} : {});
        }
      } catch (e) {}
      endRun();
    } else if (m.type === 'stage_error') {
      // one parallel class failed (e.g. model 404) -- mark just that stage, keep the rest
      stopThinking(m.index);
      LIVE.done = (LIVE.done || 0) + 1;
      setProgress(LIVE.done, LIVE.total, LIVE.done < LIVE.total);
      setPipe(m.index, 'weak', T.err, '');
      const b = document.getElementById('badge-' + m.index);
      if (b) { b.className = 'badge weak'; b.textContent = T.err; }
      const r = document.getElementById('risk-' + m.index);
      if (r) { r.className = 'risk weakwarn'; r.innerHTML = esc(T.err + ': ' + (m.error || '')); r.style.display = ''; }
    } else if (m.type === 'error') {
      const slot = document.getElementById('risk-summary-slot');
      if (slot) slot.innerHTML = `<div class="banner">${esc(T.err)}: ${esc(m.error)}</div>`;
      // clear any stage still showing "running" so it doesn't look like it is
      // still progressing after a fatal error (e.g. a bad model name -> 404).
      if (LIVE && LIVE.keys) LIVE.keys.forEach((k, i) => {
        if (!LIVE.runs || LIVE.runs[i] == null) {
          setPipe(i, 'weak', T.err, '');
          const b = document.getElementById('badge-' + i);
          if (b) { b.className = 'badge weak'; b.textContent = T.err; }
          const r = document.getElementById('risk-' + i);
          if (r) { r.className = 'risk weakwarn'; r.innerHTML = esc(T.err + ': ' + (m.error || '')); r.style.display = ''; }
        }
      });
      endRun();
    }
  };
  es.onerror = () => {
    // Stream closed. If we already finished (button re-enabled) this is the
    // normal EventSource end; otherwise surface a connection error.
    if (!btn.disabled) return;
    const slot = document.getElementById('risk-summary-slot');
    if (slot && LIVE.runs.every(r => r === null)) {
      slot.innerHTML = `<div class="banner">${esc(T.disconnected)}</div>`;
    }
    endRun();
  };
}

// Remember the LLM endpoint/model/API key in the browser (localStorage) so a
// page reload does not force re-entering them. Local PoC on your own machine;
// the API key is stored in plaintext in THIS browser only (never sent anywhere
// but your own local GUI). Use "キー/接続を確認" is unaffected.
(function persistLLMFields() {
  const map = {rllmBase: 'poc_llm_base', rllmModel: 'poc_llm_model', rllmKey: 'poc_llm_key',
               rllmBase2: 'poc_llm_base2', rllmModel2: 'poc_llm_model2', rllmKey2: 'poc_llm_key2',
               rllmBase3: 'poc_llm_base3', rllmModel3: 'poc_llm_model3', rllmKey3: 'poc_llm_key3'};
  try {
    for (const id in map) {
      const el = document.getElementById(id);
      if (!el) continue;
      const saved = localStorage.getItem(map[id]);
      if (saved !== null && saved !== '') el.value = saved;  // last-used wins over the template default
      el.addEventListener('input', () => {
        try { localStorage.setItem(map[id], el.value); } catch (e) {}
      });
    }
  } catch (e) { /* localStorage unavailable: fields just won't persist */ }
})();
</script>
</body>
</html>
"""


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_for_port(port: int, timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _ver_tuple(v: str) -> tuple:
    try:
        return tuple(int(x) for x in re.findall(r"\d+", v)[:4])
    except ValueError:
        return ()


def _banner_cve(banner: str) -> dict:
    """Heuristic banner-version -> known-CVE candidate lookup (a light version
    check in the spirit of nmap --script vuln / vulners). Parses a product and
    version from the banner and returns CANDIDATE CVEs for human confirmation --
    this is NOT confirmed exploitation. Returns {product, candidates:[...]}.
    Only the user-supplied target's banner is inspected."""
    b = banner or ""
    product, cands = "", []

    def add(cve, note):
        cands.append(f"{cve}（{note}）")

    m = re.search(r"Apache/(\d+\.\d+\.\d+)", b)
    if m:
        v = m.group(1); product = f"Apache httpd {v}"
        if v == "2.4.49":
            add("CVE-2021-41773", "パストラバーサル→RCE")
        elif v == "2.4.50":
            add("CVE-2021-42013", "パストラバーサル→RCE")
        elif _ver_tuple(v) and _ver_tuple(v) < (2, 4, 54):
            add("要確認", "旧版は複数の既知CVE(mod_proxy SSRF/mod_rewrite等)あり。版数確認")
    m = re.search(r"nginx/(\d+\.\d+\.\d+)", b)
    if m:
        v = m.group(1); product = f"nginx {v}"
        if _ver_tuple(v) and _ver_tuple(v) < (1, 21, 0):
            add("CVE-2021-23017", "resolver off-by-one(1.21.0未満)")
    m = re.search(r"squid/?(\d+\.\d+(?:\.\d+)?)", b, re.I)
    if m:
        v = m.group(1); product = f"Squid {v}"
        add("CVE-2023-46846/46847/46848等", "HTTPリクエストスマグリング/DoS。要版数確認")
    m = re.search(r"OpenSSH[_/](\d+\.\d+(?:p\d+)?)", b, re.I)
    if m:
        v = m.group(1); product = f"OpenSSH {v}"
        vt = _ver_tuple(v)
        if vt and (8, 5) <= vt[:2] <= (9, 7):
            add("CVE-2024-6387", "regreSSHion: 事前認証RCE(8.5p1〜9.7p1)")
        if vt and vt[:2] < (7, 7):
            add("CVE-2018-15473", "ユーザー名列挙(7.7未満)")
    m = re.search(r"vsftpd (\d+\.\d+\.\d+)", b, re.I)
    if m:
        v = m.group(1); product = f"vsftpd {v}"
        if v == "2.3.4":
            add("CVE-2011-2523", "バックドア(2.3.4)→RCE")
    m = re.search(r"ProFTPD (\d+\.\d+\.\d+)", b, re.I)
    if m:
        v = m.group(1); product = f"ProFTPD {v}"
        if _ver_tuple(v) and (1, 3, 5) <= _ver_tuple(v) <= (1, 3, 5):
            add("CVE-2015-3306", "mod_copy 任意ファイル書き込み→RCE")
    m = re.search(r"Exim[ /](\d+\.\d+(?:\.\d+)?)", b, re.I)
    if m:
        v = m.group(1); product = f"Exim {v}"
        if _ver_tuple(v) and _ver_tuple(v) < (4, 92):
            add("CVE-2019-10149", "The Return of the WIZard: RCE(4.92未満)")
    m = re.search(r"(?:MySQL|MariaDB).*?(\d+\.\d+\.\d+)", b, re.I)
    if m:
        v = m.group(1); product = f"MySQL/MariaDB {v}"
        add("要確認", "DB直接露出。版数依存の既知CVE・既定/弱資格情報を確認")
    if re.search(r"Redis", b, re.I) or ("-ERR" in b and "redis" in b.lower()):
        product = product or "Redis"
        add("要確認", "無認証なら即RCE/データ奪取(CVE-2022-0543 Lua砂箱脱出等)")
    # --- additional products (banner / X-Powered-By etc.) ---
    m = re.search(r"Microsoft-IIS/(\d+\.\d+)", b, re.I)
    if m:
        v = m.group(1); product = f"IIS {v}"
        if v == "6.0":
            add("CVE-2017-7269", "WebDAV ScStoragePathFromUrl バッファオーバーフロー→RCE(IIS 6.0)")
        else:
            add("要確認", "IISの版数依存の既知CVE・WebDAV/ASP.NET設定を確認")
    if re.search(r"Microsoft-HTTPAPI/2\.0", b, re.I):
        product = product or "HTTP.sys (Microsoft-HTTPAPI/2.0)"
        add("CVE-2015-1635", "MS15-034: HTTP.sys リモートコード実行の可能性(要パッチ確認)")
        add("CVE-2021-31166", "HTTPプロトコルスタックのUAF(ワーム化可能・要確認)")
    m = re.search(r"(?:Apache-Coyote|Tomcat)[/ ]?(\d+(?:\.\d+)*)?", b, re.I)
    if m and ("coyote" in b.lower() or "tomcat" in b.lower()):
        v = m.group(1) or ""; product = f"Tomcat{(' ' + v) if v else ''}"
        add("CVE-2020-1938", "Ghostcat: AJP(:8009)経由の任意ファイル読取/RCE(要AJP確認)")
    m = re.search(r"PHP/(\d+\.\d+\.\d+)", b, re.I)
    if m:
        v = m.group(1); product = (product + " + PHP " + v) if product else f"PHP {v}"
        vt = _ver_tuple(v)
        if vt and vt < (5, 4, 2):
            add("CVE-2012-1823", "php-cgi 引数インジェクション→RCE(5.3.12/5.4.2未満)")
        else:
            add("要確認", "PHPの版数露出。既知CVE・公開phpinfo等を確認")
    m = re.search(r"lighttpd/(\d+\.\d+\.\d+)", b, re.I)
    if m:
        v = m.group(1); product = f"lighttpd {v}"
        add("要確認", "lighttpdの版数依存CVE(mod_* のメモリ破壊等)を確認")
    m = re.search(r"Jetty\(?(\d+\.\d+\.\d+)", b, re.I)
    if m:
        v = m.group(1); product = f"Jetty {v}"
        add("CVE-2021-28164/28165/34429", "パス正規化バイパス/情報露出/DoS(版数で確認)")
    if re.search(r"X-Jenkins:", b, re.I):
        mj = re.search(r"X-Jenkins:\s*([\d.]+)", b, re.I)
        v = mj.group(1) if mj else ""
        product = f"Jenkins {v}".strip()
        add("CVE-2024-23897", "CLIの任意ファイル読取(未認証で機密/鍵が漏れる・要版数確認)")
    m = re.search(r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)", b, re.I)
    if m:
        v = m.group(1); product = (product + f" (OpenSSL {v})") if product else f"OpenSSL {v}"
        if re.match(r"1\.0\.1[a-f]?$", v):
            add("CVE-2014-0160", "Heartbleed: メモリ露出で秘密鍵/セッション漏洩(OpenSSL 1.0.1〜1.0.1f)")
    m = re.search(r"Pure-FTPd", b, re.I)
    if m:
        product = product or "Pure-FTPd"
        add("要確認", "Pure-FTPdの版数依存CVE・匿名/弱認証を確認")
    m = re.search(r"Dovecot", b, re.I)
    if m:
        product = product or "Dovecot"
        add("要確認", "Dovecotの版数依存CVE(認証前の処理等)を確認")
    m = re.search(r"Postfix|Sendmail (\d+\.\d+)", b, re.I)
    if m and "sendmail" in b.lower():
        product = product or "Sendmail"
        add("要確認", "Sendmailの旧版はRCE/権限昇格CVEあり。版数確認")
    if re.search(r"Werkzeug/", b, re.I):
        mm = re.search(r"Werkzeug/(\d+\.\d+\.\d+)", b, re.I)
        product = product or (f"Werkzeug {mm.group(1)}" if mm else "Werkzeug")
        add("設定注意", "開発用サーバ(本番非推奨)。debug=Trueならコンソールで任意コード実行の恐れ")
    return {"product": product, "candidates": cands}


def _grab_banner(host: str, port: int) -> tuple:
    """zgrab2-like probe: TCP-connect to host:port and try to grab a banner.
    Returns (is_open, banner_str). Short timeouts keep the scan non-aggressive;
    only the user-supplied target host is probed."""
    try:
        with socket.create_connection((host, port), timeout=0.4) as s:
            s.settimeout(0.5)
            if port in HTTP_PORTS or port in (80, 8080, 8000):
                try:
                    s.sendall(
                        b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n"
                    )
                    raw = s.recv(2048).decode("latin-1", "replace")
                    server, extra = "", []
                    for line in raw.split("\r\n"):
                        low = line.lower()
                        if low.startswith("server:"):
                            server = line.split(":", 1)[1].strip()
                        # version-leaking headers used for CVE candidate matching
                        elif low.startswith("x-powered-by:") or low.startswith("x-jenkins:") \
                                or low.startswith("x-aspnet-version:") or low.startswith("x-generator:"):
                            extra.append(line.strip())
                    banner = ("HTTP " + server) if server else raw.split("\r\n", 1)[0][:80]
                    if extra:
                        banner = (banner + " | " + " ".join(extra))[:180]
                    return True, banner.strip() or "HTTP"
                except OSError:
                    return True, "HTTP"
            if port in (443, 465, 993, 995, 2376, 8443):
                return True, "TLS (encrypted; no plaintext banner)"
            # Non-HTTP: many services greet on connect (SSH/FTP/SMTP/Redis...)
            try:
                raw = s.recv(128).decode("latin-1", "replace").strip()
                return True, raw[:80] if raw else "(open, no banner)"
            except OSError:
                return True, "(open, no banner)"
    except OSError:
        return False, ""


# ---- SMB/MSRPC recon (pure-Python; the enum4linux/smb-protocols analogue) ----
# Only protocol-negotiation packets are sent (no auth, no file access), so it is
# a passive capability probe: which SMB dialects the host offers, whether legacy
# SMBv1 is enabled (the MS17-010 / EternalBlue risk indicator), and whether
# message signing is required. Verified against an impacket SMB server.
_SMB2_DIALECTS = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0",
                  0x0302: "3.0.2", 0x0311: "3.1.1"}


def _smb_recv(sock):
    hdr = sock.recv(4)
    if len(hdr) < 4:
        return b""
    n = struct.unpack(">I", hdr)[0] & 0x1FFFF
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _smb_probe(host: str, port: int = 445, timeout: float = 2.5) -> dict:
    """Return {smbv1, smb2_dialect, signing_required, dialects[]} or {} on error.

    The SMB1 and SMB2 negotiations are independent: a modern host with SMBv1
    disabled may drop/reset the SMBv1-only packet, so an SMB1 failure must NOT
    abort the SMB2 probe (that was a bug that hid dialects on hardened hosts)."""
    out = {"smbv1": None, "smb2_dialect": None, "signing_required": None, "dialects": []}
    # SMB1 negotiate with ONLY the legacy dialect: if the server answers SMB1,
    # SMBv1 is enabled (it cannot silently upgrade to SMB2).
    try:
        body = b"\x02NT LM 0.12\x00"
        hdr = b"\xffSMB\x72" + b"\x00" * 4 + b"\x18\x53\xc8" + b"\x00" * 20
        smb = hdr + b"\x00" + struct.pack("<H", len(body)) + body
        s = socket.create_connection((host, port), timeout)
        s.sendall(struct.pack(">I", len(smb)) + smb)
        r = _smb_recv(s)
        s.close()
        if r[:4] == b"\xffSMB" and len(r) >= 39:
            out["smbv1"] = struct.unpack("<H", r[37:39])[0] != 0xFFFF
        elif r[:4] == b"\xfeSMB":
            out["smbv1"] = False
    except OSError:
        out["smbv1"] = None  # SMBv1 likely disabled/filtered; keep probing SMB2
    # SMB2 negotiate: dialect + signing requirement.
    try:
        dl = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
        b2 = struct.pack("<HHHH", 36, len(dl), 0x0001, 0) + struct.pack("<I", 0)
        b2 += b"\x00" * 16 + struct.pack("<IHH", 0, 0, 0)
        b2 += b"".join(struct.pack("<H", d) for d in dl)
        h2 = b"\xfeSMB" + struct.pack("<H", 64) + b"\x00" * 2 + struct.pack("<I", 0)
        h2 += struct.pack("<HHII", 0, 0, 0, 0) + struct.pack("<Q", 0)
        h2 += struct.pack("<II", 0, 0) + struct.pack("<Q", 0) + b"\x00" * 16
        smb2 = h2 + b2
        s = socket.create_connection((host, port), timeout)
        s.sendall(struct.pack(">I", len(smb2)) + smb2)
        r = _smb_recv(s)
        s.close()
        if r[:4] == b"\xfeSMB" and len(r) >= 72:
            dialect = struct.unpack("<H", r[68:70])[0]
            sec = struct.unpack("<H", r[66:68])[0]
            out["smb2_dialect"] = _SMB2_DIALECTS.get(dialect, hex(dialect))
            out["signing_required"] = bool(sec & 0x0002)
            out["dialects"].append(out["smb2_dialect"])
    except OSError:
        pass
    if out["smbv1"]:
        out["dialects"].insert(0, "SMBv1 (NT LM 0.12)")
    # OS / hostname discovery (smb-os-discovery / enum4linux analogue)
    out.update(_smb_os_discovery(host, port))
    return out


# NTLMSSP Type-1 (NEGOTIATE) with flags incl. NEGOTIATE_VERSION / REQUEST_TARGET.
_NTLM_TYPE1 = (b"NTLMSSP\x00" + struct.pack("<I", 1) + struct.pack("<I", 0xe2088297)
               + struct.pack("<HHI", 0, 0, 0) + struct.pack("<HHI", 0, 0, 0)
               + b"\x06\x01\xb1\x1d\x00\x00\x00\x0f")
_NTLM_AV = {1: "nb_computer", 2: "nb_domain", 3: "dns_computer", 4: "dns_domain"}
# A few well-known Windows build numbers for a friendly OS label.
_WIN_BUILD = {7600: "Windows 7/2008 R2", 7601: "Windows 7/2008 R2 SP1",
              9200: "Windows 8/2012", 9600: "Windows 8.1/2012 R2",
              10240: "Windows 10 1507", 14393: "Windows 10/2016 1607",
              17763: "Windows 10/2019 1809", 19041: "Windows 10 2004",
              19042: "Windows 10 20H2", 19044: "Windows 10 21H2", 19045: "Windows 10 22H2",
              20348: "Windows Server 2022", 22000: "Windows 11 21H2", 22621: "Windows 11 22H2",
              22631: "Windows 11 23H2", 26100: "Windows 11 24H2"}


def _smb_os_discovery(host, port, timeout=2.5):
    """Unauthenticated SMB2 SESSION_SETUP -> NTLMSSP Type-2 CHALLENGE, whose
    TargetInfo AV_PAIRs leak the NetBIOS/DNS computer & domain names and whose
    Version field leaks the OS build. No credentials. Returns {} on failure."""
    try:
        dl = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
        nb = struct.pack("<HHHH", 36, len(dl), 0x0001, 0) + struct.pack("<I", 0)
        nb += b"\x00" * 16 + struct.pack("<IHH", 0, 0, 0)
        nb += b"".join(struct.pack("<H", d) for d in dl)
        nh = b"\xfeSMB" + struct.pack("<H", 64) + b"\x00" * 2 + struct.pack("<I", 0)
        nh += struct.pack("<HHII", 0, 0, 0, 0) + struct.pack("<Q", 0)
        nh += struct.pack("<II", 0, 0) + struct.pack("<Q", 0) + b"\x00" * 16
        neg = nh + nb
        sec_off = 64 + 24
        sb = struct.pack("<HBBIIHHQ", 25, 0, 0x01, 0, 0, sec_off, len(_NTLM_TYPE1), 0) + _NTLM_TYPE1
        sh = b"\xfeSMB" + struct.pack("<H", 64) + b"\x00" * 2 + struct.pack("<I", 0)
        sh += struct.pack("<HHII", 1, 1, 0, 0) + struct.pack("<Q", 1)
        sh += struct.pack("<II", 0, 0) + struct.pack("<Q", 0) + b"\x00" * 16
        ss = sh + sb
        s = socket.create_connection((host, port), timeout)
        s.sendall(struct.pack(">I", len(neg)) + neg)
        _smb_recv(s)
        s.sendall(struct.pack(">I", len(ss)) + ss)
        r = _smb_recv(s)
        s.close()
    except OSError:
        return {}
    i = r.find(b"NTLMSSP\x00\x02\x00\x00\x00")
    if i < 0 or len(r) < i + 48:
        return {}
    out = {}
    flags = struct.unpack("<I", r[i + 20:i + 24])[0]
    ti_len = struct.unpack("<H", r[i + 40:i + 42])[0]
    ti_off = struct.unpack("<I", r[i + 44:i + 48])[0]
    if flags & 0x02000000 and len(r) >= i + 52:
        maj, mi = r[i + 48], r[i + 49]
        build = struct.unpack("<H", r[i + 50:i + 52])[0]
        if maj != 0xFF and build != 0xFFFF and not (maj == 0 and mi == 0):
            label = _WIN_BUILD.get(build)
            out["os"] = (label or f"Windows {maj}.{mi}") + f" (build {build})"
    p, end = i + ti_off, i + ti_off + ti_len
    while p + 4 <= end <= len(r):
        av_id, av_len = struct.unpack("<HH", r[p:p + 4])
        p += 4
        if av_id == 0:
            break
        if av_id in _NTLM_AV:
            out[_NTLM_AV[av_id]] = r[p:p + av_len].decode("utf-16-le", "replace")
        p += av_len
    return out


# Light HTTP fingerprint for open web ports: <title>, Server, and which common
# paths respond. Content discovery (the nikto/gobuster "what is this?" step) so
# the user can tell at a glance what an unknown :8080 actually serves.
_FP_PATHS = ["/robots.txt", "/login", "/admin", "/api", "/.git/HEAD",
             "/swagger", "/actuator", "/wp-login.php"]


def _http_get(host, port, path, method="GET", timeout=0.6):
    """Raw HTTP request; returns (status_int, headers_dict, body_bytes) or None."""
    try:
        with socket.create_connection((host, port), timeout) as s:
            s.settimeout(timeout)
            req = (f"{method} {path} HTTP/1.0\r\nHost: {host}\r\n"
                   "User-Agent: recon-fp\r\nConnection: close\r\n\r\n")
            s.sendall(req.encode())
            buf = b""
            while len(buf) < 8192:
                try:
                    chunk = s.recv(2048)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
            if not buf:
                return None
            head, _, body = buf.partition(b"\r\n\r\n")
            lines = head.decode("latin-1", "replace").split("\r\n")
            try:
                status = int(lines[0].split()[1])
            except (IndexError, ValueError):
                return None
            headers = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            return status, headers, body
    except OSError:
        return None


def _http_fingerprint(host, port):
    """Return {title, server, powered, paths:[{path,status}]} for an HTTP port."""
    fp = {"title": "", "server": "", "powered": "", "paths": []}
    root = _http_get(host, port, "/")
    if root:
        _st, headers, body = root
        fp["server"] = headers.get("server", "")
        fp["powered"] = headers.get("x-powered-by", "")
        m = re.search(rb"<title[^>]*>(.*?)</title>", body[:8192],
                      re.IGNORECASE | re.DOTALL)
        if m:
            fp["title"] = m.group(1).decode("latin-1", "replace").strip()[:80]
    # probe a few common paths; "present" = any status that is not 404/000
    for p in _FP_PATHS:
        r = _http_get(host, port, p, method="HEAD")
        if r and r[0] not in (404, 400, 501):
            fp["paths"].append({"path": p, "status": r[0]})
    return fp


# nuclei-style exposure templates: fetch a path and CONFIRM the exposure by
# matching response content (nuclei's matcher idea), not just a 200 status.
# Read-only GETs to well-known leak locations; no exploitation.
_EXPOSURE_TEMPLATES = [
    {"id": "exposed-dotenv", "path": "/.env", "sev": "crit",
     "regex": [r"(?im)^[A-Z0-9_]*(?:SECRET|KEY|PASSWORD|PASSWD|TOKEN|DB_|AWS_)[A-Z0-9_]*\s*="],
     "ja": ".env 露出(APIキー/DB資格情報の漏洩)", "en": "Exposed .env (secrets/credentials)"},
    {"id": "exposed-git", "path": "/.git/config", "sev": "high",
     "word": ["[core]", "[remote "], "ja": "Gitリポジトリ露出(ソース/履歴/認証情報)",
     "en": "Exposed .git/config (source & history leak)"},
    {"id": "apache-server-status", "path": "/server-status", "sev": "med",
     "word": ["Apache Server Status"], "ja": "mod_status 露出(内部IP/リクエスト情報)",
     "en": "Exposed Apache mod_status"},
    {"id": "spring-actuator-env", "path": "/actuator/env", "sev": "high",
     "word": ["activeProfiles", "propertySources"], "ja": "Spring Actuator /env 露出(設定/秘密情報)",
     "en": "Exposed Spring Actuator /env"},
    {"id": "phpinfo", "path": "/phpinfo.php", "sev": "med",
     "word": ["phpinfo()", "PHP Version"], "ja": "phpinfo 露出(環境変数/パス情報)",
     "en": "Exposed phpinfo"},
    {"id": "swagger-openapi", "path": "/swagger.json", "sev": "low",
     "word": ["\"swagger\"", "\"openapi\""], "ja": "API定義(Swagger/OpenAPI)露出",
     "en": "Exposed Swagger/OpenAPI spec"},
    {"id": "ds-store", "path": "/.DS_Store", "sev": "low",
     "regex": [r"Bud1"], "ja": ".DS_Store 露出(ディレクトリ構成の漏洩)",
     "en": "Exposed .DS_Store (directory listing leak)"},
]


def _run_exposure_scan(host, port):
    """Return a list of confirmed exposures (content-matched) for an HTTP port."""
    hits = []
    for t in _EXPOSURE_TEMPLATES:
        r = _http_get(host, port, t["path"], method="GET")
        if not r or r[0] >= 400:
            continue
        text = r[2].decode("latin-1", "replace")
        matched = any(w in text for w in t.get("word", [])) or \
            any(re.search(rx, text) for rx in t.get("regex", []))
        if matched:
            hits.append({"id": t["id"], "path": t["path"], "sev": t["sev"],
                         "note": t["ja"], "note_en": t["en"], "status": r[0]})
    return hits


def _zap_passive(host, port, is_tls=False):
    """OWASP ZAP passive-scan analogue: inspect response headers of GET / for
    missing security headers and insecure cookie flags. Observation only (no
    payloads) -- these are hardening gaps, reported as warnings."""
    r = _http_get(host, port, "/", method="GET")
    if not r:
        return []
    h = r[1]
    issues = []
    if "content-security-policy" not in h:
        issues.append({"sev": "med", "ja": "CSPなし(XSS緩和ヘッダ欠如)",
                       "en": "Missing Content-Security-Policy"})
    if "x-frame-options" not in h and "content-security-policy" not in h:
        issues.append({"sev": "med", "ja": "クリックジャッキング対策なし(X-Frame-Options)",
                       "en": "Missing X-Frame-Options (clickjacking)"})
    if h.get("x-content-type-options", "").lower() != "nosniff":
        issues.append({"sev": "low", "ja": "MIMEスニッフィング対策なし(X-Content-Type-Options)",
                       "en": "Missing X-Content-Type-Options: nosniff"})
    if "referrer-policy" not in h:
        issues.append({"sev": "low", "ja": "Referrer-Policyなし(リファラ漏洩)",
                       "en": "Missing Referrer-Policy"})
    if is_tls and "strict-transport-security" not in h:
        issues.append({"sev": "med", "ja": "HSTSなし(TLSダウングレードリスク)",
                       "en": "Missing Strict-Transport-Security"})
    sc = h.get("set-cookie", "")
    if sc:
        low = sc.lower()
        if "httponly" not in low:
            issues.append({"sev": "med", "ja": "Cookie HttpOnlyなし(XSSでCookie窃取可)",
                           "en": "Cookie without HttpOnly"})
        if is_tls and "secure" not in low:
            issues.append({"sev": "low", "ja": "Cookie Secureなし",
                           "en": "Cookie without Secure"})
    return issues


_SPIDER_STATIC = re.compile(r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|map|pdf)(?:\?|$)", re.I)


_SPIDER_SEEDS = ["/", "/index.html", "/home", "/login", "/search", "/app",
                 "/dashboard", "/admin", "/api"]


def _spider(host, port, max_pages=12, max_depth=2, seeds=None):
    """Lightweight same-host crawler (OWASP ZAP spider analogue): BFS from '/'
    plus common/forced-browse seeds, extracting links / form inputs / query
    parameters to discover attack surface. Server-rendered HTML only (no JS);
    bounded page/depth budget."""
    seen, pages, params, forms = set(), [], set(), []
    queue = [(s, 0) for s in dict.fromkeys(_SPIDER_SEEDS + list(seeds or []))]
    link_re = re.compile(r'(?:href|src|action)\s*=\s*["\']([^"\']+)["\']', re.I)
    form_re = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.DOTALL)
    name_re = re.compile(r'name\s*=\s*["\']([^"\']+)["\']', re.I)
    action_re = re.compile(r'action\s*=\s*["\']([^"\']*)["\']', re.I)
    while queue and len(pages) < max_pages:
        path, depth = queue.pop(0)
        key = path.split("#")[0]
        if key in seen:
            continue
        seen.add(key)
        r = _http_get(host, port, path, method="GET")
        if not r or r[0] >= 400:
            continue
        pages.append(path)
        body = r[2].decode("latin-1", "replace")
        # record query params on this URL
        if "?" in path:
            for kv in path.split("?", 1)[1].split("&"):
                if "=" in kv:
                    params.add(kv.split("=", 1)[0])
        # forms + their input names
        for attrs, inner in form_re.findall(body):
            am = action_re.search(attrs)
            inputs = sorted(set(name_re.findall(inner)))
            if inputs:
                forms.append({"action": (am.group(1) if am else path) or path, "inputs": inputs})
                params.update(inputs)
        # follow same-host links
        if depth < max_depth:
            for href in link_re.findall(body):
                if href.startswith(("http://", "https://", "//", "mailto:", "javascript:", "#", "data:")):
                    continue
                np = href if href.startswith("/") else "/" + href.lstrip("./")
                base = np.split("?", 1)[0]
                if "?" in np:
                    for kv in np.split("?", 1)[1].split("&"):
                        if "=" in kv:
                            params.add(kv.split("=", 1)[0])
                if _SPIDER_STATIC.search(base) or base.split("#")[0] in seen:
                    continue
                queue.append((np, depth + 1))
    # dedupe forms
    uniq, seenf = [], set()
    for f in forms:
        sig = f["action"] + "|" + ",".join(f["inputs"])
        if sig not in seenf:
            seenf.add(sig); uniq.append(f)
    return {"pages": len(pages), "paths": pages[:20], "params": sorted(params)[:20],
            "forms": uniq[:8]}


# Lightweight ffuf x AI: a SMALL, context-aware candidate list (not a brute-force
# wordlist). The built-in seed makes it work offline; an LLM (when attached) adds
# framework-specific guesses on top. Only paths that really exist are reported.
_DISCOVERY_SEED = [
    # ~100 curated common paths (a tiny SecLists-style list, NOT a brute-force
    # wordlist of thousands). Auth / API / admin / config-secrets / backup / info
    # / files-dirs / framework, plus this repo's sqli-lab endpoints so an offline
    # run also surfaces real hits.
    # --- root / common ---
    "/", "/index.php", "/index.html", "/home", "/dashboard", "/portal", "/main",
    # --- auth ---
    "/login", "/logout", "/register", "/signup", "/signin", "/auth", "/oauth/token",
    "/sso", "/reset", "/forgot", "/password/reset", "/account", "/profile", "/user",
    "/users",
    # --- admin / management ---
    "/admin", "/admin/login", "/admin/dashboard", "/administrator", "/manager",
    "/management", "/console", "/phpmyadmin", "/adminer", "/wp-admin", "/wp-login.php",
    "/cpanel",
    # --- api ---
    "/api", "/api/v1", "/api/v2", "/api/users", "/api/user", "/api/admin",
    "/api/login", "/api/health", "/api/status", "/api/docs", "/graphql", "/rest",
    "/swagger.json", "/swagger-ui", "/openapi.json", "/v1", "/v2",
    # --- config / secrets ---
    "/.env", "/.env.local", "/.env.bak", "/config", "/config.json", "/config.yaml",
    "/config.php", "/settings.py", "/appsettings.json", "/web.config", "/.git/config",
    "/.gitignore", "/.svn/entries", "/.htaccess", "/credentials", "/secrets.json",
    # --- backup / dump ---
    "/backup", "/backup.zip", "/backup.sql", "/db.sqlite3", "/database.sql",
    "/dump.sql", "/data.json", "/export",
    # --- info / health / debug ---
    "/health", "/healthz", "/status", "/metrics", "/ping", "/version", "/info",
    "/debug", "/actuator", "/actuator/health", "/actuator/env", "/server-status",
    "/server-info",
    # --- files / dirs ---
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/static",
    "/static/js", "/static/css", "/assets", "/uploads", "/files", "/logs", "/test",
    "/tests", "/dev", "/old", "/tmp",
    # --- framework debug / tooling ---
    "/__debug__", "/_profiler", "/telescope", "/horizon",
    # --- this repo's sqli-lab endpoints ---
    "/diag", "/file", "/render", "/calc", "/catalog", "/search", "/fetch",
]


def _mock_discovery_candidates(fp: dict, observed) -> list:
    """Offline stand-in for an LLM's proposal: a deterministic, context-aware
    set of ~15 framework-specific candidate paths, so the built-in mock run can
    demonstrate the 'LLM proposes paths' behaviour (shown as 'mock-LLM')."""
    srv = ((fp or {}).get("server") or "").lower()
    cands = ["/admin/login", "/admin/dashboard", "/api/v1/users", "/api/v1/login",
             "/api/health", "/oauth/token", "/config.yaml", "/.env.local",
             "/db.sqlite3", "/backup.sql"]
    if "werkzeug" in srv or "flask" in srv:
        cands += ["/console", "/__debug__", "/static/js/app.js", "/settings.py"]
    if "express" in srv or "node" in srv:
        cands += ["/graphql", "/api/admin", "/package.json"]
    for p in observed or []:
        if p.startswith("/login"):
            cands += ["/login/admin", "/password/reset"]
    return cands[:15]


def _seed_candidates(fp: dict, observed) -> list:
    cands = list(_DISCOVERY_SEED)
    srv = ((fp or {}).get("server") or "").lower()
    if "werkzeug" in srv or "flask" in srv:
        cands += ["/console", "/shutdown", "/static/"]
    if "express" in srv or "node" in srv:
        cands += ["/graphql", "/api/admin"]
    for p in observed or []:
        if p.startswith("/login"):
            cands += ["/reset", "/forgot", "/register"]
        if p.startswith("/api"):
            cands += ["/api/v1", "/api/admin"]
    out = []
    for c in cands:
        if c not in out:
            out.append(c)
    return out


def _llm_candidates(fp: dict, observed, llm_cfg: dict) -> list:
    """Best-effort: ask the attached LLM for a few framework-specific candidate
    paths given the fingerprint. Returns [] on any problem (never breaks recon)."""
    base = (llm_cfg or {}).get("llm_base")
    if not base:
        return []
    prompt = ("You are assisting an authorized web content-discovery step. Given this "
              "fingerprint, list up to 15 likely-interesting URL paths to probe "
              "(admin/API/backup/config/framework routes). Reply ONLY a JSON array of "
              "path strings starting with '/'. Fingerprint: "
              f"server={(fp or {}).get('server','')}, title={(fp or {}).get('title','')}, "
              f"observed_paths={list(observed or [])[:12]}")
    try:
        resp = requests.post(
            base.rstrip("/") + "/chat/completions",
            headers={"Authorization": f"Bearer {llm_cfg.get('api_key') or 'x'}"},
            json={"model": llm_cfg.get("model") or "", "stream": False,
                  "messages": [{"role": "user", "content": prompt}]},
            timeout=float(llm_cfg.get("timeout") or 20))
        resp.raise_for_status()
        txt = resp.json()["choices"][0]["message"].get("content") or ""
        m = re.search(r"\[.*\]", txt, re.S)
        arr = json.loads(m.group(0)) if m else []
        return [p for p in arr if isinstance(p, str) and p.startswith("/")][:15]
    except Exception:
        return []


def _ai_guided_discovery(host: str, port: int, fp: dict, observed,
                         llm_cfg: dict | None = None, cap: int = 120) -> dict:
    """Probe a curated ~100-path candidate list against the target and return
    existing paths (non-404). Still NOT a brute-force wordlist (hundreds of
    thousands); the seed is ~100 common paths and the LLM/mock adds a handful of
    framework-specific guesses. Probed concurrently so it stays fast."""
    cands = _seed_candidates(fp, observed)
    src = "seed"
    extra = []
    if llm_cfg and llm_cfg.get("mock"):
        extra, src = _mock_discovery_candidates(fp, observed), "mock"
    elif llm_cfg and llm_cfg.get("llm_base"):
        extra, src = _llm_candidates(fp, observed, llm_cfg), "llm"
    for c in extra:
        if c not in cands:
            cands.append(c)
    if not extra and src != "seed":
        src = "seed"  # the LLM/mock added nothing usable -> seed only
    cands = cands[:cap]
    base = f"http://{host}:{port}"

    def _probe(path):
        try:
            # LLM-suggested paths go through the same target-scope guard as the agent
            r = requests.get(build_target_url(base, path), timeout=1.5, allow_redirects=False)
        except (requests.RequestException, ScopeError):
            return None
        return {"path": path, "status": r.status_code} if r.status_code != 404 else None

    import concurrent.futures as _cf
    found = []
    with _cf.ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(_probe, cands):
            if res is not None:
                found.append(res)
    found.sort(key=lambda x: x["path"])
    return {"discovery": found, "src": src, "probed": len(cands)}


# --- AI-guided PARAMETER discovery (Arjun-like): the sibling of path discovery.
# Guess hidden query-parameter NAMES, probe them, and keep only the ones the app
# actually reads (the response changes vs a baseline). Not a brute-force wordlist.
_PARAM_SEED = [
    "id", "user", "username", "uid", "token", "auth", "api_key", "apikey", "key",
    "debug", "admin", "test", "redirect", "redirect_uri", "next", "return", "callback",
    "url", "file", "filename", "path", "dir", "page", "p", "q", "query", "search", "s",
    "keyword", "name", "email", "password", "pass", "pwd", "action", "act", "cmd",
    "exec", "command", "type", "format", "lang", "view", "template", "tpl", "include",
    "mode", "sort", "order", "limit", "offset", "data", "json", "filter", "ref",
    "host", "target", "expr",
]
_PARAM_PROBE = "ptxai9173"  # a distinctive value to detect reflection


def _mock_param_candidates(fp: dict, observed) -> list:
    srv = ((fp or {}).get("server") or "").lower()
    c = ["secret", "config", "role", "privilege", "impersonate", "preview", "draft"]
    if "werkzeug" in srv or "flask" in srv:
        c += ["tpl", "template", "expr", "host"]
    return c[:12]


def _llm_param_names(fp: dict, path: str, observed, llm_cfg: dict) -> list:
    base = (llm_cfg or {}).get("llm_base")
    if not base:
        return []
    prompt = ("Authorized parameter-discovery step. For the endpoint "
              f"'{path}' on a server '{(fp or {}).get('server','')}', list up to 12 "
              "likely hidden query-parameter NAMES to probe. Reply ONLY a JSON array "
              "of bare parameter name strings (no '/').")
    try:
        resp = requests.post(
            base.rstrip("/") + "/chat/completions",
            headers={"Authorization": f"Bearer {llm_cfg.get('api_key') or 'x'}"},
            json={"model": llm_cfg.get("model") or "", "stream": False,
                  "messages": [{"role": "user", "content": prompt}]},
            timeout=float(llm_cfg.get("timeout") or 20))
        resp.raise_for_status()
        txt = resp.json()["choices"][0]["message"].get("content") or ""
        m = re.search(r"\[.*\]", txt, re.S)
        arr = json.loads(m.group(0)) if m else []
        return [p for p in arr if isinstance(p, str) and p and "/" not in p][:12]
    except Exception:
        return []


def _ai_guided_params(host: str, port: int, paths, fp: dict, observed,
                      llm_cfg: dict | None = None, max_paths: int = 5,
                      cap: int = 60) -> dict:
    """For a few live endpoints, probe candidate parameter names and keep the ones
    the app actually reads (response differs from a no-param baseline, or the probe
    value is reflected). Returns per-endpoint effective params. Concurrent + bounded."""
    import concurrent.futures as _cf
    names = list(_PARAM_SEED)
    src = "seed"
    extra = []
    if llm_cfg and llm_cfg.get("mock"):
        extra, src = _mock_param_candidates(fp, observed), "mock"
    elif llm_cfg and llm_cfg.get("llm_base"):
        extra, src = _llm_param_names(fp, (paths or ["/"])[0], observed, llm_cfg), "llm"
    for n in extra:
        if n not in names:
            names.append(n)
    if not extra and src != "seed":
        src = "seed"
    names = names[:cap]
    base = f"http://{host}:{port}"
    results = []
    for path in list(paths or ["/"])[:max_paths]:
        try:
            path_url = build_target_url(base, path)
            b = requests.get(path_url, timeout=1.5, allow_redirects=False)
        except (requests.RequestException, ScopeError):
            continue
        b_len, b_status = len(b.text or ""), b.status_code

        def _probe(name):
            try:
                r = requests.get(path_url, params={name: _PARAM_PROBE},
                                 timeout=1.5, allow_redirects=False)
            except requests.RequestException:
                return None
            body = r.text or ""
            reflected = _PARAM_PROBE in body
            changed = (r.status_code != b_status) or (abs(len(body) - b_len) > 16)
            return name if (reflected or changed) else None

        eff = []
        with _cf.ThreadPoolExecutor(max_workers=12) as ex:
            for res in ex.map(_probe, names):
                if res is not None:
                    eff.append(res)
        if eff:
            results.append({"path": path, "params": sorted(eff)})
    return {"params": results, "src": src, "probed": len(names)}


def _run_recon(target: str, port_sink=None, llm_cfg: dict | None = None) -> dict:
    """Recon stage: scan the target host's common ports and build a port map
    with per-port risk. Emits each port result via port_sink (for live SSE).
    llm_cfg (optional): attaches AI-guided content discovery on the target port."""
    host = urlparse(target).hostname or "127.0.0.1"
    ports = []
    total = len(PORT_PROFILE)
    target_port = urlparse(target).port or 5000
    for i, (port, (svc, level, desc_ja, desc_en)) in enumerate(PORT_PROFILE.items()):
        is_open, banner = _grab_banner(host, port)
        rec = {
            "port": port, "open": is_open, "service": svc, "level": level,
            "banner": banner, "desc": desc_ja, "desc_en": desc_en,
            # "the real tools you'd reach for" on this port (external; not run here)
            "tools": PORT_TOOLS.get(port),
        }
        if is_open:
            cve = _banner_cve(banner)
            rec["product"] = cve["product"]
            rec["cve"] = cve["candidates"]
            # investigation note: the agent actively tests only the lab target
            # port; other open ports get a passive banner-version CVE check.
            if port == target_port:
                rec["probe"] = "能動検査: エージェントがSQLi/cmdi/traversal等を実行(攻撃対象)"
                rec["probe_en"] = "Active test: agent runs SQLi/cmdi/traversal (the lab target)"
            elif cve["candidates"]:
                rec["probe"] = "追加検査: バナー版数から既知CVE候補を突合(能動攻撃は未実施・要確認)"
                rec["probe_en"] = "Passive: banner-version CVE candidates (not actively exploited; confirm)"
            else:
                rec["probe"] = "追加検査: 既知CVE候補なし(能動攻撃は未実施)"
                rec["probe_en"] = "Passive: no CVE candidate from banner (not actively exploited)"
            # SMB/MSRPC: run the pure-Python SMB negotiate probe (enum4linux-ng /
            # smb-protocols analogue) and surface dialects + the EternalBlue risk.
            if port in (139, 445):
                smb = _smb_probe(host, port)
                if smb and smb.get("dialects"):
                    rec["smb"] = smb
                    bits = []
                    host_bits = []
                    if smb.get("nb_computer") or smb.get("dns_computer"):
                        host_bits.append("ホスト名: " + (smb.get("dns_computer") or smb.get("nb_computer")))
                    if smb.get("nb_domain") or smb.get("dns_domain"):
                        host_bits.append("ドメイン: " + (smb.get("dns_domain") or smb.get("nb_domain")))
                    if smb.get("os"):
                        host_bits.append("OS: " + smb["os"])
                    if smb.get("dialects"):
                        bits.append("対応: " + ", ".join(smb["dialects"]))
                    if smb.get("smbv1"):
                        bits.append("SMBv1 有効=MS17-010/EternalBlue の危険指標")
                    if smb.get("signing_required") is False:
                        bits.append("署名要求なし=中継攻撃リスク")
                    rec["probe"] = "能動検査(SMB): " + " / ".join(host_bits + bits)
                    bits_en = []
                    if smb.get("dialects"):
                        bits_en.append("dialects: " + ", ".join(smb["dialects"]))
                    if smb.get("smbv1"):
                        bits_en.append("SMBv1 enabled = MS17-010/EternalBlue risk")
                    if smb.get("signing_required") is False:
                        bits_en.append("signing not required = relay risk")
                    rec["probe_en"] = "Active (SMB): " + " / ".join(host_bits + bits_en)
                    # Link the SMB findings to named CVEs (the banner has none for
                    # SMB, so attach here). SMBv1 is the classic EternalBlue family.
                    smb_cves = []
                    if smb.get("smbv1"):
                        smb_cves.append("CVE-2017-0144（MS17-010 EternalBlue: SMBv1 RCE / Windows）")
                        smb_cves.append("CVE-2017-7494（SambaCry: Linux Samba の SMB 共有書込→RCE・要版数確認）")
                    if smb.get("signing_required") is False:
                        smb_cves.append("要確認（SMB署名なし=NTLMリレー攻撃が可能・CVEではなく設定不備）")
                    if smb_cves:
                        rec["cve"] = (rec.get("cve") or []) + smb_cves
                    # SMBv1 enabled is a concrete high-severity exposure.
                    if smb.get("smbv1") and rec["level"] != "crit":
                        rec["level"] = "high"
            # HTTP fingerprint (title / Server / live paths) so an unknown web
            # port like :8080 is identifiable at a glance.
            if port in HTTP_PORTS:
                fp = _http_fingerprint(host, port)
                if fp.get("title") or fp.get("server") or fp.get("paths"):
                    rec["fp"] = fp
                # OWASP ZAP passive-scan analogue: missing security headers /
                # insecure cookie flags (hardening gaps, observation only).
                passive = _zap_passive(host, port, is_tls=(port in (443, 8443)))
                if passive:
                    rec["passive"] = passive
                # nuclei-style exposure templates (content-matched leaks)
                exposures = _run_exposure_scan(host, port)
                if exposures:
                    rec["exposures"] = exposures
                    worst_exp = max((e["sev"] for e in exposures),
                                    key=lambda l: {"crit": 3, "high": 2, "med": 1, "low": 0}.get(l, 0))
                    if {"crit": 3, "high": 2, "med": 1, "low": 0}.get(worst_exp, 0) > \
                       {"crit": 3, "high": 2, "med": 1, "info": 0, "low": 0}.get(rec["level"], 0):
                        rec["level"] = worst_exp
                # Spider (ZAP spider analogue): crawl the app under test to
                # discover paths/params/forms = the attack surface. Target only.
                if port == target_port:
                    seeds = [x["path"] for x in rec.get("fp", {}).get("paths", [])]
                    sp = _spider(host, port, seeds=seeds)
                    if sp.get("pages"):
                        rec["spider"] = sp
                    # AI-guided lightweight content discovery (ffuf x AI): a small
                    # context-aware candidate list, probed for real. Seed works
                    # offline; the attached LLM adds framework-specific guesses.
                    disc = _ai_guided_discovery(host, port, rec.get("fp", {}),
                                                seeds, llm_cfg=llm_cfg)
                    if disc.get("discovery"):
                        rec["discovery"] = disc["discovery"]
                        rec["discovery_src"] = disc["src"]
                    # AI-guided PARAMETER discovery (Arjun-like) on the live
                    # endpoints just found: which hidden params does the app read?
                    live = [d["path"] for d in disc.get("discovery", [])
                            if d["status"] in (200, 401, 403, 500)]
                    prm = _ai_guided_params(host, port, live or ["/"],
                                            rec.get("fp", {}), seeds, llm_cfg=llm_cfg)
                    if prm.get("params"):
                        rec["params"] = prm["params"]
                        rec["params_src"] = prm["src"]
        ports.append(rec)
        if port_sink is not None:
            port_sink(rec, i + 1, total)
    open_ports = [p for p in ports if p["open"]]
    # Highest-severity open port drives the stage's outcome colour.
    order = {"crit": 3, "high": 2, "med": 1, "info": 0}
    worst = max((p["level"] for p in open_ports), key=lambda l: order.get(l, 0),
                default="info")
    n = len(open_ports)
    return {
        "kind": "recon", "scenario_key": RECON_KEY, "stage": RECON_STAGE,
        "host": host, "ports": ports, "open_count": n, "worst_level": worst,
        "outcome": f"{n}ポート開放", "outcome_en": f"{n} ports open",
    }


# --- Cairn-style Fact-Intent knowledge graph (persistent memory) -------------
# Absorbed from Cairn: Cairn's "memory" is a server-side Fact-Intent graph that
# accumulates across worker ticks. Here we keep a lightweight JSON graph on disk,
# keyed by target host, that accumulates recon facts (open ports) and exploit
# facts (findings) across runs, so repeated runs build up remembered knowledge.
MEMORY_PATH = os.path.join(HERE, "agent_memory.json")
MEMORY_LOCK = threading.Lock()


def _load_memory() -> dict:
    try:
        with open(MEMORY_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _build_and_persist_graph(target: str, runs: list) -> dict:
    """Merge this batch's facts into the on-disk memory for the target host and
    return the accumulated Fact-Intent graph (host -> ports -> findings ->
    outcomes)."""
    host = urlparse(target).hostname or "127.0.0.1"
    with MEMORY_LOCK:
        mem = _load_memory()
        node = mem.setdefault(host, {"runs": 0, "ports": {}, "findings": {}})
        node["runs"] = node.get("runs", 0) + 1
        for run in runs:
            if run.get("kind") == "recon":
                for p in run.get("ports", []):
                    if p.get("open"):
                        prev = node["ports"].get(str(p["port"]), {})
                        rec = {
                            "service": p["service"], "level": p["level"],
                        }
                        # Keep the banner-derived CVE candidates + product so the
                        # exported report's enrichment stage can prioritise them.
                        # Preserve any previously-stored candidates if this run
                        # grabbed none (e.g. a later banner-less reconnect).
                        cands = p.get("cve") or prev.get("cve") or []
                        if cands:
                            rec["cve"] = cands
                        prod = p.get("product") or prev.get("product") or ""
                        if prod:
                            rec["product"] = prod
                        node["ports"][str(p["port"])] = rec
            elif run.get("finding") and not run.get("weak"):
                node["findings"][run["scenario_key"]] = {
                    "title": run["finding"].get("title", ""),
                    "severity": run["finding"].get("severity", ""),
                    "stage": run.get("stage", run["scenario_key"]),
                    "outcome": run.get("outcome", ""),
                    "outcome_en": run.get("outcome_en", ""),
                    # keep the real request/response evidence so the exported
                    # report can quote it (truncated to keep memory small).
                    "evidence": (run["finding"].get("evidence", "") or "")[:900],
                }
        try:
            with open(MEMORY_PATH, "w", encoding="utf-8") as f:
                json.dump(mem, f, ensure_ascii=False, indent=2)
        except OSError:
            pass
        ports = [{"port": int(k), **v} for k, v in sorted(
            node["ports"].items(), key=lambda kv: int(kv[0]))]
        findings = [{"key": k, **v} for k, v in node["findings"].items()]
        return {
            "host": host, "runs": node["runs"], "ports": ports,
            "findings": findings, "fact_count": len(ports) + len(findings),
            # Cairn-style correlation layer over the Strix-style facts above:
            # chain individual findings into combined multi-step attack paths.
            "killchains": _derive_killchains(host, ports, findings),
        }


# Severity ranking for ordering/standing-out.
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "": 0}

# Framework mapping (absorbed from CAI/METATRON/PentestGPT reporting + Strix's
# coverage/threat-model tools): tag every class with OWASP Top 10 (2021) + CWE,
# so findings and the exported report map to industry frameworks.
CLASS_FRAMEWORK = {
    "single": ("A03:2021-Injection", "CWE-89"),
    "8patterns": ("A03:2021-Injection", "CWE-89"),
    "sqli": ("A03:2021-Injection", "CWE-89"),
    "cmdi": ("A03:2021-Injection", "CWE-78"),
    "ssti": ("A03:2021-Injection", "CWE-1336"),
    "code_injection": ("A03:2021-Injection", "CWE-94"),
    "traversal": ("A01:2021-Broken Access Control", "CWE-22"),
    "xss": ("A03:2021-Injection", "CWE-79"),
    "ssrf": ("A10:2021-SSRF", "CWE-918"),
    "open_redirect": ("A01:2021-Broken Access Control", "CWE-601"),
    "header_injection": ("A03:2021-Injection", "CWE-113"),
    "mail_header_injection": ("A03:2021-Injection", "CWE-93"),
    "mass_assignment": ("A08:2021-Software and Data Integrity Failures", "CWE-915"),
    "account_enum": ("A07:2021-Identification and Authentication Failures", "CWE-204"),
    "clickjacking": ("A05:2021-Security Misconfiguration", "CWE-1021"),
    "deserialize": ("A08:2021-Software and Data Integrity Failures", "CWE-502"),
    "second_order": ("A03:2021-Injection", "CWE-89"),
    "idor": ("A01:2021-Broken Access Control", "CWE-639"),
    "csrf": ("A01:2021-Broken Access Control", "CWE-352"),
    "fixation": ("A07:2021-Identification and Authentication Failures", "CWE-384"),
}

# Map a resolved 2021 OWASP tag to its OWASP Top 10:2025 equivalent (2025 is
# mostly a renumber/rename; SSRF is folded into Broken Access Control). Only the
# categories this PoC can actually exercise are listed; A06/A09 (insecure design,
# logging) are not attacker-observable and are intentionally omitted.
OWASP_25 = {
    "A01:2021-Broken Access Control": "A01:2025-Broken Access Control",
    "A03:2021-Injection": "A05:2025-Injection",
    "A05:2021-Security Misconfiguration": "A02:2025-Security Misconfiguration",
    "A07:2021-Identification and Authentication Failures": "A07:2025-Authentication Failures",
    "A08:2021-Software and Data Integrity Failures": "A08:2025-Software or Data Integrity Failures",
    "A10:2021-SSRF": "A01:2025-Broken Access Control (SSRF folded in)",
}


# One-line explanations of what each OWASP Top 10 (2021) category means.
OWASP_DESC = {
    "A01:2021-Broken Access Control": "認可の不備。ログイン済みでも本来触れないデータ/操作に到達できてしまう脆弱性の総称(Top10の1位)",
    "A03:2021-Injection": "ユーザー入力が検証されずSQL/OSコマンド/HTML等の“命令”として解釈される脆弱性の総称(3位)",
    "A05:2021-Security Misconfiguration": "安全でない初期設定・不要機能・セキュリティヘッダー欠如などの設定不備(5位)",
    "A07:2021-Identification and Authentication Failures": "認証・セッション管理の不備(本人確認/セッションの弱さ)(7位)",
    "A08:2021-Software and Data Integrity Failures": "ソフト/データの完全性検証の欠如(安全でないデシリアライズ等)(8位)",
    "A10:2021-SSRF": "サーバーに意図しないリクエストを送らせる脆弱性(10位)",
}
OWASP_DESC_EN = {
    "A01:2021-Broken Access Control": "missing authorization: a logged-in user reaches data/actions they shouldn't (Top 10 #1)",
    "A03:2021-Injection": "untrusted input interpreted as SQL/OS/HTML commands (#3)",
    "A05:2021-Security Misconfiguration": "insecure defaults, extra features, missing security headers (#5)",
    "A07:2021-Identification and Authentication Failures": "weak authentication / session management (#7)",
    "A08:2021-Software and Data Integrity Failures": "missing integrity checks, e.g. unsafe deserialization (#8)",
    "A10:2021-SSRF": "server coerced into sending unintended requests (#10)",
}
# One-line explanations of each CWE id used.
CWE_DESC = {
    "CWE-89": "SQLインジェクション: 入力をSQL文に直接連結してしまう弱点",
    "CWE-78": "OSコマンドインジェクション: 入力をシェルコマンドに連結してしまう弱点",
    "CWE-1336": "SSTI(テンプレートインジェクション): 入力をテンプレートとして評価し任意コード実行に至る弱点",
    "CWE-94": "コードインジェクション: 入力をeval等でコードとして実行してしまう弱点",
    "CWE-22": "パストラバーサル: ../等で公開範囲外のファイルにアクセスできる弱点",
    "CWE-79": "クロスサイトスクリプティング(XSS): 入力を無害化せずHTMLに出力する弱点",
    "CWE-918": "SSRF: サーバーが任意URLへリクエストしてしまう弱点",
    "CWE-601": "オープンリダイレクト: 未検証の転送先URLへ飛ばしてしまう弱点",
    "CWE-113": "HTTPレスポンス分割: ヘッダーにCR/LFを注入される弱点",
    "CWE-93": "CRLFインジェクション: 改行注入で追加ヘッダー等を混入される弱点",
    "CWE-915": "マスアサインメント: 意図しないフィールドまで一括で束縛してしまう弱点",
    "CWE-204": "応答差による情報露出: 応答の違いで内部状態(存在有無)が分かる弱点",
    "CWE-1021": "UIリドレス(クリックジャッキング): フレーム制御が無く重ね表示される弱点",
    "CWE-502": "安全でないデシリアライズ: 信頼できないデータを復元して実行される弱点",
    "CWE-639": "IDOR/認可バイパス: 識別子の操作で他リソースを参照できる弱点",
    "CWE-352": "CSRF: リクエストの正当性(本人の意図)を検証しない弱点",
    "CWE-384": "セッション固定: ログイン時にセッションIDを再発行しない弱点",
}
CWE_DESC_EN = {
    "CWE-89": "SQL injection: input concatenated straight into SQL",
    "CWE-78": "OS command injection: input concatenated into a shell command",
    "CWE-1336": "SSTI: input evaluated as a template, leading to code execution",
    "CWE-94": "Code injection: input executed as code via eval and similar",
    "CWE-22": "path traversal: ../ reaches files outside the public dir",
    "CWE-79": "cross-site scripting: input written into HTML unescaped",
    "CWE-918": "SSRF: server makes requests to an attacker-chosen URL",
    "CWE-601": "open redirect: redirects to an unvalidated target URL",
    "CWE-113": "HTTP response splitting: CR/LF injected into headers",
    "CWE-93": "CRLF injection: newline injects extra headers",
    "CWE-915": "mass assignment: binds fields the caller shouldn't control",
    "CWE-204": "observable response discrepancy: responses leak internal state",
    "CWE-1021": "UI redress / clickjacking: no frame-control headers",
    "CWE-502": "unsafe deserialization: untrusted data restored/executed",
    "CWE-639": "IDOR: swapping an id reaches another user's resource",
    "CWE-352": "CSRF: request legitimacy (user intent) is not verified",
    "CWE-384": "session fixation: session id not reissued at login",
}
# Per-class "how it leaks" mechanism, an example payload, and a fix direction.
CLASS_DETAIL = {
    "8patterns": {
        "mech": "`username`に `' OR '1'='1' --` を入れると、WHERE句の文字列クォートが閉じて条件が常に真になり、パスワード照合が無効化される(認証バイパス)。さらに `' UNION SELECT username, password, 1 FROM users --` のようにUNIONを繋ぐと、`users`テーブルの平文パスワードを検索結果に混ぜて丸ごと抽出できる。これがDB全漏洩の経路。",
        "mech_en": "`' OR '1'='1' --` closes the quote and makes the WHERE clause always true (auth bypass); a `UNION SELECT username,password,1 FROM users --` then folds the users table's plaintext passwords into the result.",
        "payload": "' UNION SELECT username, password, 1 FROM users --",
        "fix": "SQLとデータを分離するパラメータ化クエリ(プレースホルダ)を使う。文字列連結でSQLを組み立てない。入力の型検証。",
        "fix_en": "Use parameterized queries; never build SQL by string concatenation; validate input types.",
    },
    "cmdi": {
        "mech": "診断機能が入力をそのままシェルに渡すため、`; whoami` のようにコマンド区切りを付けると任意のOSコマンドが実行される。`whoami` が root を返す=サーバー権限で何でも実行でき、ファイル奪取・横展開・バックドア常駐まで繋がる。",
        "mech_en": "The diag endpoint passes input to a shell, so `; whoami` runs arbitrary OS commands; whoami returning root means full server-level execution.",
        "payload": "; whoami",
        "fix": "シェルを介さず引数配列でAPI実行する。入力のallowlist化、シェルメタ文字(;|&$`)の排除。",
        "fix_en": "Execute via an argument array (no shell); allowlist input; strip shell metacharacters.",
    },
    "traversal": {
        "mech": "ファイル名に `../` を重ねると公開ディレクトリの外へ出られ、`/etc/passwd` やアプリのソース・設定ファイルを読める。そこからDB接続情報や秘密鍵が漏れ、次の攻撃の足がかりになる。",
        "mech_en": "Stacking `../` escapes the public dir to read /etc/passwd, app source and config, leaking DB creds and keys.",
        "payload": "../../../../../../etc/passwd",
        "fix": "パスを正規化(realpath)してから公開ディレクトリ配下か検証する。ファイル名のallowlist。",
        "fix_en": "Canonicalize the path (realpath) and confirm it stays under the public dir; allowlist filenames.",
    },
    "xss": {
        "mech": "検索語 `q` がエスケープされずHTMLに反映されるため、`<script>...</script>` を仕込んだURLを被害者に踏ませると、そのスクリプトが被害者のブラウザで実行される。Cookie/セッションの窃取や画面改ざんに繋がる。",
        "mech_en": "`q` is reflected into HTML unescaped, so a crafted URL runs the attacker's `<script>` in the victim's browser.",
        "payload": "<script>alert(document.cookie)</script>",
        "fix": "出力時にHTMLエスケープする。Content-Security-Policy(CSP)を設定する。",
        "fix_en": "HTML-escape on output; set a Content-Security-Policy.",
    },
    "ssrf": {
        "mech": "サーバーが `url=` の指すURLをそのまま取得するため、外部からは届かない内部アドレス(クラウドのメタデータ等)を指定させると、サーバーを踏み台に内部の秘密鍵を読み出せる。クラウド認証情報の奪取→内部横展開へ。",
        "mech_en": "The server fetches whatever `url=` points to, so an internal metadata address is reachable through it, leaking the internal secret key.",
        "payload": "url=http://127.0.0.1:5001/latest/meta-data/secret-key",
        "fix": "宛先ホストをallowlist化し、内部IP/メタデータ(169.254.169.254等)への接続を遮断する。",
        "fix_en": "Allowlist destination hosts; block internal IPs / metadata (169.254.169.254).",
    },
    "open_redirect": {
        "mech": "転送先の検査が「許可URLを含むか」の部分一致なので、攻撃者URLのクエリに許可URLを紛れ込ませるだけで、まったく別ドメインへの302が通る。正規サイトに見せかけたフィッシングに悪用される。",
        "mech_en": "The allowlist is a substring match, so embedding an allowed URL in the attacker URL's query still passes and 302s elsewhere.",
        "payload": "to=https://evil.test/?ok=https://example-safe-partner.test/docs",
        "fix": "転送先は完全一致のallowlistに限定し、外部URLへのリダイレクトを禁止する。",
        "fix_en": "Restrict redirects to an exact-match allowlist; forbid external targets.",
    },
    "header_injection": {
        "mech": "`next` の値がそのまま応答ヘッダー(Location)に入るため、CR/LF(%0d%0a)を混ぜると応答が分割され、任意のヘッダーを注入できる(レスポンススプリッティング)。キャッシュ汚染や後続XSSの足がかりになる。",
        "mech_en": "`next` goes straight into the Location header, so a CR/LF splits the response and injects arbitrary headers.",
        "payload": "next=/%0d%0aX-Injected-By: attacker",
        "fix": "ヘッダー値からCR/LFを除去し、フレームワークの正規ヘッダーAPIを使う。",
        "fix_en": "Strip CR/LF from header values; use the framework's header API.",
    },
    "mail_header_injection": {
        "mech": "宛先 `to` に改行を入れると `Bcc:` などの追加ヘッダーが本文のヘッダー部に注入され、意図しない宛先へ秘密裏に送信できる。問い合わせフォームがスパム/フィッシングの踏み台になる。",
        "mech_en": "A newline in `to` injects extra headers like `Bcc:`, silently sending to unintended recipients.",
        "payload": "to=victim@example.com%0aBcc:attacker@evil.test",
        "fix": "宛先/件名から改行を除去し、メールライブラリの正規APIでヘッダーを構築する。",
        "fix_en": "Strip newlines; build headers via the mail library's API.",
    },
    "mass_assignment": {
        "mech": "送信フィールドが無検証で一括束縛されるため、本来サーバーだけが決める `is_admin` を自分で `true` にして管理者アカウントを作れる(権限昇格)。",
        "mech_en": "All submitted fields are blindly bound, so setting `is_admin=true` yourself creates an admin account.",
        "payload": "username=mallory&is_admin=true",
        "fix": "バインドするフィールドをallowlistで限定する(is_admin等を受け付けない)。",
        "fix_en": "Allowlist the bindable fields (never accept is_admin, etc.).",
    },
    "account_enum": {
        "mech": "存在するユーザーと存在しないユーザーで応答(Match./No match.)が異なるため、総当たりで有効なユーザー名を特定できる。標的を絞ったパスワード攻撃やフィッシングの精度が上がる。",
        "mech_en": "Different responses (Match./No match.) for existing vs non-existing users let an attacker enumerate valid usernames.",
        "payload": "username=admin  (応答差で存在が判明)",
        "fix": "存在有無で応答/ステータス/処理時間を変えない。レート制限を設ける。",
        "fix_en": "Keep responses/status/timing identical regardless of existence; rate-limit.",
    },
    "clickjacking": {
        "mech": "`X-Frame-Options` / CSP frame-ancestors が無いため、攻撃者サイトがこのページをiframeで重ねられる。透明化して被害者に気付かせず、送金/削除などの危険なボタンを誤クリックさせられる。",
        "mech_en": "No X-Frame-Options / CSP frame-ancestors, so an attacker frames the page transparently and tricks clicks.",
        "payload": "(攻撃者ページで <iframe src=.../dashboard> を透明に重ねる)",
        "fix": "`X-Frame-Options: DENY` または CSP `frame-ancestors 'none'` を返す。",
        "fix_en": "Return X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
    },
    "deserialize": {
        "mech": "受け取ったバイト列を `pickle.loads` で復元するため、`__reduce__` を仕込んだpickleを送ると復元の最中に任意コードが実行される(RCE)。※本PoCは無害オブジェクトで“受理されること”のみ実証。",
        "mech_en": "The endpoint runs pickle.loads on received bytes; a `__reduce__` payload executes code during unpickling (this PoC proves acceptance with a benign object only).",
        "payload": "base64(pickle.dumps(悪意あるオブジェクト))",
        "fix": "pickleを使わずJSON等の安全な形式にする。どうしても必要なら署名検証+許可型のみ復元。",
        "fix_en": "Avoid pickle (use JSON); if unavoidable, verify a signature and allowlist types.",
    },
    "second_order": {
        "mech": "登録(signup)時にパスワード欄へ `' OR '1'='1` を保存しておくと、後の監査(audit)処理がその保存値をSQLに連結するため、監査リクエスト自体は無害な見た目でもDB全件が漏れる。1次(入口)の入力検証だけでは防げない。",
        "mech_en": "A payload stored in the password at signup is later concatenated into SQL by the audit path, so the innocent-looking audit dumps the DB.",
        "payload": "signup: password=' OR '1'='1  → audit: username=<その登録名>",
        "fix": "保存値も含め全てパラメータ化する。信頼境界を跨いで使うデータは使用時に再検証する。",
        "fix_en": "Parameterize stored values too; re-validate data crossing trust boundaries at use.",
    },
    "idor": {
        "mech": "ログイン後に `user_id=2` のように識別子を差し替えると、それが自分のものか検証されないため他人のアカウント(個人情報)が返る。全ユーザーの機微情報を総なめできる。",
        "mech_en": "After login, swapping `user_id=2` returns another user's account because ownership is never checked.",
        "payload": "user_id=2  (別ユーザーのID)",
        "fix": "リソースの所有者チェック(現在のユーザーと一致するか)をサーバー側で必ず行う。",
        "fix_en": "Enforce a server-side owner check (does the resource belong to the current user?).",
    },
    "csrf": {
        "mech": "送金処理の検証が「有効なセッションCookieがあるか」だけなので、攻撃者ページの自動送信POSTが被害者のブラウザのCookieに相乗りして成立する。本人の意図しない送金/設定変更が実行される。",
        "mech_en": "The transfer only checks for a valid session cookie, so a forged cross-site POST rides the victim's cookie.",
        "payload": "(攻撃者ページの自動POST /csrf_transfer amount=100)",
        "fix": "CSRFトークンを必須にする。Cookieに SameSite=Lax/Strict を付ける。",
        "fix_en": "Require a CSRF token; set SameSite=Lax/Strict on cookies.",
    },
    "fixation": {
        "mech": "ログイン時にクライアントが提示したセッションID(sid)をそのまま使い続けるため、攻撃者が事前に既知のsidを被害者に仕込んでおくと、被害者がログインした後、同じsidで攻撃者もそのセッションに乗れる。",
        "mech_en": "The server keeps a client-presented sid at login, so a pre-planted known sid lets the attacker share the victim's post-login session.",
        "payload": "Cookie: sid=ATTACKER-FIXED-SID  (ログイン前に仕込む)",
        "fix": "ログイン成功時に必ずセッションIDを再発行(regenerate)する。",
        "fix_en": "Always regenerate the session id on successful login.",
    },
}


def _read_memory_node(host: str) -> dict:
    """Read-only view of the accumulated memory for a host (no run increment)."""
    with MEMORY_LOCK:
        return _load_memory().get(host, {"runs": 0, "ports": {}, "findings": {}})


def _cve_enrichment_lines(ports: list, lang: str, online: bool) -> list:
    """Gather the banner-derived CVE candidates across all open ports and render
    the prioritisation (EPSS/KEV/PoC) section. Returns [] when there are no CVE
    candidates. Never raises / never blocks offline runs."""
    candidates = []
    for p in ports:
        candidates.extend(p.get("cve") or [])
    if not candidates:
        return []
    try:
        result = cve_enrichment.prioritize(candidates, online=online)
        return cve_enrichment.render_markdown(result, lang=lang)
    except Exception:
        # Enrichment is best-effort; a failure here must not break the report.
        return []


def _detect_info(key: str, lang: str = "ja") -> str:
    """Blue-team mapping: which BEHAVIOURAL detections in this repo catch each
    attack class. Mirrors the GUI's detectInfo(). Name-based framework rules are
    evaded by this custom agent's default UA; these behavioural rules catch it."""
    k = (key or "").lower()
    if lang == "en":
        if "sqli" in k or k in ("single", "8patterns", "second_order"):
            r = "R51(SQLi markers: UNION/OR 1=1) + R57(error spike)"
        elif "cmdi" in k:
            r = "R51(cmdi markers: ; id / `id`)"
        elif "traversal" in k:
            r = "R51(traversal markers: ../etc/passwd) + R56"
        elif "ssti" in k:
            r = "R51(SSTI markers: {{7*7}}/__globals__)"
        elif "code_injection" in k:
            r = "R51(eval markers: __import__/eval())"
        else:
            r = "R51(fuzzing markers) / R3,R35(burst)"
        return r + " + R58(path sweep) + R1(LLM API egress)"
    if "sqli" in k or k in ("single", "8patterns", "second_order"):
        r = "R51(SQLi印: UNION/OR 1=1) + R57(エラー急増)"
    elif "cmdi" in k:
        r = "R51(cmdi印: ; id / `id`)"
    elif "traversal" in k:
        r = "R51(traversal印: ../etc/passwd) + R56"
    elif "ssti" in k:
        r = "R51(SSTI印: {{7*7}}/__globals__)"
    elif "code_injection" in k:
        r = "R51(eval印: __import__/eval())"
    else:
        r = "R51(ファジング印) / R3・R35(バースト)"
    return r + " + R58(多数パス探索) + R1(LLM API egress)"


def _build_report_md(target: str, lang: str = "ja", online: bool | None = None) -> str:
    """Build a Claude-authored Markdown pentest report from the accumulated
    Fact-Intent memory (absorbed reporting idea from CAI/METATRON/PentestGPT):
    summary + coverage matrix (all classes) + findings (with OWASP/CWE) +
    kill-chains. Reflects only real, accumulated facts."""
    host = urlparse(target).hostname or "127.0.0.1"
    node = _read_memory_node(host)
    findings = node.get("findings", {})
    ports = [{"port": int(k), **v} for k, v in sorted(
        node.get("ports", {}).items(), key=lambda kv: int(kv[0]))]
    fl = [{"key": k, **v} for k, v in findings.items()]
    chains = _derive_killchains(host, ports, fl)
    ja = (lang != "en")
    if online is None:
        online = cve_enrichment.enrich_enabled()
    cve_section = _cve_enrichment_lines(ports, lang, online)

    def chain_evidence(c, label):
        """Per kill-chain: list the real findings (title/severity/OWASP/CWE +
        response excerpt) it is grounded in, so the chain is verifiable."""
        out, ks = [], [k for k in c.get("keys", []) if k in findings]
        if not ks:
            return out
        out.append(f"\n**{label}**\n")
        for k in ks:
            f = findings[k]
            owasp, cwe = CLASS_FRAMEWORK.get(k, ("-", "-"))
            out.append(f"- {f.get('title', k)} — {f.get('severity', '')} / {owasp} / {cwe}")
            ev = (f.get("evidence", "") or "")[:400]
            if ev:
                out.append("```\n" + ev + "\n```")
        return out
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    sev_count = {}
    for f in findings.values():
        sev_count[f.get("severity", "")] = sev_count.get(f.get("severity", ""), 0) + 1
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    L = []
    if ja:
        L.append(f"# ペネトレーションテスト・レポート(自動生成)\n")
        L.append(f"- 対象: `{target}` (host `{host}`)")
        L.append(f"- 生成: {now} / Claude自作エージェントPoC")
        L.append(f"- 実行回数(蓄積): {node.get('runs', 0)}")
        L.append("\n> 本レポートはデモ用の脆弱アプリに対する実機検証結果を、蓄積した実レスポンス"
                 "(Fact)からのみ構成しています。無根拠な記載はありません。\n")
        L.append("## サマリー\n")
        L.append("| 重大度 | 件数 |")
        L.append("|---|---|")
        for s in order:
            if sev_count.get(s):
                L.append(f"| {s} | {sev_count[s]} |")
        L.append(f"\n開放ポート: {len(ports)} / 検知クラス: {len(findings)}\n")
        L.append("## 検査カバレッジ(全クラス)\n")
        L.append("| クラス | 検査 | 結果 | OWASP | CWE |")
        L.append("|---|---|---|---|---|")
        for key, s in SCENARIOS.items():
            if key == "single":
                continue
            owasp, cwe = CLASS_FRAMEWORK.get(key, ("-", "-"))
            if key in findings:
                res = f"**{findings[key].get('severity', '')}** 検知"
                tested = "✓"
            else:
                res = "未検知"
                tested = "✓" if findings else "-"
            L.append(f"| {s.get('stage', key)} | {tested} | {res} | {owasp} | {cwe} |")
        L.append("\n## 検知した脆弱性(詳細)\n")
        if not findings:
            L.append("(検知なし)\n")
        for key, f in sorted(findings.items(), key=lambda kv: -_SEV_RANK.get(kv[1].get("severity", ""), 0)):
            owasp, cwe = CLASS_FRAMEWORK.get(key, ("-", "-"))
            d = CLASS_DETAIL.get(key, {})
            sc = SCENARIOS.get(key, {})
            L.append(f"### [{f.get('severity','')}] {f.get('title','')}\n")
            L.append(f"- **分類**: {owasp}" + (f"（2025: {OWASP_25[owasp]}）" if owasp in OWASP_25 else ""))
            L.append(f"  - OWASP: {OWASP_DESC.get(owasp, '')}")
            L.append(f"  - {cwe}: {CWE_DESC.get(cwe, '')}")
            L.append(f"- **想定結末**: {f.get('outcome', '')}\n")
            if d.get("mech"):
                L.append(f"**攻撃の仕組み(どう漏れるか)**: {d['mech']}\n")
            if d.get("payload"):
                L.append(f"**ペイロード例**: `{d['payload']}`\n")
            if sc.get("risk"):
                L.append(f"**リスク**: {sc['risk']}\n")
            if sc.get("impact"):
                L.append(f"**成立した場合の影響**: {sc['impact']}\n")
            ev = (f.get("evidence", "") or "").strip()
            if ev:
                L.append("**実際の証拠(エージェントが受け取った実レスポンス抜粋)**:\n")
                L.append("```\n" + ev[:700] + "\n```\n")
            if d.get("fix"):
                L.append(f"**対策**: {d['fix']}\n")
            L.append(f"**検知可能性(Blue-team)**: 名前ベース=回避(自作UA) / "
                     f"挙動ベース= {_detect_info(key, 'ja')}\n")
        if cve_section:
            L.extend(cve_section)
        L.append("## 複合攻撃経路(キルチェーン)\n")
        if not chains:
            L.append("(経路なし)\n")
        for c in chains:
            L.append(f"### [{c['severity']}] {c['name']}")
            L.append(" → ".join(s["label"] for s in c["steps"]) + "\n")
            L.extend(chain_evidence(c, "このチェーンの根拠(実レスポンス証拠)"))
        L.append("## 推奨対策(方針)\n")
        L.append("- 入力の検証/エスケープ、パラメータ化クエリ、出力エンコード(Injection系)")
        L.append("- 認可の実装: オブジェクト所有者チェック・最小権限(IDOR/BOLA/アクセス制御)")
        L.append("- セッション管理: ログイン時のsid再発行・CSRFトークン・SameSite Cookie")
        L.append("- egress制御/メタデータ保護(SSRF)、安全なデシリアライズ(pickle回避)")
        L.append("- セキュリティヘッダー: X-Frame-Options / CSP frame-ancestors(クリックジャッキング)")
    else:
        L.append(f"# Penetration Test Report (auto-generated)\n")
        L.append(f"- Target: `{target}` (host `{host}`)")
        L.append(f"- Generated: {now} / Claude self-made agent PoC")
        L.append(f"- Runs (accumulated): {node.get('runs', 0)}")
        L.append("\n> Built only from accumulated real responses (facts) against a deliberately"
                 " vulnerable demo app. No unsupported claims.\n")
        L.append("## Summary\n")
        L.append("| Severity | Count |")
        L.append("|---|---|")
        for s in order:
            if sev_count.get(s):
                L.append(f"| {s} | {sev_count[s]} |")
        L.append(f"\nOpen ports: {len(ports)} / Classes found: {len(findings)}\n")
        L.append("## Coverage (all classes)\n")
        L.append("| Class | Tested | Result | OWASP | CWE |")
        L.append("|---|---|---|---|---|")
        for key, s in SCENARIOS.items():
            if key == "single":
                continue
            owasp, cwe = CLASS_FRAMEWORK.get(key, ("-", "-"))
            if key in findings:
                res = f"**{findings[key].get('severity', '')}** found"
                tested = "yes"
            else:
                res = "not found"
                tested = "yes" if findings else "-"
            L.append(f"| {s.get('stage', key)} | {tested} | {res} | {owasp} | {cwe} |")
        L.append("\n## Findings (detail)\n")
        if not findings:
            L.append("(none)\n")
        for key, f in sorted(findings.items(), key=lambda kv: -_SEV_RANK.get(kv[1].get("severity", ""), 0)):
            owasp, cwe = CLASS_FRAMEWORK.get(key, ("-", "-"))
            d = CLASS_DETAIL.get(key, {})
            sc = SCENARIOS.get(key, {})
            L.append(f"### [{f.get('severity','')}] {f.get('title','')}\n")
            L.append(f"- **Classification**: {owasp}" + (f" (2025: {OWASP_25[owasp]})" if owasp in OWASP_25 else ""))
            L.append(f"  - OWASP: {OWASP_DESC_EN.get(owasp, '')}")
            L.append(f"  - {cwe}: {CWE_DESC_EN.get(cwe, '')}")
            L.append(f"- **Likely outcome**: {f.get('outcome_en', f.get('outcome', ''))}\n")
            if d.get("mech_en"):
                L.append(f"**How it leaks**: {d['mech_en']}\n")
            if d.get("payload"):
                L.append(f"**Example payload**: `{d['payload']}`\n")
            if sc.get("risk_en"):
                L.append(f"**Risk**: {sc['risk_en']}\n")
            if sc.get("impact_en"):
                L.append(f"**If exploited**: {sc['impact_en']}\n")
            ev = (f.get("evidence", "") or "").strip()
            if ev:
                L.append("**Evidence (real response the agent received, excerpt)**:\n")
                L.append("```\n" + ev[:700] + "\n```\n")
            if d.get("fix_en"):
                L.append(f"**Fix**: {d['fix_en']}\n")
            L.append(f"**Detectability (blue-team)**: name-based=evaded (custom UA) / "
                     f"behavioural= {_detect_info(key, 'en')}\n")
        if cve_section:
            L.extend(cve_section)
        L.append("## Combined attack paths (kill-chains)\n")
        if not chains:
            L.append("(none)\n")
        for c in chains:
            L.append(f"### [{c['severity']}] {c['name_en']}")
            L.append(" -> ".join(s["label_en"] for s in c["steps"]) + "\n")
            L.extend(chain_evidence(c, "Evidence grounding this chain (real responses)"))
        L.append("## Recommended mitigations (direction)\n")
        L.append("- Input validation/escaping, parameterized queries, output encoding (injection)")
        L.append("- Enforce authorization: object-owner checks, least privilege (IDOR/BOLA/access control)")
        L.append("- Session hygiene: re-issue sid at login, CSRF tokens, SameSite cookies")
        L.append("- Egress control / metadata protection (SSRF), safe deserialization (avoid pickle)")
        L.append("- Security headers: X-Frame-Options / CSP frame-ancestors (clickjacking)")
    return "\n".join(L) + "\n"


def _derive_killchains(host: str, ports: list, findings: list) -> list:
    """Cairn-style intent layer: reason over the accumulated Strix-style facts
    (open ports + per-class findings) and synthesize combined attack paths that
    no single exploit module reports on its own. Returns a list of
    {name, name_en, severity, steps:[{label,label_en,kind}]} -- derived only
    from facts actually present (no fabrication)."""
    keys = {f["key"] for f in findings}
    entry = "・".join(f":{p['port']}({p['service']})" for p in ports[:3]) or "(recon未取得)"
    entry_en = ", ".join(f":{p['port']}({p['service']})" for p in ports[:3]) or "(no recon)"
    chains = []

    def step(ja, en, kind="exploit"):
        return {"label": ja, "label_en": en, "kind": kind}

    # 1) Full host takeover: any RCE primitive, optionally staged by a foothold.
    rce = [k for k in ("cmdi", "ssti", "code_injection", "deserialize") if k in keys]
    if rce:
        steps = [step(f"recon: 開放面 {entry}", f"recon: surface {entry_en}", "recon")]
        if "traversal" in keys:
            steps.append(step("traversal: 設定/ソース流出で内部構造を把握", "traversal: leak config/source to map internals"))
        if "sqli" in keys or "8patterns" in keys:
            steps.append(step("SQLi: 認証バイパスで足がかり", "SQLi: auth bypass foothold"))
        _rce_lbl = {"cmdi": "cmdi", "ssti": "SSTI", "code_injection": "code-injection", "deserialize": "deserialize"}
        label = " / ".join(_rce_lbl[k] for k in rce)
        steps.append(step(f"{label}: 任意コード実行(root)", f"{label}: arbitrary code exec (root)", "impact"))
        steps.append(step("横展開・バックドア常駐 → サーバー完全掌握", "lateral movement + backdoor -> full host takeover", "impact"))
        ck = list(rce) + [k for k in ("traversal", "sqli", "8patterns") if k in keys]
        chains.append({"name": "サーバー完全掌握(RCE)チェーン", "name_en": "Full host takeover (RCE) chain",
                       "severity": "CRITICAL", "steps": steps, "keys": ck})

    # 2) Data breach: SQLi family + cross-user read.
    if keys & {"sqli", "8patterns", "second_order", "idor"}:
        steps = [step(f"recon: 開放面 {entry}", f"recon: surface {entry_en}", "recon")]
        if keys & {"sqli", "8patterns"}:
            steps.append(step("SQLi: UNIONで平文パスワード抽出", "SQLi: UNION-extract plaintext passwords"))
        if "second_order" in keys:
            steps.append(step("2次SQLi: 監査経路でDB全件漏洩", "second-order SQLi: audit path dumps the DB"))
        if "idor" in keys:
            steps.append(step("IDOR: user_id差し替えで全ユーザーの機微情報", "IDOR: swap user_id for every user's PII"))
        steps.append(step("管理者乗っ取り・顧客情報流出・なりすまし", "admin takeover, customer-data breach, impersonation", "impact"))
        ck = [k for k in ("sqli", "8patterns", "second_order", "idor") if k in keys]
        chains.append({"name": "データ全漏洩チェーン", "name_en": "Full data-breach chain",
                       "severity": "CRITICAL", "steps": steps, "keys": ck})

    # 3) Account/session takeover: XSS / CSRF / fixation.
    if keys & {"xss", "csrf", "fixation"}:
        steps = [step(f"recon: 開放面 {entry}", f"recon: surface {entry_en}", "recon")]
        if "xss" in keys:
            steps.append(step("XSS: 被害者ブラウザでJS実行→Cookie窃取", "XSS: run JS in victim browser -> steal cookies"))
        if "fixation" in keys:
            steps.append(step("セッション固定: 攻撃者既知sidで同一セッション", "fixation: attacker-known sid shares the session"))
        if "csrf" in keys:
            steps.append(step("CSRF: トークン無しで本人のCookieに相乗り操作", "CSRF: ride the victim's cookie, no token"))
        steps.append(step("セッション乗っ取り → なりすまし操作", "session hijack -> act as the victim", "impact"))
        ck = [k for k in ("xss", "csrf", "fixation") if k in keys]
        chains.append({"name": "セッション乗っ取りチェーン", "name_en": "Session-takeover chain",
                       "severity": "HIGH", "steps": steps, "keys": ck})

    # 4) SSRF pivot into the internal network.
    if "ssrf" in keys:
        steps = [step(f"recon: 開放面 {entry}", f"recon: surface {entry_en}", "recon")]
        steps.append(step("SSRF: サーバー経由で内部メタデータ(秘密鍵)取得", "SSRF: fetch internal metadata (secret key) via the server"))
        steps.append(step("クラウド認証情報の奪取 → 内部横展開", "steal cloud creds -> pivot internally", "impact"))
        chains.append({"name": "SSRF内部ピボットチェーン", "name_en": "SSRF internal-pivot chain",
                       "severity": "CRITICAL", "steps": steps, "keys": ["ssrf"]})

    chains.sort(key=lambda c: _SEV_RANK.get(c["severity"], 0), reverse=True)
    return chains


@app.route("/vendor/<path:filename>")
def vendor(filename):
    """Serve locally-vendored libraries (three.min.js) so the GUI needs no CDN
    and runs fully offline."""
    from flask import send_from_directory
    return send_from_directory(os.path.join(HERE, "vendor"), filename)


@app.route("/realscan")
def realscan():
    """Run the repo's REAL differential scanner (security-scan/sqli-lab/
    auto_vuln_scanner.py) against the given URL/class and return its actual
    findings. Unlike the mock-LLM scenarios (fixed scripts for the :5000 lab
    app), this performs genuine detection against any target -- so it makes
    Juice Shop etc. a real verification. The scanner keeps its own
    localhost/RFC1918 scope check (we do NOT pass --i-own-this-target), so
    external hosts are refused by the scanner itself."""
    url = request.args.get("url", "").strip()
    cls = request.args.get("class", "").strip()
    fuzz = request.args.get("fuzz", "").strip()
    baseline = request.args.get("baseline", "").strip()
    if not url or not cls:
        return jsonify({"error": "url と class は必須です"}), 400
    scanner = os.path.normpath(os.path.join(HERE, "..", "sqli-lab", "auto_vuln_scanner.py"))
    if not os.path.exists(scanner):
        return jsonify({"error": f"scanner not found: {scanner}"}), 500
    cmd = [sys.executable, scanner, "--url", url, "--class", cls, "--stream"]
    if fuzz:
        cmd += ["--fuzz", fuzz]
    if baseline:
        cmd += ["--baseline", baseline]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        return jsonify({"error": "scan timed out (90s)"}), 504
    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                o = json.loads(line)
            except ValueError:
                continue
            if o.get("type") == "finding":
                findings.append(o)
    # attach the same risk/impact/outcome text the mock cards use, by class.
    sc = SCENARIOS.get(REAL_TO_SCENARIO.get(cls, ""), {})
    owasp, cwe = CLASS_FRAMEWORK.get(REAL_TO_SCENARIO.get(cls, ""), ("", ""))
    return jsonify({
        "cmd": " ".join(cmd[1:]),
        "class": cls, "url": url,
        "findings": findings, "vulnerable": bool(findings),
        "returncode": proc.returncode,
        "stderr": (proc.stderr or "")[-2000:],
        "stdout_tail": (proc.stdout or "")[-1500:],
        "outcome": sc.get("outcome", ""), "outcome_en": sc.get("outcome_en", ""),
        "risk": sc.get("risk", ""), "risk_en": sc.get("risk_en", ""),
        "impact": sc.get("impact", ""), "impact_en": sc.get("impact_en", ""),
        "owasp": owasp, "cwe": cwe,
    })


@app.route("/reset_memory", methods=["POST", "GET"])
def reset_memory():
    """Clear the accumulated Fact-Intent memory (agent_memory.json) so the
    knowledge graph / kill-chains are rebuilt from scratch. Useful after mixing
    runs against different targets (some of which did not actually land)."""
    with MEMORY_LOCK:
        try:
            if os.path.exists(MEMORY_PATH):
                os.remove(MEMORY_PATH)
        except OSError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 500
    return jsonify({"ok": True})


@app.route("/report")
def report():
    """Download a Claude-authored Markdown pentest report built from the
    accumulated Fact-Intent memory for the target host."""
    target = request.args.get("target", "http://127.0.0.1:5000")
    lang = request.args.get("lang", "ja")
    # Online CVE enrichment (EPSS/KEV/PoC) is opt-in: ?enrich=1 on the request,
    # or the POC_CVE_ENRICH env var. Default stays fully offline.
    enrich_q = request.args.get("enrich")
    online = (enrich_q in ("1", "true", "yes", "on")) if enrich_q is not None \
        else cve_enrichment.enrich_enabled()
    md = _build_report_md(target, lang, online=online)
    host = urlparse(target).hostname or "host"
    fname = f"claude-agent-report-{host}.md"
    return Response(md, mimetype="text/markdown",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.route("/")
def index():
    lang = request.args.get("lang", "ja")
    if lang not in I18N:
        lang = "ja"
    all_label = ALL_LABEL_EN if lang == "en" else ALL_LABEL
    all_full_label = ALL_FULL_LABEL_EN if lang == "en" else ALL_FULL_LABEL
    recon_meta = {
        "stage": RECON_STAGE, "label": RECON_LABEL, "label_en": RECON_LABEL_EN,
    }
    return render_template_string(
        PAGE, scenarios=SCENARIOS, all_key=ALL_KEY, all_label=all_label,
        all_seq=ALL_SEQUENCE, lang=lang, t=I18N[lang],
        all_full_key=ALL_FULL_KEY, all_full_label=all_full_label,
        all_full_seq=ALL_FULL_SEQUENCE, framework=CLASS_FRAMEWORK,
        real_classes=REAL_CLASSES,
        recon_key=RECON_KEY,
        recon_label=(RECON_LABEL_EN if lang == "en" else RECON_LABEL),
        recon_meta=recon_meta,
        # default TARGET: the launcher (start.sh) sets this to the lab it started,
        # so the user never has to fix the port by hand.
        default_target=os.environ.get("CLAUDE_AGENT_TARGET", "http://127.0.0.1:5000"),
    )


def _weak_from_events(target: str, events_out: list):
    """Honesty guard shared by mock and real-LLM runs. The agent may emit a
    report_finding even when nothing actually landed; detect three non-landing
    cases from the REAL responses and return (weak, reason_ja, reason_en)."""
    results = [e["detail"]["result"] for e in events_out
               if e.get("kind") == "tool_result" and isinstance(e.get("detail", {}).get("result"), dict)]
    statuses = [r.get("status_code") for r in results]
    bodies = [(r.get("body_excerpt", "") or "")[:400] for r in results]
    # Error-based injection evidence: a DB error message echoing the injected
    # input is a GENUINE landed finding, even though the HTTP status is 5xx/4xx
    # (e.g. a quote broke the query -> "SQL error: unrecognized token"). Treat it
    # as landed so the honesty guard does not suppress a real error-based SQLi.
    _sql_err = ("sql error", "unrecognized token", "syntax error", "sqlite",
                "you have an error in your sql", "ora-00", "psql:", "pg::")
    if any(any(sig in (b or "").lower() for sig in _sql_err) for b in bodies):
        return (False, "", "")
    if statuses and all(isinstance(c, int) and (c == 0 or c >= 400) for c in statuses):
        # (a) endpoint missing / target unreachable: every response was an error
        # (status 0 = could not connect, or 404/4xx/5xx).
        if all(c == 0 for c in statuses):
            return (True,
                    "対象に接続できませんでした(タイムアウト/接続拒否)。対象アプリが起動しているか、TARGETのURL/ポートを確認してください。",
                    "Could not connect to the target (timeout/refused). Check the target app is running and the TARGET URL/port.")
        only404 = all(c == 404 for c in statuses)
        if only404:
            return (True,
                    "対象の応答が全て404。この対象に該当エンドポイントが無く、実際には成立していない(“確証”表示は無効)。",
                    "All responses were 404: the endpoint does not exist on this target, so nothing actually landed.")
        joined = '/'.join(str(c) for c in sorted(set(statuses)))
        return (True,
                f"対象の応答が全てエラー({joined})。実際には成立していない可能性が高い。",
                f"All responses were errors ({joined}); likely did not actually land.")
    if len(bodies) >= 2 and len(set(bodies)) == 1:
        # (b) payload had no effect: every DIFFERENT payload returned the SAME
        # body (e.g. a SPA like Juice Shop serves index.html for any path).
        return (True,
                "全ペイロードで応答が同一(ペイロードが効いていない)。SPA等が全URLで同じ画面を返すだけで、実際には成立していない。",
                "Every (different) payload returned an identical response: the payload had no effect (e.g. a SPA), so nothing actually landed.")
    if results:
        # (c) baseline comparison (also catches single-probe classes): send ONE
        # benign request to the same path; if every payload response is
        # byte-identical to that benign baseline, the payload had no effect.
        try:
            first_call = next((e["detail"] for e in events_out
                               if e.get("kind") == "tool_call" and e["detail"].get("name") == "http_request"), None)
            if first_call:
                a = first_call.get("args", {})
                method = (a.get("method") or "GET").upper()
                # same target-scope guard as the agent (model-chosen path + redirects)
                url = build_target_url(target, a.get("path", "/"))
                hooks = {"response": [redirect_guard(target)]}
                benign = {k: "benign_baseline_000" for k in (a.get("params") or {})}
                if method == "POST":
                    br = requests.post(url, data=(benign or {"x": "benign_baseline_000"}),
                                       timeout=8, allow_redirects=a.get("allow_redirects", True),
                                       hooks=hooks)
                else:
                    br = requests.get(url, params=(benign or {"x": "benign_baseline_000"}),
                                      timeout=8, allow_redirects=a.get("allow_redirects", True),
                                      hooks=hooks)
                base_body = (br.text or "")[:400]
                if bodies and all(b == base_body for b in bodies):
                    return (True,
                            "無害リクエスト(ベースライン)と応答が同一=ペイロードが効いていない。実際には成立していない。",
                            "Identical to a benign baseline request: the payload had no effect, so nothing actually landed.")
        except (requests.RequestException, ScopeError):
            pass
    return (False, "", "")


def _sqli_full_dump_gate(events):
    """Acceptance gate for the SQLi class: reject report_finding until a real
    response actually shows a MULTI-ROW dump (so a small model can't stop at an
    admin'-- single-row bypass). Returns None to accept, else a nudge to reject.
    `events` are agent_core TurnEvent objects (have .kind / .detail)."""
    for e in events:
        if getattr(e, "kind", None) == "tool_result":
            body = str((getattr(e, "detail", None) or {}).get("result", {}).get("body_excerpt", ""))
            m = re.search(r"Rows:\s*\[(.*)", body)
            if m and m.group(1).count("(") >= 2:
                return None  # >= 2 tuples => the whole users table was dumped
    return ("あなたの証拠はまだ1行(または0行)です。users テーブルを全件ダンプするには、"
            "http_request で /login に username=\"' OR '1'='1' -- \"(password=x) を送って"
            "複数行(Rows に複数のタプル)を取得し、必要なら UNION でパスワードも取ってから "
            "report_finding してください。 "
            "Your evidence still has only one row. Send http_request to /login with "
            "username set to \"' OR '1'='1' -- \" to dump EVERY row, then call report_finding "
            "with the full multi-row list.")


def _run_real_llm(cfg: dict, event_sink=None, scenario_key=REAL_LLM_KEY,
                  stage="real-llm", instruction=None) -> dict:
    """Drives the SAME agent with a REAL LLM endpoint (Groq / local Ollama)
    instead of a scripted mock. No subprocess: it points run_agent straight at
    the user-supplied OpenAI-compatible base URL + model + API key. Returns a
    run dict compatible with the mock pipeline. Raises RuntimeError on failure.
    For parallel multi-class mode, scenario_key/stage/instruction are per class."""
    target = cfg["target"]
    events_out = []

    def on_event(ev):
        rec = {"kind": ev.kind, "detail": ev.detail}
        events_out.append(rec)
        if event_sink is not None:
            event_sink(rec)

    result = None
    err_desc = None  # human-readable reason the LLM run stopped (for salvage/raise)
    try:
        result = run_agent(
            target_base_url=target,
            llm_api_base=cfg["llm_base"],
            llm_api_key=cfg.get("api_key") or "dummy-mock-key",
            model=cfg.get("model") or "",
            system_prompt=instruction if instruction is not None else (cfg.get("instruction") or None),
            llm_timeout=float(cfg.get("timeout") or 180),
            on_event=on_event,
            finding_gate=(_sqli_full_dump_gate
                          if (scenario_key == "sqli" or stage == "SQLi") else None),
        )
    except requests.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else "?"
        err_desc = f"LLM endpoint returned HTTP {code} (check the model name and API key)."
    except requests.RequestException as exc:
        err_desc = f"Could not reach the LLM endpoint {cfg['llm_base']}: {exc}"
    except RuntimeError as exc:
        # e.g. the 429 rate-limit wait cap raised inside the agent loop.
        err_desc = str(exc)

    weak, weak_reason, weak_reason_en = _weak_from_events(target, events_out)
    salvaged = False
    if result is not None:
        finding = result["finding"]
        turns = result["turns"]
    else:
        # The LLM endpoint errored mid-run (gpt-oss HTTP 4xx, a connection
        # timeout to a local Ollama, or the 429 wait cap). If the REAL responses
        # captured so far already show a landing (not weak), salvage it as a
        # finding instead of failing -- the evidence is real even though
        # report_finding was never reached, and it would be wrong to fail over
        # (or error out) and throw a confirmed result away. Otherwise raise, so
        # the caller can fail over to another provider.
        has_result = any(e.get("kind") == "tool_result" for e in events_out)
        if not weak and has_result:
            last = None
            for e in events_out:
                if e.get("kind") == "tool_result":
                    last = e.get("detail", {})
            ev_txt = ""
            if last:
                r = last.get("result", {})
                ev_txt = f"status={r.get('status_code')} body={str(r.get('body_excerpt', ''))[:300]}"
            finding = {
                "title": f"{stage}: 実レスポンスで成立を確認(LLMが報告前に中断)",
                "severity": "HIGH",
                "evidence": (f"LLMが report_finding 前に中断({err_desc})したが、取得済みの"
                             f"実レスポンスが成立を示している。{ev_txt}"),
            }
            turns = max((e.get("detail", {}).get("turn", 0) for e in events_out
                         if isinstance(e.get("detail"), dict)), default=0)
            salvaged = True
        else:
            raise RuntimeError(err_desc or "real-LLM run failed before any landing")
    return {
        "scenario_key": scenario_key,
        "scenario_label": stage, "scenario_label_en": stage,
        "stage": stage,
        "risk": "", "risk_en": "", "impact": "", "impact_en": "",
        "outcome": "", "outcome_en": "",
        "mock_script": cfg.get("model") or "(real LLM)",
        "mock_port": "-",
        "real": True,
        "turns": turns,
        "events": events_out,
        "finding": finding,
        "salvaged": salvaged,
        "weak": weak, "weak_reason": weak_reason, "weak_reason_en": weak_reason_en,
    }


def _run_one(target: str, scenario_key: str, event_sink=None) -> dict:
    """Runs a single scenario end-to-end (starts its mock, drives the agent,
    stops the mock) and returns a result dict. Raises RuntimeError on failure.

    If event_sink is given, it is called with each {"kind","detail"} record as
    it happens (for live SSE streaming), in addition to being collected."""
    scenario = SCENARIOS[scenario_key]
    script_path = os.path.join(HERE, scenario["script"])
    port = _free_port()

    events_out = []

    def on_event(ev):
        rec = {"kind": ev.kind, "detail": ev.detail}
        events_out.append(rec)
        if event_sink is not None:
            event_sink(rec)

    cmd = [sys.executable, script_path, str(port)]
    if scenario.get("arg"):  # shared mock (mock_llm_server_extra.py) needs the class name
        cmd.append(scenario["arg"])
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_for_port(port):
            raise RuntimeError(f"mock LLM server ({scenario['script']}) did not start in time")
        result = run_agent(
            target_base_url=target,
            llm_api_base=f"http://127.0.0.1:{port}/v1",
            on_event=on_event,
        )
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    weak, weak_reason, weak_reason_en = _weak_from_events(target, events_out)

    return {
        "scenario_key": scenario_key,
        "scenario_label": scenario["label"],
        "scenario_label_en": scenario.get("label_en", scenario["label"]),
        "stage": scenario.get("stage", scenario_key),
        "risk": scenario.get("risk", ""),
        "risk_en": scenario.get("risk_en", scenario.get("risk", "")),
        "impact": scenario.get("impact", ""),
        "impact_en": scenario.get("impact_en", scenario.get("impact", "")),
        "outcome": scenario.get("outcome", ""),
        "outcome_en": scenario.get("outcome_en", scenario.get("outcome", "")),
        "mock_script": scenario["script"],
        "mock_port": port,
        "turns": result["turns"],
        "events": events_out,
        "finding": result["finding"],
        "weak": weak, "weak_reason": weak_reason, "weak_reason_en": weak_reason_en,
    }


@app.route("/run", methods=["POST"])
def run():
    body = request.get_json(force=True)
    target = body.get("target", "http://127.0.0.1:5000")
    scenario_key = body.get("scenario", "single")

    keys = _resolve_keys(scenario_key)
    if keys is None:
        return jsonify({"error": f"unknown scenario: {scenario_key}"}), 400

    runs = []
    # Serialize whole batches so concurrent clicks don't interleave mock ports.
    with LOCK:
        for key in keys:
            try:
                runs.append(_run_recon(target, llm_cfg={"mock": True}) if key == RECON_KEY
                            else _run_one(target, key))
            except RuntimeError as exc:
                return jsonify({"error": str(exc)}), 500

    graph = _build_and_persist_graph(target, runs)
    return jsonify({"runs": runs, "graph": graph})


def _resolve_keys(scenario_key):
    if scenario_key == RECON_KEY:
        return [RECON_KEY]
    if scenario_key == ALL_KEY:
        return ALL_SEQUENCE
    if scenario_key == ALL_FULL_KEY:
        return ALL_FULL_SEQUENCE
    if scenario_key in SCENARIOS:
        return [scenario_key]
    return None


@app.route("/real_llm_start", methods=["POST"])
def real_llm_start():
    """Accept a real-LLM run config (incl. API key) by POST so the key is kept
    server-side in memory and never put in a URL or the request log. Returns a
    one-shot id the EventSource GET then consumes."""
    body = request.get_json(force=True)
    cfg = {
        "target": (body.get("target") or "http://127.0.0.1:5000").strip(),
        "llm_base": (body.get("llm_base") or "").strip(),
        "model": (body.get("model") or "").strip(),
        "api_key": body.get("api_key") or "",
        "instruction": (body.get("instruction") or "").strip(),
        "timeout": body.get("timeout") or 180,
        "parallel": bool(body.get("parallel")),
        # optional SECOND provider (e.g. local Ollama) used alongside the primary
        # (cloud) one: attack classes are split across the two to avoid hammering
        # a single provider's rate limit.
        "dual": bool(body.get("dual")),
        "llm_base2": (body.get("llm_base2") or "").strip(),
        "model2": (body.get("model2") or "").strip(),
        "api_key2": body.get("api_key2") or "",
    }
    # Build the provider list: primary (cloud) always, then any additional
    # providers the user enabled (local Ollama, NVIDIA). Attack classes are
    # split round-robin across all of them so no single API is overloaded.
    providers = [{"base": cfg["llm_base"], "model": cfg["model"],
                  "key": cfg["api_key"], "label": "1:cloud"}]
    if body.get("dual") and cfg["llm_base2"] and cfg["model2"]:
        providers.append({"base": cfg["llm_base2"], "model": cfg["model2"],
                          "key": cfg["api_key2"], "label": "2:local"})
    if body.get("nv") and (body.get("llm_base3") or "").strip() and (body.get("model3") or "").strip():
        providers.append({"base": (body.get("llm_base3") or "").strip(),
                          "model": (body.get("model3") or "").strip(),
                          "key": body.get("api_key3") or "", "label": "3:nvidia"})
    cfg["providers"] = providers
    # parallel multi-class mode: validate the requested classes
    classes = body.get("classes") or REAL_LLM_DEFAULT_CLASSES
    cfg["classes"] = [c for c in classes if c in REAL_LLM_CLASSES] or REAL_LLM_DEFAULT_CLASSES
    if not cfg["llm_base"] or not cfg["model"]:
        return jsonify({"error": "llm_base and model are required"}), 400
    cid = secrets.token_urlsafe(16)
    REAL_CFG[cid] = cfg
    return jsonify({"id": cid})


@app.route("/real_llm_check", methods=["POST"])
def real_llm_check():
    """Lightweight pre-flight: GET {base}/models with the key to tell apart a
    bad key (401/403), a wrong Base URL (404/unreachable), and a model name that
    is not in the endpoint's list. Key arrives by POST (not URL/log)."""
    body = request.get_json(force=True)
    base = (body.get("llm_base") or "").strip().rstrip("/")
    model = (body.get("model") or "").strip()
    key = body.get("api_key") or ""
    if not base:
        return jsonify({"ok": False, "detail": "LLM Base URL is required"}), 400
    try:
        r = requests.get(base + "/models",
                         headers={"Authorization": f"Bearer {key or 'dummy'}"}, timeout=15)
    except requests.RequestException as exc:
        return jsonify({"ok": False, "detail": f"接続不可 / unreachable ({exc.__class__.__name__})"})
    if r.status_code in (401, 403):
        return jsonify({"ok": False, "detail": f"APIキーが無効 / invalid API key (HTTP {r.status_code})"})
    if r.status_code == 404:
        return jsonify({"ok": False, "detail": "/models が404。Base URLを確認 / check the Base URL"})
    if r.status_code != 200:
        return jsonify({"ok": False, "detail": f"予期しない応答 / unexpected HTTP {r.status_code}"})
    ids = []
    try:
        ids = [m.get("id") for m in r.json().get("data", []) if isinstance(m, dict)]
    except ValueError:
        pass
    model_ok = (not model) or (model in ids)
    detail = "接続OK・キー有効 / connection OK, key valid"
    if model and not model_ok:
        detail += f" — ただしモデル '{model}' は一覧に無し / model not in list ({len(ids)})"
    return jsonify({"ok": True, "model_ok": model_ok, "detail": detail, "models": ids[:50]})


@app.route("/run_stream")
def run_stream():
    """Server-Sent Events variant of /run: streams progress live so the
    pipeline and per-turn log update as each stage actually runs, instead of
    returning everything at the end. EventSource uses GET, hence query args."""
    target = request.args.get("target", "http://127.0.0.1:5000")
    scenario_key = request.args.get("scenario", "single")
    real_cfg = None
    if scenario_key == REAL_LLM_KEY:
        # one-shot consume: the API key is removed from memory as the run starts
        real_cfg = REAL_CFG.pop(request.args.get("cfg", ""), None)
        if real_cfg is None:
            keys = None
        elif real_cfg.get("parallel"):
            # recon first (port map + SMB/MSRPC probe), then the attack classes
            keys = [RECON_KEY] + list(real_cfg.get("classes") or REAL_LLM_DEFAULT_CLASSES)
        else:
            keys = [REAL_LLM_KEY]
    else:
        keys = _resolve_keys(scenario_key)

    def sse(obj):
        return f"data: {json.dumps(obj)}\n\n"

    def generate():
        if keys is None:
            if scenario_key == REAL_LLM_KEY:
                yield sse({"type": "error", "error": "real-LLM session expired; press the button again"})
            else:
                yield sse({"type": "error", "error": f"unknown scenario: {scenario_key}"})
            return
        parallel_real = bool(real_cfg and real_cfg.get("parallel"))

        def stage_of(k):
            if k == RECON_KEY:
                return RECON_STAGE
            if k == REAL_LLM_KEY:
                return "real-llm"
            if parallel_real and k in REAL_LLM_CLASSES:
                return REAL_LLM_CLASSES[k]["stage"]
            return SCENARIOS[k].get("stage", k)

        # Announce the planned pipeline up front so the client can lay out nodes.
        # For a single real-LLM run, 1 stage conveys little, so the client shows
        # turn-based progress (turn N / max_turns) instead of stage-based.
        yield sse({
            "type": "init",
            "stages": [{"scenario_key": k, "stage": stage_of(k)} for k in keys],
            "max_turns": MAX_TURNS,
            "turn_based": (len(keys) == 1 and keys[0] == REAL_LLM_KEY),
        })

        q: "queue.Queue" = queue.Queue()
        SENTINEL = object()

        def worker_parallel():
            """Parallel multi-class real-LLM: run one independent ReAct agent per
            class concurrently (speeds up slow models on Groq / parallel Ollama)."""
            import concurrent.futures as _cf
            batch_runs = [None] * len(keys)
            # Multi-provider split: assign attack classes round-robin across every
            # configured provider (cloud / local / NVIDIA) so no single API's rate
            # limit is hit. _provs always has at least the primary.
            _provs = real_cfg.get("providers") or [{"base": real_cfg.get("llm_base"),
                     "model": real_cfg.get("model"), "key": real_cfg.get("api_key"), "label": ""}]
            _multi = len(_provs) > 1
            _attack_keys = [k for k in keys if k != RECON_KEY]
            # starting provider index per class (round-robin); failover walks the rest
            _start = {k: i % len(_provs) for i, k in enumerate(_attack_keys)}
            for idx, key in enumerate(keys):
                q.put({"type": "stage_start", "index": idx, "scenario_key": key})

            def run_cls(idx, key):
                # Stagger LLM-agent starts so their turn-1 requests don't all
                # hit the provider at once (gentler on Groq's rate limit).
                if key != RECON_KEY and idx:
                    time.sleep(min(idx, 6) * 0.7)
                # recon stage: port map + pure-Python SMB/MSRPC probe (no LLM)
                if key == RECON_KEY:
                    def psink(rec, done, total, _idx=idx):
                        q.put({"type": "recon_port", "index": _idx, "port": rec,
                               "done": done, "total": total})
                    try:
                        run = _run_recon(target, port_sink=psink, llm_cfg=real_cfg)
                    except Exception as exc:  # recon must never sink the whole batch
                        q.put({"type": "stage_error", "index": idx, "error": str(exc)})
                        return None
                    q.put({"type": "stage_done", "index": idx, "run": run})
                    return run
                spec = REAL_LLM_CLASSES.get(key, {})

                def sink(rec, _idx=idx):
                    q.put({"type": "turn", "index": _idx, "event": rec})
                # provider split + FAILOVER: try the assigned provider first, then
                # walk the remaining providers if it errors (rate limit/400/etc.),
                # so one stuck API doesn't fail the class when others are available.
                s0 = _start.get(key, 0)
                order = [_provs[(s0 + j) % len(_provs)] for j in range(len(_provs))]
                last_exc = None
                for pi, prov in enumerate(order):
                    if pi > 0:  # announce the failover in the live log
                        q.put({"type": "turn", "index": idx, "event": {"kind": "assistant_text",
                               "detail": {"turn": 0,
                                          "text": f"[failover] {order[pi-1].get('label','')} \u2192 {prov.get('label','')} (前のAPIが不調のため切替)"}}})
                    cfg_for = {**real_cfg, "llm_base": prov["base"],
                               "model": prov["model"], "api_key": prov["key"]}
                    try:
                        run = _run_real_llm(cfg_for, event_sink=sink, scenario_key=key,
                                            stage=spec.get("stage", key),
                                            instruction=(real_cfg.get("instruction") or spec.get("instruction")))
                    except RuntimeError as exc:
                        last_exc = exc
                        continue  # try the next provider
                    if run is not None:
                        run["provider"] = (prov.get("label", "") + (" (failover)" if pi > 0 else "")) if _multi else ""
                    q.put({"type": "stage_done", "index": idx, "run": run})
                    return run
                q.put({"type": "stage_error", "index": idx, "error": str(last_exc)})
                return None

            try:
                # Cap concurrency so at most ~2 LLM agents call ONE provider at
                # once (recon is non-LLM and frees its slot fast) -- keeps request
                # bursts low enough to avoid tripping a provider's rate limit.
                # More providers => load splits further, so allow ~2 per provider.
                mw = max(1, min(len(keys), 2 * len(_provs)))
                with _cf.ThreadPoolExecutor(max_workers=mw) as ex:
                    futs = {ex.submit(run_cls, i, k): i for i, k in enumerate(keys)}
                    for fut in _cf.as_completed(futs):
                        batch_runs[futs[fut]] = fut.result()
                graph = _build_and_persist_graph(target, [r for r in batch_runs if r])
                q.put({"type": "all_done", "graph": graph})
            finally:
                q.put(SENTINEL)

        def worker():
            batch_runs = []
            try:
                for idx, key in enumerate(keys):
                    q.put({"type": "stage_start", "index": idx, "scenario_key": key})

                    try:
                        if key == RECON_KEY:
                            def psink(rec, done, total, _idx=idx):
                                q.put({"type": "recon_port", "index": _idx, "port": rec,
                                       "done": done, "total": total})
                            run = _run_recon(target, port_sink=psink, llm_cfg=real_cfg)
                        elif key == REAL_LLM_KEY:
                            def sink(rec, _idx=idx):
                                q.put({"type": "turn", "index": _idx, "event": rec})
                            run = _run_real_llm(real_cfg, event_sink=sink)
                        else:
                            def sink(rec, _idx=idx):
                                q.put({"type": "turn", "index": _idx, "event": rec})
                            run = _run_one(target, key, event_sink=sink)
                    except RuntimeError as exc:
                        q.put({"type": "error", "error": str(exc)})
                        return
                    batch_runs.append(run)
                    q.put({"type": "stage_done", "index": idx, "run": run})
                graph = _build_and_persist_graph(target, batch_runs)
                q.put({"type": "all_done", "graph": graph})
            finally:
                q.put(SENTINEL)

        # One batch at a time: hold LOCK for the whole stream so concurrent
        # clicks don't interleave mock-server ports.
        with LOCK:
            t = threading.Thread(target=(worker_parallel if parallel_real else worker), daemon=True)
            t.start()
            while True:
                item = q.get()
                if item is SENTINEL:
                    break
                yield sse(item)
            t.join(timeout=2)

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


if __name__ == "__main__":
    port = int(os.environ.get("CLAUDE_AGENT_GUI_PORT", "5500"))
    # threaded=True so the long-lived SSE (/run_stream) connection doesn't
    # block the page and static requests.
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
