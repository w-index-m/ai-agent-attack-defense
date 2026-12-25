# CLAUDE AGENT PoC — 2ツール駆動のReActペンテストエージェント（結果まとめ）

Claude自作 / 既存SDK不使用 / モックLLMでオフライン駆動
（場所: `security-scan/claude-agent-poc/`）

## これは何か
- `http_request` と `report_finding` の **2ツールだけ**で動くReActループ（自作・既存エージェントSDK不使用）。
- モックLLMでオフライン駆動。外部APIキー不要・完全ローカルで再現できる。
- 対象は内蔵の脆弱ラボアプリ（:5000）。**実レスポンスから証拠を構築し、捏造しない。**
- 周辺機能（16クラス攻撃・ポートスキャン・知識グラフ・キルチェーン・レポート・3D UI）を統合。
- エージェント本体は最小、ツールキットは充実、という構成。

## 全体フロー
`① recon → ② 攻撃(16クラス) → ③ 知識グラフ蓄積 → ④ キルチェーン相関 → ⑤ レポート出力`

## 検証した16の脆弱性クラス
すべてエージェント経由・実レスポンスで成立。

| 区分 | クラス（OWASP / CWE） |
|---|---|
| 基本(3) | SQLi 8パターン(A03/CWE-89)、cmdi(A03/CWE-78)、traversal(A01/CWE-22) |
| Strix相当(9) | xss(CWE-79)、ssrf(A10/CWE-918)、open_redirect(CWE-601)、header_injection(CWE-113)、mail_header_injection(CWE-93)、mass_assignment(CWE-915)、account_enum(CWE-204)、clickjacking(CWE-1021)、deserialize(A08/CWE-502) |
| 対象アプリ独自(4) | second-order SQLi(CWE-89)、idor/BOLA(CWE-639)、csrf(CWE-352)、session fixation(CWE-384) |

※ idor/csrf/fixation はセッション(Cookie)保持が必要なため、`http_request` に per-run `requests.Session` と `cookies` を追加して対応。

## recon強化（ポートスキャン）
- 疑似クライアントとして各ポートへTCP接続＋バナー取得（zgrab2相当）。走査対象を **15→58ポート** に拡大。
- DB/キャッシュ/管理UI/メール/RPC/SMB/Docker/VNC等の主要サービスをカバー。
- バナーのサービス・バージョンから **既知CVE候補** を突合：
  - Apache 2.4.49 → CVE-2021-41773、nginx<1.21 → CVE-2021-23017、OpenSSH 8.5-9.7 → CVE-2024-6387、vsftpd 2.3.4 → CVE-2011-2523、Squid / Exim / MySQL / Redis など。
- ポートタイルの **ホバー**で「`<port>/tcp 調査結果`: サービス/バナー/CVE候補/検査種別」を表示。
- ※CVE候補はバナー版数からの**推定（要確認）**で、能動的な攻撃ではない。

## 知識グラフ（Fact-Intent）
- Cairn流の記憶として、recon（開放ポート）と攻撃（検知）のFactを**実行をまたいで蓄積**。
- 読み方（凡例）: **ホスト ▶ 攻撃面(開放ポート) ▶ 検知した攻撃(クラス:重大度) ▶ リスク(結末)**。
- 繰り返し実行すると知識が積み上がり、全体像が1画面で見える。

## キルチェーン（Strix探索 × Cairn相関）
蓄積したFactを相関させ、単体モジュールでは見えない複合攻撃経路を合成（Factが揃った経路のみ）。
- **[CRITICAL] サーバー完全掌握(RCE)**: recon→traversal/SQLiで足がかり→cmdi/deserializeでroot→横展開・バックドア→完全掌握
- **[CRITICAL] データ全漏洩**: SQLi UNION抽出→2次SQLiでDB全件→IDORで全ユーザー機微情報→なりすまし
- **[CRITICAL] SSRF内部ピボット**: SSRFで内部メタデータ(秘密鍵)→クラウド認証情報→内部横展開
- **[HIGH] セッション乗っ取り**: XSSでCookie窃取/セッション固定/CSRF→セッション乗っ取り→なりすまし

## レポート出力（Markdown・日英）
「レポート出力(MD)」ボタン / `/report` で、蓄積Factから生成・ダウンロード。
- サマリー（重大度別件数）/ 検査カバレッジ表（全クラス × OWASP × CWE）。
- 各検知: 攻撃の仕組み（どう漏れるか）/ ペイロード例 / OWASP・CWEの一言解説 / リスク / 影響 / 実証拠 / 対策。
- 複合攻撃経路（キルチェーン）/ 推奨対策方針。
- **蓄積した実レスポンス（Fact）からのみ構成し、無根拠な記載はしない。**

## 取り込んだOSSの良いとこ（Claude-Driven）
- **Strix**: クラス別の探索/攻撃モジュール、scan-mode（quick / deep=全16クラス）、バナー→CVE候補の版数チェック。
- **Cairn**: Fact-Intent 知識グラフ（記憶）、実行をまたいだ蓄積、Factを相関→キルチェーン合成。
- **CAI / METATRON / PentestGPT**: 構造化レポート/DB記録の発想、OWASP/CWEフレームワーク対応、カバレッジの提示。

## 重要な前提（正直な範囲）
攻撃クラスの「成立」は、**PoC内蔵の脆弱ラボアプリ（:5000）向けに検証**したもの。
- recon（ポート/バナー/CVE候補）は、指定したTARGETの実ホストに対する実測。
- 一方、クラス別シナリオはモックLLMの固定台本（:5000の固定パス向け）なので、Juice Shop等の実アプリにそのまま当てても **“確証”にはならない**（手法デモとして動く）。
- 実アプリの実検証は `auto_vuln_scanner.py` 等のツールを対象パスに合わせて使うのが確実。
- CVE候補はバナー版数からの推定であり、能動的に悪用して確認したものではない。

## 検証の肝：候補 ≠ 確証（Juice Shop実例）
実スキャナの検知は“候補”。手で確認して初めて確証になる。実際にJuice Shopで両方が起きた。

- **× 商品検索UNION = 偽陽性**：`/rest/products/search` にUNIONを送るとスキャナは「候補」を提示。だが `q='`（クオート1文字）を送っても**エラーにならず正常0件** → この版は注入不可。スキャナの `confirm by hand` 注記が正しかった（差分は検索語違いで0件になっただけ）。
- **○ ログインSQLi = 実確証**：`/rest/user/login` に `email=admin@juice-sh.op'--` を送ると**パスワード条件がコメントアウト** → 管理者JWT（`authentication.token`）が返り**認証バイパス成立**。JWTに管理者レコード（email/MD5/role）＝実データ抽出まで確定。
- **教訓の流れ**：① モックで手法を理解 → ② 実スキャンで“候補”を検知 → ③ 手動確認で真偽判定（偽陽性/真陽性）→ ④ 実データで影響確認。**“候補のまま確証扱い”しない**のが過検知を避ける検証の肝。
- 詳細は `security-scan/claude-agent-poc/real-scan-results.md`。

## 実行方法（WSL2 / オフライン）
```bash
git pull
pip install flask requests
python3 security-scan/sqli-lab/vulnerable_app.py   # 対象(:5000/:5001)
python3 security-scan/claude-agent-poc/gui.py        # GUI(:5500)
# ブラウザで http://127.0.0.1:5500/ → フルスキャン
```

## まとめ
- 2ツールだけの最小エージェントが、recon→攻撃16→知識グラフ→キルチェーン→レポートまで一気通貫。
- three.js同梱・モックLLMで完全オフライン。日英UI・日英レポート対応。
- Strix/Cairn/CAI/METATRON/PentestGPT の良いとこをClaude-Drivenで1つに統合。
