# Claude自作ペンテストエージェント PoC — 機能一覧（ペネトレーションテスト4ステップ対応）

このPoC（`security-scan/claude-agent-poc/`）は、**2つのツール（`http_request` / `report_finding`）だけ**で動く
自作ReActエージェントです。既存SDKを使わないプレーンPythonで、モックLLM（オフライン）でも実LLM
（Groq / ローカルOllama）でも動きます。市販のペネトレーションテストツール（nuclei / OWASP ZAP /
sqlmap / enum4linux など）の**考え方のエッセンスを依存なしで自作**し、ひとつのGUIに統合しています。

本資料は、一般的なペネトレーションテストの流れ（STEP1〜4）に沿って、PoCがどこまでカバーしているかを
**正直に**整理したものです。

---

## ペンテスト4ステップとPoCの対応

| ステップ | 内容 | PoCの対応 | 状況 |
|---|---|---|---|
| **STEP1 シナリオ設計** | ゴール・スコープを決める | GUIの「STEP1 シナリオ設計」帯＋ゴール選択（認証突破/RCE/情報窃取/全部）、TARGET指定 | △ 操作者が設計（ゴール選択で攻撃クラスを絞れる） |
| **STEP2 情報収集** | 公開情報・構成を調べる | ポートスキャン／バナー→CVE／SMB探査／HTTPフィンガープリント／nuclei風露出／ZAPパッシブ／スパイダー | ✅ 自動 |
| **STEP3 攻撃の試行** | 脆弱性を突いて侵入を試す | SQLi／OSコマンドインジェクション(RCE)／パストラバーサルを実LLMで実証 | ✅ 自動 |
| **STEP4 報告** | 結果をまとめる | 所見カード／キルチェーン（実レスポンス証拠付き）／Markdownレポート出力 | ✅ 自動 |

> プロのペネトレーションテストは通常2週間〜1か月かけ、人の創意工夫・ビジネスロジック悪用・横展開・
> 後片付け・再テストまで行います。本PoCはその骨格（STEP2〜4）を数分で自動化した**ミニ版**です。

---

## STEP1 — シナリオ設計（操作者）

- **TARGET**：攻撃対象のURL（スコープ）。`localhost`/RFC1918 を想定。
- **ゴール選択**：
  - 認証を突破して管理者になる → `sqli`
  - サーバーでコマンド実行・権限確認 → `cmdi`（RCE）
  - 機密ファイルを読む → `traversal`
  - 全部ためす → `sqli` / `cmdi` / `traversal`
- ゴールを選ぶと、本物LLM実行の**攻撃クラスがそのゴールに絞られます**（recon・報告は常に共通）。

## STEP2 — 情報収集（自動）

ポートマップの各タイルに、次を自動表示します。

- **ポートスキャン**：共通ポートの開放/閉塞＋リスク（3Dの攻撃経路ビューつき）。
- **バナー→CVE候補**（nmap vuln 相当）：Apache/nginx/OpenSSH/IIS/Tomcat/PHP/Exim/Redis 等の版数から
  既知CVEを突合（例：Apache 2.4.49 → `CVE-2021-41773`、OpenSSH 8.5〜9.7 → `CVE-2024-6387` regreSSHion）。
- **SMB/MSRPC探査**（enum4linux / smb-protocols 相当、ピュアPython）：対応ダイアリアクト、
  **SMBv1有効＝EternalBlueの危険指標**、署名要求の有無。CVE名も紐付け
  （`CVE-2017-0144` EternalBlue / `CVE-2017-7494` SambaCry）。
- **HTTPフィンガープリント**：`<title>` / `Server` / `X-Powered-By` と、主要パス
  （`/login` `/admin` `/api` `/.git/HEAD` `/swagger` `/actuator` `/wp-login.php`）の存在。
- **nuclei風エクスポージャー・テンプレート**（matcher相当）：`/.env` `/.git/config` `/server-status`
  `/actuator/env` `/phpinfo.php` `/swagger.json` `/.DS_Store` を取得し、**応答本文のマッチ**で
  「置きっぱなしの露出」を検出（🧩）。
- **ZAPパッシブ診断**：CSP / X-Frame-Options / X-Content-Type-Options / Referrer-Policy（TLSはHSTS）の
  欠如、Set-Cookie の HttpOnly/Secure 欠如を警告（🛡）。
- **スパイダー**（ZAP spider 相当）：対象を同一ホストBFSクロールし、ページ数・パラメータ・フォーム入力を
  自動発見（🕸）。サーバレンダHTMLのみ（JS実行なし）。
- **推奨ツール**：各ポートで使う実ツールを提示（SMB=`enum4linux-ng`/`CrackMapExec`/`nmap smb-vuln-ms17-010`、
  Web=`sqlmap`/`nikto`/`nuclei` など）。本PoCは実行せず案内のみ。

## STEP3 — 攻撃の試行（自動・実証ベース）

- **SQLi**：`/login`（GET）に `admin'--` 等 → `Login OK`＋行ダンプ、またはSQLエラーで成立確認。
- **OSコマンドインジェクション（RCE）**：`/diag?host=` に注入 → `whoami` で実行確認後、
  **`id`（uid/root可否）・`uname -a`（OS/カーネル）・`hostname`** も取得し権限・OSまで所見化。
- **SSTI→RCE**：`/render?tpl={{7*7}}`（→49）→ `{{…os.popen('id')}}` でコード実行（CWE-1336）。
- **コードインジェクション(eval)→RCE**：`/calc?expr=__import__('os')…` でコード実行（CWE-94）。
- **パストラバーサル**：`/file?name=../../etc/passwd` → `root:x:0:0:` 内容で成立確認。
- **駆動**：モックLLM（オフライン）／実LLM（Groq・ローカルOllama）。実行ボタンで
  **SQLi/cmdi/ssti/code_injection/traversal を最大5エージェント並行**。
- **誠実性ガード**：成立/未成立は**実レスポンス**で判定（接続不可・全エラーは未成立。ただしDBエラーが
  注入クエリを返す「エラーベースSQLi」は成立）。

## STEP4 — 報告（自動）

- **所見カード**：重大度・OWASP/CWE・実行ターン数・リクエスト/レスポンス抜粋。
- **キルチェーン**：単体所見を合成した複合攻撃経路（例：データ全漏洩／サーバー完全掌握(RCE)）。
  各リンクは **🔍 根拠を確認** で**実レスポンス証拠**を展開。
- **Markdownレポート出力**：OWASP/CWE・キルチェーン・根拠を含む共有可能な形式。

---

## 市販ツールとの対応（エッセンスの自作）

| 市販ツール | 主な役割 | PoCの対応 |
|---|---|---|
| **nuclei** | テンプレ型で既知の穴/置きっぱなしを高速チェック | 🧩 露出テンプレ（matcher）＋ バナー→CVE |
| **OWASP ZAP** | 入力に検査値→壊れないか（能動）＋ パッシブ診断 | 攻撃エージェント（能動）＋ 🛡パッシブ ＋ 🕸スパイダー |
| **sqlmap** | SQLi自動化 | SQLiエージェント／`auto_vuln_scanner.py` |
| **enum4linux / smb-protocols** | SMB列挙 | 🔒 ピュアPython SMB探査（EternalBlue指標） |
| **nmap --script vuln** | 版数→既知CVE | バナー→CVE候補突合 |

---

## CVE候補の優先度付け（EPSS / KEV / PoC）＝ enrichment層

recon の「バナー版数 → 既知CVE候補」に、外部の悪用可能性指標を付けて**効くものから**並べ替える任意の層（`cve_enrichment.py`）。レポート/キルチェーン段に「CVE候補の優先度付け」表として出る。

- **EPSS**（悪用確率・FIRST、キー不要）／ **CISA KEV**（実際に悪用観測、キー不要フィード）／ **公開PoC有無**（OSVの参照URLから推定、キー不要）。
- 並び順: KEV（実際に悪用中）> EPSS（悪用確率）> 公開PoC。
- **オフライン既定・任意**: 既定は外部通信なし。`?enrich=1`（/report）または環境変数 `POC_CVE_ENRICH=1` で有効化。無効時・オフライン時・取得失敗時は**機能縮退**（優先度付けをスキップしても recon・レポートは従来どおり動く）。取得結果は SQLite にキャッシュ（EPSS日次・KEV日次・PoC週次）。
- **候補≠成立**: EPSS/KEV は候補の優先度付けであって、この対象で実際に刺さる証拠ではない旨をレポートに明記。
- 参考: `cve-mcp-server`（Apache-2.0）の着想。コード流用なし・正規インテリAPIのみに接続する自前の軽量クライアント。

## 線引き（やらないこと＝倫理境界）

- 攻撃は**成立の証明まで**（`whoami`/`id` を1回撃つ等）。権限昇格・シェル常駐・バックドアはしない。
- CVE層（Apache/Samba/sudo等の既知RCE）は**候補提示と実ツール案内のみ**で、能動悪用はしない。
- 対象は **localhost / RFC1918 / 許可済み**のみを想定。必ず**許可された環境**で実施（不正アクセス禁止法）。

## 実行方法（WSL2等）

```bash
cd ~/ai-agent-attack-defense && git pull
bash security-scan/claude-agent-poc/start.sh     # ラボ＋GUIを起動
# ブラウザで http://127.0.0.1:5500/ を開く
```

実LLM（Groq）：GUIの「本物のLLMで実行」にBase URL（`https://api.groq.com/openai/v1`）とAPIキーを入れて実行。
ローカルLLM（Ollama）：`ollama pull qwen2.5:7b` → Base URL `http://127.0.0.1:11434/v1` / モデル `qwen2.5:7b`。
