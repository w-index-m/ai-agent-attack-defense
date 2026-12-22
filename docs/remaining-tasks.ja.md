# 残タスク一覧

2026-12-11 時点(2026-11-06 版からの更新)。11/6 以降の作業(検証ゲートの棚卸しと R1〜R31 の Gate 2/3 到達、
R32〜R34 の追加、`vuln_triage.html` のボタン化と Windows 実機での確認、`sqli-lab` の IPA 未対応 4 項目と
Juice Shop での実機確認、SQLi の 9 分類とパワポ、GTIG・ARTEX の突き合わせ、Vuls 取り込みなど)を反映し、
**残っていること**を、1か所に集めたもの。
各項目に、「何が分かっていて、何が分かっていないか」を書く。完了したら、消すか、「完了」に移す。

> 更新のしかた: 作業を終えたら、この表を直して、PR に含める。長い説明は、各ノート(`security-scan/*-notes.md`)に書く。

## 1. 調査が必要(原因が分かっていない、または一部しか分かっていない)

| 項目 | 分かっていること | 分かっていないこと |
|---|---|---|
| **突き合わせ不可の 2 件**(`golang.org/x/text` の `CVE-2026-56851`、`CVE-2026-56852`) | **原因を切り分けた**(診断の出力)。GHSA には、この 2 件の記載はあるが、**影響を受けるパッケージの項目が空**(「GHSA 側の記載: パッケージの記載なし」)。名前やエコシステムの違いではない。ツールは、想定どおり「突き合わせ不可」と報告している(一致と偽らない)。16 件中 14 件が一致 | GHSA の記載にパッケージが無い理由(審査前の記載などが考えられるが、未確認)。サンドボックスからは GHSA・OSV に届かず(プロキシで拒否)、これ以上の調査には PC か Actions が必要 |
| **AI-SAST の精度**(3B・7B とも完了) | 3B(独立 5 回): 検出 3〜6/11(平均 5.0)、誤検知 1〜2、本物を打ち消した回が 2 種類で 2/5。7B(独立 5 回): 検出 5/11・誤検知 1(SSRF のみ)が毎回同じで安定、本物を打ち消した回は無し。ただし見逃し 6 種類はルールだけと同じ。`verification-gates.md` では、AI の判定を「Gate 0 未満」と整理済み | より大きなモデル、または別アプリで、見逃しの幅が広がるかは未確認 |
| **`traversal` クラスの自動判定が Windows で効かない**(2026-12-08 に実機で判明) | `auto_vuln_scanner.py` の `TRAVERSAL_PAYLOADS` が `/etc/passwd` 決め打ちのため、Windows では脱出に成功しても読む先が無く `404` になり、「No indicators found」(誤った「安全」判定)になる。脆弱性自体は、相対パス(`../vulnerable_app.py`)の手動確認で実在を確認済み | OS に依存しない判定(相対パスで自分のソースを読むなど)に直すか。直すまでは、Windows での `traversal` の結果は信用できない |

## 2. PC なしで、できること(自動で進められる)

| 項目 | 内容 | 優先度 |
|---|---|---|
| **`traversal` の判定を OS 非依存にする** | 上の 1. の件。ペイロードと判定に、OS に依存しない相対パスを足し、`run_regression.py` で脆弱版/修正版のペアを確認する | 中 |
| **`vulnerable_app.py` の空きポート自動選択** | `run_regression.py` 側は空きポートを自動で選ぶようにしたが、`vulnerable_app.py` を直接起動する手順では、Windows で 5000/5001 が使えず、黙って誤った「安全」判定になる。起動失敗をはっきり表示するか、自動で空きポートを選ぶ | 中 |
| **GitHub Actions の更新** | `actions/checkout@v4` などが Node.js 20 を使っており、廃止予定の警告が出ている(3 つのワークフローとも未更新) | 低 |
| **`crosscheck` の CI への組み込み** | 今は手動の試験用ワークフローだけ。`dep_cve_check` の後に、自動で突き合わせるか | 低(要検討) |
| **`go.mod` への対応** | `go.sum` は、使われない古い版も含むため、誤検知が出る。`go.mod` のほうが、実際の版に近い | 低(要検討) |
| **`php2shell` の件** | PHP 8.1 以前の「公式の修正版なし」の記載を、php.net のアドバイザリで裏取りしていない(`sqli-lab/README.ja.md` の修正済みバージョン表) | 低 |
| **`security-summary.ja.md` の「次にやること」の同期** | この文書と、内容が重なる。どちらを正とするか決める | 低 |
| **SQLi の未対応 2 分類**(⑦スタック済みクエリ、⑧Out-of-band) | `sqli-lab-coverage.ja.md` で「未対応」。SQLite のデモアプリでは再現しにくく、別の DB(PostgreSQL 等)や外部送信の仕組みが要る | 低(要検討) |

## 3. あなたの PC が必要

| 項目 | 内容 |
|---|---|
| **`--llm-payloads`/`--llm-class` の実物の Ollama での確認** | サンドボックスからは `registry.ollama.ai`/`ollama.com` に届かず(403)、モックでの配線確認のみ。Juice Shop でも、モック LLM(台本)経由での確認まで(2026-11-27)。実物のモデルが自分で手口を出すところは未確認 |
| **Juice Shop の UNION 取得を、モック LLM 経由で実機確認** | `mock_llm_server_juiceshop_union.py` はサンドボックスの模擬サーバーでのみ確認済み。手作業での UNION 取得(③)は実機で確認済み(2026-11-27)だが、モック LLM 経由の最終確認は、利用者側の実行待ち |
| **Strix の再実行**(Juice Shop 向け台本を含む) | Windows + Docker Desktop + モックの応答サーバーへの接続を、非 root 化後に再確認する(途中で停止中)。2026-11-27 に Juice Shop 向けの台本(`mock_llm_server_juiceshop.py`)を追加済み。プロトコルの往復はサンドボックスで確認済みで、WSL2 での完走は未確認 |
| **PentestGPT(従来型)の実行** | WSL から Ollama には届いた(`Sessions initialized.` まで確認)。的(`127.0.0.1` のラボ)を渡して、実際にタスクを受けて、提案を返すところは、未確認 |
| **Vuls の取り込みを、本物の出力で確認** | `vuln_triage.html` への Vuls 結果 JSON の取り込み(2026-11-19)は、手で作ったサンプルでのみ確認。本物の Vuls の出力では未実施 |
| **クラウド・CI の監査ログの下書きを、実ログで確認** | `cloud_audit_check.py` と `detections/drafts/`(AWS・GCP・GitHub)は、実物の監査ログが無く、下書き・未検証のまま |
| **ローカルスキャナー呼び出しの Trivy** | `local_scan_server.py` 経由で、Semgrep・gitleaks・netcheck は Windows 実機で確認済み。Trivy だけ未確認 |
| **WSL ミラーモードでのラボの起動** | Windows ネイティブ(PowerShell)では、`VULN_APP_PORT=5100` などで起動し、`sqli`・`xss` の検出がサンドボックスと一致することを確認済み(2026-12-08)。WSL のミラーモードでの起動は未確認 |
| **自分のプロジェクトへの適用** | `pip freeze > requirements.txt` などで、実際の依存関係を書き出し、`dep_cve_check.py` にかける |
| **PC の `main` を最新にする** | `git checkout main` と `git pull` |
| **一時ファイルの削除** | `req_test.txt`、`*.sarif`、`g*.md`、`packages.lock.json` など(リポジトリには入れていない) |

## 4. 判断が必要(あなたの決定待ち)

- `local-ai-sast` には `LICENSE` が無い。**今後も試験に使うか**(取り込みや再配布はしない方針)。
- SQLi の未対応 2 分類(⑦⑧)を、別の DB を用意してまで再現するか。

## 5. 検証の状態(まだ「未確認」のもの)

| 項目 | 未確認の内容 |
|---|---|
| 返った CVE の中身 | 14 件は、GHSA と修正版が一致(実データ)。それ以外の項目(説明文、影響範囲)の、個別の突き合わせは未実施 |
| 検知ルールの本物のログでの確認 | R1〜R10・R12〜R31 は、サンドボックスの合成ログで陽性/陰性を確認(Gate 2)。R12 以外は一次情報源の裏取り(Gate 3)まで済み。本物のログ形式での確認は無い。R11 は「実装不能・意図的に断念」 |
| Cisco ASA/FTD の SSL VPN ポータル検知(`netcheck`) | 一般に知られているパス・応答の特徴から判定しているが、本物の Cisco 機器では未検証 |
| Cisco IOS/IOS XE の SSH の CVE | Web 検索で再調査(二次情報のみ)。Cisco 公式アドバイザリでの裏取りは未実施 |
| `cairn dispatch` を通した全体の経路 | 非 root 化(2026-11-04)の後は未確認。`cairn` 本体を、この環境で動かしていない |

## 完了したこと(参考)

- `dep_cve_check.py` / `ghsa_lookup.py` の実通信の検証、終了コード 2、CVE 単位のまとめ、コミットハッシュの短縮
- NuGet(`.csproj`、`packages.lock.json`)、`poetry.lock`、`uv.lock`、`go.sum` への対応(`uv`・`poetry`・`go`・`dotnet` が
  生成した実物の 4 形式を、PC で OSV にかけて確認済み)
- CI への組み込み(依存関係の照合、CVE の詳細、`summarize.py` の要約)
- `crosscheck_osv_ghsa.py`(OSV の修正版を GHSA と突き合わせる)と、実データでの確認(16 件中 14 件が一致)
- `sqli-lab` のポートを、環境変数で変えられるようにした
- AI-SAST の試験用ワークフロー、比較スクリプト、集計スクリプト(3B・7B とも独立 5 回、完了)
- PentestGPT を、実機の WSL2 + Ollama で起動する記録
- 作り方のまとめ(`docs/how-we-built-this.ja.md`)、残タスク一覧(この文書)、スライド(`docs/slides/ai-built-tools-process.pptx`、
  12 枚以上)
- Semgrep の CI 修正(`--config p/default` を明示)と、**残り 13〜15 件の指摘の確認**(緊急・高は無し。TLS 検証なし・
  `pickle` 使用は、診断ツール自身の意図どおりの挙動と確認。`dynamic-urllib-use-detected` は、固定 URL は問題なし、
  利用者が渡す URL は `http`/`https` 以外を拒否する検査を追加して対応)
- Dockerfile・`worker-mock.Dockerfile` の非 root 化(`scanner`、`node`)。ビルドと動作を実際に確認
- Trivy・gitleaks の CI ステップに、結果ファイルが無いときの警告を追加(`|| true` で隠れる失敗への対策)
- Semgrep の指摘の一覧(重大度・ルール ID・場所)を CI のログに出すステップを追加
- `netcheck` の実機検証: 本物の Apache 2.4.58(`SENSITIVE_FILES` 15/15)・nginx 1.24.0(14/15、残り 1 件は Apache 専用
  機能で想定どおり)、ブラウザ(Chromium、PC 幅・スマホ幅)、本物の `sshd`(OpenSSH 9.6 は判定されないことを確認)
- `sqli-lab` の SQL インジェクションを、自分のラボ(`vulnerable_app.py`)で実際に動作確認(脆弱版で 5 件検出、
  修正版で誤検知 0)
- `auto_vuln_scanner.py` に、Strix が持つ「自動発見」「未知のパターンへの適応」「汎用性」を、脆弱性を突かずに/
  判定を安全側に保ったまま追加: `--discover`(ソースの静的読み取り)、`--crawl`(GET のみの動的な閲覧)、
  `--llm-payloads`(判定は既存ルールのまま、LLM は追加ペイロードのみ)、`--llm-class`(LLM は安全な判定タイプの
  パラメータのみ。コードの `eval`/`exec` はしない)
- 検知タグ(R1–R17)が、`defense-detection-notes.md`(説明文)・`shared/taxonomy.json`(唯一の定義)・
  `detections/`(実ルール)という、同じ定義の 3 つの形態であることを明記

### 2026-11-06〜12-11 に終わったこと

- **検証ゲートの整理**(`verification-gates.md`): R1〜R31 のすべてに到達ゲートを明記。R11 以外は合成ログで Gate 2 に到達し、
  R12 以外は一次情報源の裏取りで Gate 3 に到達。R11 は「実装不能・意図的に断念」と明記
- **検知ルールの追加**: R32(永続メモリ汚染による二次的な指示注入)、R33(外部 webhook・OAST 系への通信)、
  R34(エディタ以外による AI IDE 設定の書き換え)、R8-DB。検知スクリプト 19 本を CI の回帰テストに組み込み
- **新しい点検スクリプト**: `proxy_egress_check.py`、`llm_instruction_in_code_check.py`、
  `ai_tool_config_secret_check.py`、`cloud_audit_check.py`(下書き)、`patch_suggest.py` の強化
- **`vuln_triage.html`**: 確認専用スクリプトのボタン化、カテゴリ別の見出し、Windows 用ランチャー
  (`start-local-scan-server.bat`)、Playwright での動作確認、SARIF 読み込みの実機確認、Vuls 結果の取り込み(サンプルのみ)
- **Windows 実機での確認**: `netcheck`・`os_patch_check_windows.py`・`node_version_check.py`(2026-11-10)、
  `sqli-lab` の `sqli`・`xss`(2026-12-08、サンドボックスと件数まで一致)
- **`sqli-lab`**: IPA 未対応だった 4 項目(session_fixation など)を追加、19 クラスの対応表、
  回帰テストの空きポート自動選択、`sqli_union`・`open_redirect`・`sqli_inline` を追加(22 クラス 44 パターン)
- **OWASP Juice Shop での実機確認**: ③UNION ベース(全テーブル定義の取得)、Open Redirect(許可リストのバイパス、
  モック LLM 経由)、⑨Inline クエリ型
- **SQLi の資料**: 8 分類から 9 分類へ拡張、パワポに Juice Shop の実践記録、楽天証券の不正アクセス事例、
  各手口の登場時期を追加し、無関係なスライドを削除
- **外部情報との突き合わせ**: GTIG AI Threat Tracker(2026 年 9 月・11 月)、GTIG/Mandiant「ARTEX and Friends」、
  Project YATA-Shield、frame(SAST)の試験

### PR #143(2026-11-05、マージ済み)の確認記録

CI の結果: 成功。緊急 0、高 0、中 15、低 2、秘密情報 0 件(`main` と同じ水準で、この PR による増加なし)。

実際に確認した中身:
- URL スキームの検査(`http`/`https` 以外を拒否)
- 突き合わせ不可 2 件の原因の記録
- `netcheck` の実機検証(Apache・nginx・sshd・Chromium)
- `sqli-lab` の `--discover`・`--crawl`・`--llm-payloads`・`--llm-class`(すべて実行して確認済み)
- `docs/how-we-built-this.ja.md`・`docs/remaining-tasks.ja.md` の更新
- `detections/README.md`・`defense-detection-notes.md` の R1〜R7 の整理
