# ai-agent-attack-defense(日本語)

**自律型AIエージェント攻撃を“検知する”ためのオープンな防御パック**です。露出確認・トリアージと、**57本の検知ルール(R1–R57)** を、**MITRE ATT&CK / ATLAS** と **OWASP Top 10 for LLM** に対応づけ、*予防 → 検知 → 応答 → 復旧* で整理しています。検知・防御の設計に限定。
**自分が所有している、または許可を得た対象にのみ使用してください。**

English: [README.md](README.md)

## このリポジトリは何か

- 出発点は、オンライン小売を狙った AI エージェント攻撃(Strix / Cairn / Hermes)についての Gambit Security レポート(2026-09-22)。そこから周辺の攻撃にも広げてきました。
- 中身は3つ: その攻撃と周辺の攻撃を捉える**検知ルール**(R1–R57。Sigma / Falco / Datadog / Elastic)、自分のログや版数を読むだけの**小さな確認スクリプト**、本物の AI 攻撃エージェントをサンドボックスで動かして**何が痕跡に残るかを見た記録**。
- 攻撃の手順や、安全機構を回避する方法は含みません。

## AI攻撃エージェントの「2つの型」

![AI攻撃エージェントの2つの型: 道具2つだけの自作型と、150以上の既存ツールを束ねるMCP型](docs/figures/two-agent-types.ja.png)

| | 自作型(依存なし) | 束ね型(MCP) |
|---|---|---|
| このリポで動かした例 | [Claude 自作エージェント PoC](security-scan/claude-agent-poc/) | [HexStrike AI](security-scan/oss-pentest-agent-hexstrike-investigation.ja.md) |
| しくみ | ReAct ループと道具2つ(HTTP を送る・報告する)だけ | LLM が MCP 経由で 150 以上の既存ツールから選び、サーバが実行する |
| 防御側で見えやすいルール | R3・R35・R1 | R7・R6・R35・R1 |

どちらも、LLM は「次に何を試すか」を決めるだけで、実際の処理は普通のプログラムが行います。だから検知ルールは「AI かどうか」ではなく、ログに出る挙動を見ています。上の対応は設計上の見込みで、実際に検知させた結果ではありません。

## 検知ルール R1–R57 の全体像

![検知ルール R1–R57: 攻撃のどの段階をどのルールが見るか、AIエージェント自体や基盤を守るルール、R6 がそれらを束ねる様子](docs/figures/detection-rules-overview.ja.png)

- 全ルールの「見るログ・確かさ・調べるスクリプト」の一覧: [`docs/detection-rules-overview.ja.md`](docs/detection-rules-overview.ja.md)
- 同じ内容のスライド: [`docs/slides/detection-rules-overview.pptx`](docs/slides/detection-rules-overview.pptx)
- 最初の7本(R1–R7)を詳しく: [R1–R7 の図](r1-r7-overview.png) ・ 解説動画 [ナレーション・BGMつき(143秒)](docs/videos/youtube/2026-12-14-r1-r7-explainer-narrated/r1-r7-explainer-narrated.mp4) ・ [音なし(90秒)](docs/videos/r1-r7-explainer.mp4)(ナレーション音声: VOICEVOX:冥鳴ひまり)

(「R」は検知ルール(**Rule**)番号の頭文字。対になる「G」(G1–G6、別の一覧)はガバナンスイベント(**Governance**)の頭文字。正式な定義は [`shared/taxonomy.json`](shared/taxonomy.json)。)

## どこから読むか

| やりたいこと | 読むところ |
|---|---|
| 何が起きたか・このリポで何を作ったか・まだ検証していないことを知る | [セキュリティ問題のまとめ](security-scan/security-summary.ja.md) |
| 全ルールと、それぞれに必要なログを見る | [`docs/detection-rules-overview.ja.md`](docs/detection-rules-overview.ja.md) |
| SIEM なしで自分のログや版数を確かめる | [`scripts/README.ja.md`](scripts/README.ja.md)(全スクリプトの、何を読むか・通信するか・終了コード・実行例) |
| スキャン結果をブラウザで仕分ける | [`vuln_triage.html`](vuln_triage.html) |
| 攻撃連鎖の段ごとに守り方を見る | [`security-scan/defense-playbook.ja.md`](security-scan/defense-playbook.ja.md) |
| 用語を調べる | [`security-scan/glossary.ja.md`](security-scan/glossary.ja.md) |
| 実際に何を、どう試したかを見る | [`docs/verification-status.ja.md`](docs/verification-status.ja.md) |
| `security-scan/` の中身を一通り見る | [`security-scan/README.ja.md`](security-scan/README.ja.md) |

## 全体像の図

![攻撃の概要：AI エージェントの役割と攻撃連鎖7段(高レベル。手順は含まない)](attack-overview.png)

![防御全体像：攻撃連鎖7段と、防御の4層(予防・検知・応答・復旧)、各層のツール](defense-overview.png)

凡例：**本リポ** ＝このリポジトリで実装済み ／ **外部案** ＝外部ロードマップの案。[`defense-layers-and-roadmap.md`](security-scan/defense-layers-and-roadmap.md) で評価したもので、未実装。

![「AIエージェント攻撃」とは：LLMは「判断」(次に何を試すか考える)だけ、実際の実行はnmap/ffuf/curl等の普通のツールが行う。MCP等の橋渡し層は、その間を繋ぐだけでツール自体は無改造](ai-agent-attack-concept.png)

## 主なツール

| パス | 何か |
|---|---|
| [`vuln_triage.html`](vuln_triage.html) | ブラウザで動くトリアージ画面。Semgrep / Trivy / gitleaks / SARIF / netcheck / zgrab2 の出力をドロップすると、優先度・修正案・対応計画を表示。ローカル完結でアップロードなし。 |
| [`netcheck/`](netcheck/) | 確認専用のチェッカー(ポート・バナー・ヘッダ・TLS・管理画面や設定ファイルの露出)。既定ではプライベート範囲のみ。`python3 netcheck/netcheck.py` |
| [`scripts/`](scripts/README.ja.md) | 確認専用のスクリプト群。R ルールのログ検出、版数・CVE の確認、依存関係の照合。一覧表は [`scripts/README.ja.md`](scripts/README.ja.md) にまとめています。 |
| [`security-scan/detections/`](security-scan/detections/README.md) | ルール本体(Sigma / Falco / Datadog / Elastic)と、それぞれの検証の状況。 |
| `.github/workflows/security-scan.yml` + `scripts/summarize.py` | CI スキャン一式：Semgrep・Trivy・gitleaks(`STAGING_URL` を設定すれば ZAP ベースラインも)。下の「CI スキャン」を参照。 |
| [`docs/slides/`](docs/slides/README.md) | 日英のスライド(.pptx)と生成スクリプト。 |

## security-scan/ ── 防御研究一式

AI エージェント攻撃ツール(Strix / Cairn / Hermes、および周辺の攻撃用 AI エージェント)を**防御・検知の観点で**まとめた一式です。日本語の入口は [`security-scan/README.ja.md`](security-scan/README.ja.md)。

- **統合ダッシュボード** `security-scan/dashboard.html` … 攻撃エージェントの俯瞰・検知カバレッジ・予防策を1枚に(オフライン完結)。
- **防御・検知ノート** `security-scan/defense-detection-notes.md` … 偵察/侵入/統括の各段の観測点と、検知ルール・MITRE ATT&CK 対応・トリアージ。
- **検知ルール** `security-scan/detections/` … R1–R57 の実装(Sigma / Falco / Datadog / Elastic。形式ごとの対応は同フォルダの README の表)。
- **系統図** `security-scan/lineage.md` … 起点 URL →ツール要素→検知→防御のたどり(GitHub 上で図が描画されます)。
- **Cairn 認可ラボ** `security-scan/cairn-lab/` … 自分の隔離ラボで動かすためのランブックと設定(攻撃なし mock 検証つき)。
- **Strix ローカル実行 PoC** `security-scan/strix-local-poc/`。
- **CVP 対応** `security-scan/cvp-readiness.md` ＋申請パッケージ `security-scan/cvp-package/`。

## CI スキャン
1. このリポジトリに push すると、`main` への push・プルリクエスト・毎日(18:17 UTC)・手動(Actions タブ > security-scan > Run workflow)で動きます。
2. リポジトリ変数(Settings > Secrets and variables > Actions > Variables)：
   - `FAIL_ON`：`none`(既定)／`critical`／`high`／`medium`／`low`／`secret`。`none` 以外では秘密情報を検出すると必ず失敗。
   - `STAGING_URL`：自分が所有する**ステージング**の URL。未設定なら ZAP をスキップ。**本番や第三者には絶対に向けないこと。**
3. 結果：ジョブのサマリと `security-scan-results` アーティファクト(JSON)。その JSON を `vuln_triage.html` に読み込ませます。
4. 集計のオフライン実行：`python3 scripts/summarize.py <JSONのあるディレクトリ> --fail-on high`。
5. SIEM への送信：`--format elastic --out scan.ndjson`(ECS NDJSON)または `--format datadog --out scan.json`(Datadog Logs JSON)。検知ルールと同じ基盤に CI の指摘を流せます。

## 検証の状況

GitHub Actions のワークフロー(scan と consistency)は `main` で緑です。実機で試したこと・合成ログだけで確かめたこと・サンドボックスからは試せなかったこと(Strix・CAI の PoC の経緯を含む)の詳しい記録は [`docs/verification-status.ja.md`](docs/verification-status.ja.md) に移しました。スキャナの結果はツールの版に左右されるため、指摘は手がかりであって証明ではありません。

## 関連ガイド(Gumroad)

このリポジトリをもとに書いた有料のガイド(PDF、英語)です。リポジトリ自体は無料のままで、ガイドは解説と練習用の素材を足したものです。

| ガイド | 内容 | 価格 |
|---|---|---|
| [AI-Agent Attack Defense Playbook](https://windexm.gumroad.com/l/bdvisu) | 防ぐ・見つける・対応する・確かめる | $12 |
| [AI Live-Fire](https://windexm.gumroad.com/l/kztyu) | 生成 AI が自分で本物のセキュリティ試験を動かすとき | $9 |
| [Reading Logs with an LLM](https://windexm.gumroad.com/l/igixpf) | syslog から攻撃の兆しを見つける(PDF + 練習用ログ 4 本) | $9 |
| [Reading Packets with an LLM](https://windexm.gumroad.com/l/grpqci) | まず数えてから聞く(PDF + 練習用キャプチャ 6 本) | $12 |
| [AI-Security & Agent-Defense Glossary](https://windexm.gumroad.com/l/lomgna) | やさしい言葉の用語集 | 価格は自由($5 から) |

ガイドの一覧: https://windexm.gumroad.com
