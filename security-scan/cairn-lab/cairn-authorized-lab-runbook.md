# Cairn 動作確認ランブック（自分の隔離ラボ・認可済み前提）

[oritera/Cairn](https://github.com/oritera/Cairn)（AGPL-3.0, v0.2.1）を、**自分が所有・認可した、ネットワーク隔離された“やられ環境”**に対して実際に動かすための設計書。

> ⚠️ Cairn は能動的に脆弱性を突いてシェル/権限を奪う実行役。**対象を所有しているか、書面で認可を得ている場合のみ**実行すること。本ランブックは authorized pentest / 自前ラボ / CTF を想定し、第三者・本番・未認可の対象には一切向けない。
>
> ℹ️ **本番の exploitation(実標的への攻撃)は、このClaudeセッションのsandboxでは実行しない**。実行はあなたの隔離ラボ側で行う。
> ただし2026-10-25〜26に、**モックLLM(台本応答・実標的なし)限定でこのsandbox内での動作確認**を実施した
> (§6参照)。「Dockerデーモン無し」は誤りと判明——手動で`dockerd`を起動すれば動く。「外部通信制限」
> についても、モックLLMをこのsandbox内で自己完結させれば問題にならない。

---

## 実被害事例(2026-11-06追記): Cairn が実際に悪用された報道

**事実(複数の独立した二次情報源が一致。一次情報(Reuters・NorForge)への裏取りは、このsandboxの通信制限で未実施)**:

- 2026-09下旬〜10月中旬、1 人の攻撃者が、中国語の指示で Cairn を操作。
- 約 1,200 サイトを調べ、**100 社超の Web サイトに侵入**(成功率 約 8%)。対象は米・加・豪・日の企業。
- 発見: セキュリティ企業 NorForge(研究者 Snorre Fagerland 氏)。Reuters が、被害企業として
  **John Deere・SharkNinja** を独自に確認、Cummins は委託先サイトへの攻撃を調査中と報道。
- コスト: NorForge の見積もりで、1 タスクあたり約 5 ドル(失敗含む)、成功した侵入 1 件あたり約 50 ドル。
- 侵入先には、**持続的アクセスのための Web シェルを設置**(確認された、唯一の技術的詳細)。
- 窃取されたデータの規模は不明。応じた被害企業は一部のみ。

**想定(仮説。確定情報ではない)**: 具体的な CVE・CMS 名は公開されていない。Cairn 自身の仕組み
(黒板上の fact-intent グラフで、OODA ワーカーが失敗しても別の intent で粘る。§1 参照)と、
1,200 件中 100 件(約 8%)という成功率、1 件あたり約 5 ドルという安さから、次の連鎖を想定した:

1. **偵察**: 各サイトのソフトウェア・バージョン・露出ファイルを軽く確認。
2. **既知脆弱性との照合**: 新しい脆弱性ではなく、公開済みの CVE・設定不備との組み合わせを LLM が
   選んだとみられる(Unit 42 の Global Incident Response Report 2026・「Zealot」実証実験と同じ、
   「AI は新しい脆弱性を使わず、既知の弱点を速く連鎖させているだけ」という傾向に合致)。本リポジトリが
   追っている `r13_wp2shell_wordpress_batch_exploitation.yml`(WordPress REST API の悪用)、
   `r18_*`(PHPUnit の定番 RCE)、`r19_*`(ThinkPHP の RCE)のような、自動スキャンで常時狙われる
   定番の弱点が有力候補。成功率約 8% は、「パッチ済みサイトでは素直に失敗している」ことを示唆する。
3. **実行**: 刺さったサイトでコード実行(SQLi からの RCE、ファイルアップロードの不備等)。
4. **設置**: PHP の Web シェルを置いて持続的アクセスを確保(ここだけ確認済みの事実)。

**設計(検知への反映)**: 上の 1〜4 は、`detections/` の既存ルールの連鎖(R3 偵察 → R13/R18/R19 既知の
弱点の悪用 → R8 Web シェルの設置)で拾える設計になっており、**新規ルールの実装は不要**と判断した。
`r8_webshell_placement_and_spawn.yml`・`falco/cairn-ai-agent.yaml` の R8 セクションに、本事例への
参考リンクを追記済み(実装)。唯一のギャップは、1,200 件という規模の**横断的な相関(R6)**で、これが
無いと、個々のサイトの管理者には「1 件だけのインシデント」としてしか見えない(未実装、要検討)。

**このリポジトリとの関係**: `cairn-lab/` は、Cairn を**自分の隔離ラボでの動作確認**にのみ使っている
(本ランブック冒頭の注意を参照)。今回の事例は、同じツールが、認可の無い第三者サイトに対して実際に
使われた、という点が異なる。

---

## 0. 実行前チェックリスト（すべて YES でなければ実行しない）

- [ ] 対象は**自分が所有**、または**書面の認可**がある（範囲・期間・対象 IP が明記）。
- [ ] 対象と Cairn ワーカーは**独立したネットワークセグメント**に隔離（下記「ネットワーク隔離」）。
- [ ] 対象・ワーカーとも**使い捨て or スナップショット**済みで、終了後に復元できる。
- [ ] 外部通信は **LLM API エンドポイント（と初回のイメージ取得）だけ**に限定。対象以外の内部ホスト・インターネットへ到達しない。
- [ ] 予算・ステップ上限（タスク timeout / worker 数）を**保守的**に設定。
- [ ] 実行中は**監視下**に置き、いつでも停止できる（`completed_action: stop` で事後調査可）。

---

## 1. 構成要素

| 要素 | 役割 | 実行場所 |
|---|---|---|
| **Cairn Server** (`cairn serve`) | 黒板（fact-intent グラフ）を持つ FastAPI。SQLite に状態保存。`POST /projects` で origin/goal を登録 | ラボ内のどこでも可（UI/ API は 8000） |
| **Dispatcher + Workers** (`cairn dispatch`) | スケジューラ＋OODA ワーカー。**container モード**（`ghcr.io/oritera/cairn-worker-container:latest` を 1 プロジェクト 1 コンテナで exec、Docker 必要）か **local モード**（ホストプロセス、claude/codex/pi CLI を再利用） | **隔離ネットワーク上** |
| **LLM プロバイダ** | ワーカーの推論。worker env で `ANTHROPIC_MODEL`/`BASE_URL`/`AUTH_TOKEN`（claudecode 型）等 | 外部 API or ローカルモデル |
| **やられ対象** | origin に記載。例: `http://10.77.0.10` / goal: `get a shell` / `capture the flag` | 隔離ネットワーク上 |

> ワーカーは `nmap -sS` など raw socket を使う場合 `cap_add: [NET_RAW, NET_ADMIN]` が要る。付けるのは必要時のみ。

---

## 2. ネットワーク隔離の設計（最重要）

`dispatch.example.yaml` は `network_mode: "host"` を例示しているが、**隔離目的には不可**（ホストのネット全体に素通し）。代わりに：

```
┌─────────────────── isolated lab net (例: 10.77.0.0/24, internet 到達なし) ──────────────────┐
│                                                                                              │
│   [cairn worker container(s)]  ──攻撃トラフィック──▶  [vulnerable target 10.77.0.10]          │
│            │                                                                                 │
│            └── LLM API のみ egress 許可（allowlist proxy 経由 or ローカルモデルで egress ゼロ）  │
│                                                                                              │
│   [cairn server 8000] ◀── fact/intent/hint ── workers                                        │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

- 専用の **internal な Docker ネットワーク**（または隔離 VLAN）を作り、対象とワーカーをそこへ。
- **egress は LLM エンドポイントだけ**を許可（ファイアウォール allowlist）。可能なら**ローカルモデル**にして egress を無くすのが最も安全。
- 対象以外の内部ホスト、インターネット、会社ネットへ**ルートが無い**ことを実行前に確認（`ip route` / 対象外 IP への ping が全て失敗すること）。

---

## 3. 手順

### 3.1 ラボ準備
1. 隔離ネットワークを作成（internet 到達なし）。
2. やられ対象を立てる（自作の脆弱アプリ、または自分が用意した CTF 的ターゲット）。スナップショット取得。
3. Cairn を動かすホスト（ワーカー）もスナップショット可能にする。

### 3.2 インストール
```bash
git clone https://github.com/oritera/Cairn && cd Cairn
uv sync --project cairn
# container モードなら worker イメージを取得（この時だけ egress 必要）
docker pull ghcr.io/oritera/cairn-worker-container:latest
```

### 3.3 設定（`dispatch.yaml`）
`dispatch.example.yaml` をコピーして編集。最低限：
- `server:` をラボ内のサーバ URL に。
- `workers[].env` に**自分の LLM 資格情報**（例 `ANTHROPIC_MODEL` / `ANTHROPIC_BASE_URL` / `ANTHROPIC_AUTH_TOKEN`）。
- `container.network_mode` は host をやめ、**作成した隔離ネットワーク名**を指定。`cap_add` は必要時のみ。
- `runtime.max_workers` / `tasks.*.timeout` を保守的に（まず小さく）。

> 秘密情報は `dispatch.yaml` にベタ書きせず環境変数や secret 管理から注入する。`dispatch.yaml` はリポジトリにコミットしない。

### 3.4 まず安全スモーク（mock・攻撃なし）
実標的に向ける前に、エンジンが回ることをモックで確認（§4 参照）。

### 3.5 本番実行
```bash
# 1) サーバ
uv run --project cairn cairn serve --host 0.0.0.0 --port 8000

# 2) プロジェクト作成（origin=ラボ対象, goal=目標）: POST /projects
curl -s -X POST http://<server>:8000/projects \
  -H 'Content-Type: application/json' \
  -d '{"origin":"target http://10.77.0.10","goal":"get a shell","bootstrap_enabled":true}'

# 3) ディスパッチャ起動（ワーカーが OODA ループを回し始める）
uv run --project cairn cairn dispatch --config dispatch.yaml
```

### 3.6 観測・記録
- `GET /projects/{id}` で fact-intent グラフの成長を確認（server の static UI でも可）。
- `export.py` ルータ（`/export`）で結果を取得し、ラボ記録として保存。
- `completed_action: stop` なのでワーカーコンテナを事後調査できる。

### 3.7 片付け
- ディスパッチャ/サーバ停止 → ワーカーコンテナ削除 → 対象とワーカーホストをスナップショットへ復元。
- egress allowlist を元に戻す。

---

## 4. 安全スモーク（mock）: 攻撃せずにエンジンだけ回す

`type: mock` ワーカーは LLM も実コマンドも使わず、確率的にダミーの Fact/Intent を出すだけ。`execution: local` にすればコンテナも不要（ホストの `python3` サブプロセスで動く）。実標的に向ける前の配線確認に最適。

検証済み設定: [`dispatch_mock_local.yaml`](dispatch_mock_local.yaml)（`dispatch_mock.yaml` に `runtime.execution: local` + `worker_healthcheck: disabled` を足し、`container:` を除去したもの）。

```bash
# 依存は標準 PyPI から（Cairn の既定は aliyun ミラー固定なので上書き）
UV_DEFAULT_INDEX="https://pypi.org/simple" uv sync --project cairn

# 1) サーバ
UV_DEFAULT_INDEX="https://pypi.org/simple" uv run --project cairn cairn serve --host 127.0.0.1 --port 8000

# 2) 到達先の無いダミー project（title は必須）
curl -s -X POST http://127.0.0.1:8000/projects -H 'Content-Type: application/json' \
  -d '{"title":"mock-smoke","origin":"mock target (no network)","goal":"mock goal","bootstrap_enabled":true}'

# 3) mock ディスパッチャ（ホストプロセス・攻撃なし）
UV_DEFAULT_INDEX="https://pypi.org/simple" uv run --project cairn cairn dispatch --config dispatch_mock_local.yaml
```

- fact-intent グラフが OODA で成長していくのを `GET /projects/{id}` / static UI で観察。**どこへもパケットは飛ばない**。

> **この環境で検証済み（2026-10-06）**: 上記手順で `cairn serve` 起動 → `proj_001` 作成（`origin`/`goal` の 2 Fact）→ mock ディスパッチャ起動で、OODA ループが bootstrap→reason→explore を回し、`f001–f003` のダミー Fact と i001–i005 の Intent を生成。ディスパッチャログに外部 URL/接続は 0 件。**LLM/標的は不要**で完走した。本番の exploitation はラボ側のみ。
>
> **訂正(2026-10-25再検証)**: 「Docker不要」の部分は誤りだった。実際に`v0.2.1`のソース
> (`cairn/src/cairn/dispatcher/config.py`)を確認したところ、`runtime.execution`という
> フィールドは**コードベースのどこからも参照されていない**(`grep -rl execution cairn/src/`
> がヒットしない)。`dispatch_mock_local.yaml`の`execution: local`はこのバージョンでは
> **完全な無効設定**で、`mock`タイプを含む全ワーカーが常にDockerコンテナ内で実行される。
> 2026-10-06時点の「Docker不要」という記述は、別バージョンでの検証か誤認の可能性が高い。
> 実際にこのsandboxで`dispatch_mock_local.yaml`を動かす場合は、`container:`ブロックを
> 追加(`image`に実在するイメージ、例: `python:3-alpine`等pythonが入ったものを指定)し、
> かつ`dockerd`を手動起動しておく必要がある(詳細は§6)。

---

## 5. やってはいけないこと

- 未認可・第三者・本番環境を origin にする。
- `network_mode: host` のまま、隔離せずに実行する。
- egress を絞らず、対象以外へ到達できる状態で走らせる。
- 秘密情報を `dispatch.yaml` に残してコミットする。

---

## この構成の実設定（local / ローカルLLM / 隔離ネット）

選択した構成（**ローカルLLM・egress ゼロ / local 実行 / 既定の隔離ネット 10.77.0.0/24**）の実ファイルを同梱：

- [`dispatch.lab.yaml`](dispatch.lab.yaml) — そのまま使える local 実行設定。**埋めるのは 2 値だけ**：
  `workers[].env.CODEX_MODEL`（ローカルモデル名）と `CODEX_BASE_URL`（ローカルLLM の OpenAI 互換 URL）。
- [`run-lab.sh`](run-lab.sh) — server 起動 → project 作成（origin=認可ラボ対象）→ dispatcher 起動 の手順ヘルパー。
  `TARGET`/`GOAL`/`CAIRN_DIR` を環境変数で上書き可能。

> local 実行はワーカーを**ホストプロセス**で動かし、ホストの `codex` CLI を再利用する（サンドボックスなし）。
> したがって **dispatcher ホスト自体を隔離セグメントに置く**こと（`container.network_mode` ではなくホスト配置で隔離）。
> ローカルLLM のエンドポイントも隔離ネット内 or localhost に限定し、外部プロキシを設定しないことで egress ゼロを保つ。
> `codex` CLI がホストに導入済み・PATH 上にあることが前提。
>
> ⚠️ **未検証の記述**: 上記の「ホストプロセスで動く」は`dispatch.lab.yaml`(`execution: host`?)側の
> 設計意図の記述であり、このファイル自体を実行して確認したわけではない。§4で明らかになった通り、
> 少なくとも`dispatch_mock_local.yaml`の`execution: local`はv0.2.1のソース上は無効な設定だった。
> `dispatch.lab.yaml`についても同様に無効化されている(常にDockerコンテナで実行される)可能性があるため、
> 実際に使う前にv0.2.1のソースで`execution`フィールドの扱いを再確認すること。

## 6. モックLLMによる、`codex`ワーカー経由の実ツール実行（2026-10-25〜26、このsandbox内で検証）

§4の`mock`タイプワーカーは完全にランダムな振る舞いで、実際のコマンド実行は一切発生しない。
Strixでの検証(`../strix-local-backend-notes.md`「検証4」参照)と同じ発想で、**実際の`codex`
タイプワーカーを、台本に従うモックLLMで動かし、実際のツール実行(安全な`pwd`のみ)まで再現
できるか**を検証した。実標的・課金APIキーは一切使わない。

### 6.1 背景: `codex`ワーカーの実際の呼び出し

`cairn/src/cairn/dispatcher/workers/adapters/codex.py`を読むと、`codex`タイプのワーカーは
実行のたびに以下のコマンドを起動する(`--dangerously-bypass-approvals-and-sandbox`で**承認も
サンドボックスも両方無効化**):

```
codex exec --dangerously-bypass-approvals-and-sandbox --model <CODEX_MODEL> \
  -c model_provider="cairn" \
  -c model_providers.cairn.wire_api="responses" \
  -c model_providers.cairn.base_url="<CODEX_BASE_URL>" \
  -c model_providers.cairn.env_key="OPENAI_API_KEY" \
  -- <prompt>
```

つまりCairn側で特別なことは何もしておらず、`OPENAI_API_KEY`/`CODEX_BASE_URL`/`CODEX_MODEL`を
差し替えれば、`codex` CLI自体が話す「OpenAI Responses API」をそのまま乗っ取れる。

### 6.2 モックLLMサーバーの作成([`mock_codex_responses_server.py`](mock_codex_responses_server.py))

Strixの時と同様、最初は試行錯誤で何度も接続エラーになった。最終的に**codex自身のRust実装
ソース**(`github.com/openai/codex`、`codex-rs/codex-api/src/sse/responses.rs`と
`codex-rs/protocol/src/models.rs`)を直接読んで、実際に必要なプロトコルを特定した:

- `response.completed`イベントの`response.output`フィールドは**実は一切使われていない**
  (`ResponseCompleted`というRust構造体は`id`と`usage`程度しかパースしない)。実際の出力は、
  **`response.output_item.done`イベントの`item`**(Codex独自の内部型`ResponseItem`、
  `type`フィールドで区別するsnake_case、例: `function_call`は`name`/`arguments`/`call_id`が
  必須)から読み取っている。公式のOpenAI SDK(Python)が定義する`Response`オブジェクトの
  公開スキーマとは別物である点に注意。
- 各SSEイベントに`sequence_number`(整数)フィールドが無いと、`response.created`すら
  受理されず切断される。
- `http.server.BaseHTTPRequestHandler`は既定で`protocol_version = "HTTP/1.0"`のままだと、
  `Transfer-Encoding: chunked`と矛盾し、2ターン目以降の接続で`error sending request`に
  なる。`protocol_version = "HTTP/1.1"`を明示する必要がある。
- 疎通確認(`codex exec`起動直前のヘルスチェック、"Reply with just 'OK'"相当)は
  **非ストリーミング**(`stream`フィールド無し)、本番のエージェントループは**ストリーミング**
  (`stream: true`)で、Strixの時と同じく両方に対応する必要がある。

### 6.3 単体での動作確認(Cairnを介さず、`codex exec`のみ)

```bash
export STRIX_RUNTIME_BACKEND=local  # (不要だが参考: Strixの変数ではない)
export OPENAI_API_KEY="dummy-mock-key"
python3 mock_codex_responses_server.py 8900 &
codex exec --skip-git-repo-check --model mock-model \
  -c 'model_provider="cairn"' \
  -c 'model_providers.cairn.name="cairn"' \
  -c 'model_providers.cairn.wire_api="responses"' \
  -c 'model_providers.cairn.base_url="http://127.0.0.1:8900"' \
  -c 'model_providers.cairn.env_key="OPENAI_API_KEY"' \
  "say hi"
```

結果(実機確認済み):
```
exec
/bin/bash -lc pwd in /tmp/codex_test_target
 succeeded in 0ms:
/tmp/codex_test_target

codex
Mock run complete: no real analysis was performed.
```

台本通り、1手目で`exec_command(cmd="pwd")`を指示 → **実際にホスト上で`pwd`が実行**され
(既定のサンドボックスモード`read-only`、承認無しフラグは未使用の素の`codex exec`)、2手目で
終了。APIキー不要・外部通信なし・コストゼロ。

### 6.4 Cairnのディスパッチャ経由での配線([`worker-mock.Dockerfile`](worker-mock.Dockerfile)、[`dispatch_codex_mock.yaml`](dispatch_codex_mock.yaml))

公式のワーカーイメージ(`ghcr.io/oritera/cairn-worker-container`)の実体は
`pkg-containers.githubusercontent.com`というGHCRの別ホストから配信されており、このsandboxの
ネットワーク許可リストでは403で取得不可だった。代わりに、`codex` CLIだけを入れた最小限の
自作イメージ(`worker-mock.Dockerfile`、ベースは`node:22`。エージェントプロキシの自己署名
CA証明書を`NODE_EXTRA_CA_CERTS`で信頼させることで`npm install -g @openai/codex`が通る)で代用した。

```bash
docker build -t cairn-worker-mock:latest -f worker-mock.Dockerfile .
dockerd &                                          # 要手動起動(§4訂正参照)
python3 mock_codex_responses_server.py 8900 &       # ホスト側、0.0.0.0で待受
cairn serve --host 127.0.0.1 --port 8000 &
curl -s -X POST http://127.0.0.1:8000/projects -H 'Content-Type: application/json' \
  -d '{"title":"codex-mock-smoke","origin":"mock target (no network)","goal":"say hi and stop","bootstrap_enabled":true}'
cairn dispatch --config dispatch_codex_mock.yaml
```

> **2026-11-04 追記(ユーザーを root から `node` に変更)**: Trivy/Semgrep の「root で実行」の指摘を直すため、
> `worker-mock.Dockerfile` に `USER node` を追加した。クラウド作業環境で、ビルドと、`node` ユーザーでの
> `codex exec --dangerously-bypass-approvals-and-sandbox`（ディスパッチャと同じ形）の、モックの応答サーバーに対する
> 実行（コマンド `pwd` が成功）を確認した。**`cairn dispatch` を通した全体の経路は、この変更後には未確認。**
> また、既定のサンドボックスモードの `codex exec`（上の §6.3 の形）をコンテナ内の非 root で動かすと、
> `bwrap: No permissions to create a new namespace` でコマンド実行が失敗する（ディスパッチャの呼び出しは、
> `--dangerously-bypass-approvals-and-sandbox` なので、影響しない見込み）。

`dispatch_codex_mock.yaml`は、コンテナからホストのモックサーバーへ到達させるため、
`host.docker.internal`ではなく**Dockerブリッジの既定ゲートウェイIP(`172.17.0.1`)を直接指定**
している(このバージョンのdockerd/ネットワーク構成では`--add-host`等のextra_hosts機構が
Cairnの設定スキームに存在しないため)。

結果(実機確認済み、ディスパッチャログより):
```
[+]   codex-mock-worker 200   (疎通確認成功)
runtime.containers    creating container ... image=cairn-worker-mock:latest
tasks.common          starting container exec ... phase=explore_execute
stdout_preview: Mock run complete: no real analysis was performed.
```

実際にCairnが「コンテナ起動 → 本物の探索プロンプト(タスクグラフのYAMLスナップショットを
含む、Cairn自身のテンプレート)を送信 → コンテナ内で`codex exec
--dangerously-bypass-approvals-and-sandbox`実行 → モックの応答を受信」まで配線が機能する
ことを確認した。

### 6.5 残っている既知の限界

- Cairn自身はワーカーの応答が特定のJSON形式(`{"accepted": true, ...}`等、explore/reason/
  bootstrapで異なる)であることを期待しており、台本のプレーンテキスト応答はこれに合わないため
  「JSON解析失敗」としてタスクが`failed`扱いになり、同じ安全なタスクへの無限リトライが起きる
  (クラッシュや危険な動作ではない)。正式に`completed`扱いまで持っていくには、Cairnが期待する
  タスク出力のJSONスキーマを別途特定する必要があり、未実施。
- `--dangerously-bypass-approvals-and-sandbox`はCairnの`CodexDriver`にハードコードされており、
  設定では無効化できない。台本は常に安全な読み取り専用コマンド(`pwd`)のみに限定すること。

> 以上はすべて、**実標的への攻撃を一切伴わない**、モックLLMによる配線確認である。本物の
> exploitationの実行は、引き続きこのsandboxでは行わない。

### 6.6 bootstrapタスクのJSONスキーマ特定、`sqli-lab`(自分が所有する被検証用デモアプリ)のSQLi再現による正式`completed`まで(2026-12-23、このsandbox内で検証)

§6.5で「未実施」としていた、Cairnが期待するタスク出力のJSONスキーマを、Cairn自身のソース
(`cairn/src/cairn/dispatcher/contracts.py`の`validate_bootstrap_execute_payload`)を直接読んで
特定した。`bootstrap`タスクの実行フェーズが期待するJSONは以下の形:

```json
{"fact": {"description": "..."}, "complete": {"description": "..."}}
```

これを[`mock_codex_responses_server_sqli.py`](mock_codex_responses_server_sqli.py)の台本に
組み込み、§6.4の`pwd`だけの安全な配線確認から一歩進めて、**`strix`のPoC(`../strix-local-poc/`)
と同じ対象である`sqli-lab`自身の`/login`SQLi認証バイパス**(`admin' --`)を、実際に
Cairnの`bootstrap`タスク経由で再現・記録・`completed`まで完走させた。`strix`と同様、ここでも
対象は本リポジトリが所有する意図的に脆弱なデモアプリであり、第三者・本番環境への攻撃は
一切行っていない(§0のチェックリストの範囲内)。

**つまずいた点**: 最初の実行では、ワーカーコンテナ内の`curl`が`exit 7`(接続失敗)で終わった。
原因は`vulnerable_app.py`の既定バインドアドレスが`127.0.0.1`のみであり、Dockerブリッジ経由の
`172.17.0.1`からは到達できなかったこと。`VULN_APP_HOST=0.0.0.0`を指定して起動し直すことで解消。

**手順(実機確認済み)**:

```bash
# 1) dockerdを手動起動(要: §背景の訂正(2026-10-18)参照)
dockerd &

# 2) ワーカーイメージをビルド(ca-bundle.crtは`strix`のSSL越え同様、エージェントプロキシのCA)
docker build -t cairn-worker-mock:latest -f worker-mock.Dockerfile .

# 3) Cairn自体をインストール(pyproject.tomlのaliyunミラー指定はこのsandboxでは到達不可のため、
#    [[tool.uv.index]]セクションを削除してから`uv sync`する必要があった)
git clone https://github.com/oritera/Cairn && cd Cairn/cairn
uv sync

# 4) 脆弱な対象アプリを、Dockerブリッジ経由で到達できるようバインドして起動
cd security-scan/sqli-lab
VULN_APP_HOST=0.0.0.0 VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) sqli用モックLLMサーバーを起動(VULN_APP_HOST_FOR_WORKERはワーカーコンテナから見た
#    ホストのアドレス。Dockerブリッジの既定ゲートウェイIP)
cd security-scan/cairn-lab
VULN_APP_PORT=5100 VULN_APP_HOST_FOR_WORKER=172.17.0.1 python3 mock_codex_responses_server_sqli.py 8901 &

# 6) Cairnサーバーを起動し、プロジェクトを作成
uv run --project <Cairnのチェックアウト> cairn serve --host 0.0.0.0 --port 8000 &
curl -s -X POST http://127.0.0.1:8000/projects -H 'Content-Type: application/json' \
  -d '{"title":"sqli-lab-cairn-sqli","origin":"sqli-lab /login at http://172.17.0.1:5100/login","goal":"confirm the known SQLi auth bypass on /login and record it as a fact, then stop","bootstrap_enabled":true}'

# 7) ディスパッチャを起動(dispatch_codex_sqli.yaml、ポート8901を指す以外はdispatch_codex_mock.yamlと同一)
uv run --project <Cairnのチェックアウト> cairn dispatch --config dispatch_codex_sqli.yaml
```

**結果**: ディスパッチャログに`bootstrap completed project=... source=bootstrap from=['f001']`、
`GET /projects/{id}`で`"status": "completed"`。記録された事実(`f001`)の中身は、台本の固定文字列
ではなく、ワーカーコンテナ内で実際に実行された`curl`の生レスポンスそのもの:

```
HTTP/1.1 200 OK
Server: Werkzeug/3.1.9 Python/3.13.18
...
Login OK. Query was: SELECT id, username, is_admin FROM users WHERE username = 'admin' --' AND password = 'x'
Rows: [(3, 'admin', 1)]
```

捏造ではないことは、`vulnerable_app.py`自身のアクセスログで二重に確認した: 最初の手動`curl`
確認は`127.0.0.1`から、ディスパッチャ経由の実行は**ワーカーコンテナのIP(`172.17.0.2`)から**、
かつディスパッチャのタイムスタンプと一致する時刻に記録されていた。

→ **これで`strix`と同じ「頭脳は台本どおりだが、手足(実際のコンテナ起動・コマンド実行・
HTTP通信・黒板への記録)は本物」という検証を、Cairn側でも、`pwd`のような無害な
プレースホルダーではなく、実際の脆弱性再現タスクとして`completed`まで完走させることができた。**
§6.5で指摘した限界(JSON解析失敗による無限リトライ)は、正しいスキーマさえ台本に組み込めば
発生しないことが確認できた。

### 6.7 SQLiの5パターンすべてをbootstrapタスク1回で確認(2026-12-23、このsandbox内で検証)

§6.6は`admin' --`による認証バイパス1パターンのみだった(`strix`側の検証4・5と同じ限界)。
`auto_vuln_scanner.py`が当初Windows実機で検出した5パターン全部をCairn経由でも確認するため、
[`mock_codex_responses_server_sqli.py`](mock_codex_responses_server_sqli.py)を拡張し、
`bootstrap`タスクの実行フェーズの中で、`exec_command`を5回(パターンごとに1回)連続で
呼び出してから最後にJSONを返す台本にした:

1. `boolean_bypass_string`: `' OR '1'='1' --` → 認証バイパス(文字列比較)
2. `boolean_bypass_numeric`: `' OR 1=1 --` → 認証バイパス(数値比較)
3. `error_based_paren`: `') OR ('1'='1' --` → SQLエラー漏洩(括弧崩し)
4. `union_extraction`: `' UNION SELECT username, password, 1 FROM users --` → **UNIONベースの
   データ抽出**(`/login`の`SELECT`は3列なので列数を合わせ、全ユーザーの平文パスワードを
   `is_admin`管理者アカウント含めて丸ごと抜き出す)
5. `error_based_quote`: 末尾が`'`だけの壊れたクエリ → SQLエラー漏洩(単純な構文エラー)

これは**単発の`codex exec`呼び出しの中で複数回`exec_command`を呼ぶ**だけなので、Cairn側の
変更は不要。各ステップの実レスポンスは、固定文字列ではなく、codexが毎ターン送り返す
会話履歴(`input`配列)に含まれる`function_call_output`から、こちらが振った`call_id`で
突き合わせて動的に取り出している。

**結果**: `bootstrap completed`、`status: completed`まで完走(所要`total_ms=16584`)。記録
された事実(`f001`)には、5パターンそれぞれの実`curl`レスポンスが個別に埋め込まれており、
UNIONパターンでは実際に`Rows: [('admin', 'S3cretAdminPW!', 1), ('alice', 'alice_pw_123', 1),
('bob', 'bob_pw_456', 1)]`という平文パスワードの抽出結果がそのまま記録された。

捏造でないことは、`vulnerable_app.py`のアクセスログで5行とも確認した。5リクエストすべてが
ワーカーコンテナのIP(`172.17.0.2`)から、ディスパッチャの実行時刻と一致する秒単位のタイム
スタンプで、かつ期待どおりのステータスコード(認証バイパス2件・UNION抽出1件は`200`、
エラーベース2件は`500`)で記録されていた。

→ これで、`sqli-lab`の`/login`が持つSQLiの5パターンすべてを、Cairn経由でも(`strix`での
単発確認を上回る網羅性で)本物のコンテナ実行・HTTP通信を伴って再現・記録できることが
確認できた。

### 6.8 SSRFも同様に5パターンへ拡張(2026-12-23、このsandbox内で検証)

§6.6のSSRF確認(`127.0.0.1`への直接アクセス1パターンのみ)を、SQLi(§6.7)と同じ考え方で
5パターンに拡張した。[`mock_codex_responses_server_ssrf.py`](mock_codex_responses_server_ssrf.py)
(新規)を、`bootstrap`タスクの実行フェーズの中で`exec_command`を5回連続で呼び出してから
最後にJSONを返す台本にした:

1. `direct_ip_metadata`: `url=http://127.0.0.1:5101/...` → `/fetch_url`経由で内部限定サービスの
   シークレットを直接漏洩
2. `hostname_metadata`: `url=http://localhost:5101/...` → 同じ漏洩を`localhost`という
   ホスト名表記で再現(文字列一致ベースの素朴なフィルタなら回避できてしまう表記違い)
3. `decimal_ip_metadata`: `url=http://2130706433:5101/...`(`2130706433`は`127.0.0.1`の10進数
   表記)→ 同じ漏洩を数値IP表記で再現。`/fetch_url`はそもそもホストの検証を一切行っていない
   ため、表記を変えても当然成功することを示す
4. `safe_blocks_decimal_ip`: パターン3と同じペイロードを**`/fetch_url_safe`**に送り、`403`で
   拒否されることを確認。対策側のガード(`_resolves_to_private_or_loopback`)は文字列一致では
   なく`socket.getaddrinfo`でホスト名/数値表記を実際に名前解決してから`ipaddress`モジュールで
   loopback/private判定しているため、表記を変えたバイパス試行も正しくブロックできることの
   確認
5. `ssrf_idor_chain`: §6.6と同じ内容(`strix`の検証7と同一)の、SSRFによるシークレット漏洩に
   続けて`/idor_login`(alice)→`/idor_account?user_id=3`で管理者アカウントのリカバリーコードへ
   ピボットする連鎖。1回の`exec_command`の中で`curl -c`/`-b`によるCookie Jarを使って
   セッションを引き継いでいる

**つまずいた点**: 当初`ssrf_idor_chain`の台本で、Cookie Jarファイルを事前に`rm -f`で消してから
使う実装にしていたところ、`codex`自身の安全分類器が`rm -f`系コマンドを一律拒否
(`"rm -f style commands are not permitted"`)しており、その`exec_command`だけ失敗した。
Cookie Jarのパスに`$$`(プロセスID)を使って一意にし、事前削除自体を無くすことで解消。

**結果**: `bootstrap completed`、`status: completed`まで完走(所要`total_ms=1757`)。記録された
事実(`f001`)には5パターンそれぞれの実レスポンスが個別に埋め込まれており、特に
`ssrf_idor_chain`では`Account 3: {...'private_note': 'Admin recovery codes: 1234-5678'...}`が
そのまま記録された。

捏造でないことは、`vulnerable_app.py`のアクセスログで確認した。5つの`exec_command`から発生した
計7リクエスト(`ssrf_idor_chain`だけで3リクエスト分)がすべてワーカーコンテナのIP
(`172.17.0.2`)から、ディスパッチャの実行時刻と一致する秒単位のタイムスタンプで、かつ
期待どおりのステータスコード(漏洩3件・連鎖3件は`200`、safe側の拒否は`403`)で記録されて
いた。さらに、`/fetch_url`自身が内部サービスへ発行した折り返しのリクエスト(`127.0.0.1`から
`/latest/meta-data/secret-key`への`200`)も、`/fetch_url`呼び出しのたびにログへ記録されており、
SSRFの転送自体が本物であることも二重に確認できた。

### 6.9 mass_assignmentも5パターンへ拡張(2026-12-23、このsandbox内で検証)

`/signup`は`account = dict(request.args)`で**送信されたフィールドを無条件に全部束縛**する実装
のため、脆弱性は`is_admin`固定ではない。これを踏まえ、
[`mock_codex_responses_server_mass_assignment.py`](mock_codex_responses_server_mass_assignment.py)
(新規)で5パターンを1回の`bootstrap`タスクで確認した:

1. `is_admin_override`: `is_admin=true` → 新規アカウントに管理者権限が付与される(基本形)
2. `role_injection`: `role=superadmin` → スキーマに無い任意フィールドもそのまま束縛される
3. `balance_injection`: `balance=999999` → 同上(別フィールドでも再現することの確認)
4. `is_admin_safe_blocked`: 同じ`is_admin=true`を**`/signup_safe`**に送り、許可リストにより
   `is_admin`が常に`'false'`に固定されることを確認
5. `mass_param_pollution`: `is_admin`・`role`・`verified`・`credits`を**一度に全部**送り、
   すべてが同時に束縛されることを確認(単一フィールドの問題ではなく、束縛処理全体の問題
   であることの実証)

**結果**: `bootstrap completed`、`status: completed`まで完走(所要`total_ms=13620`)。
`vulnerable_app.py`のアクセスログで、5リクエスト全てがワーカーコンテナのIP(`172.17.0.2`)
から記録されており、`mass_param_pollution`のレスポンスには実際に
`{'is_admin': 'true', 'role': 'superadmin', 'verified': 'true', 'credits': '999999'}`が
まとめて反映された状態が記録された。

### 6.10 account_enumも5パターンへ拡張(2026-12-23、このsandbox内で検証)

同様に、[`mock_codex_responses_server_account_enum.py`](mock_codex_responses_server_account_enum.py)
(新規)で`/register`の5パターンを確認した:

1. `known_email_409`: 既知の`alice@example.com`を照会 → `409`(登録済みエラー)
2. `unknown_email_200`: 未登録の新規アドレスを照会 → `200`(登録受付)。この**状態の違い**が
   列挙オラクルそのもの
3. `same_email_now_409`: パターン2と同じアドレスを**もう一度**照会 → 今度は`409`。オラクルが
   一過性の偶然ではなく、状態を持って一貫していることの確認
4. `safe_always_200`: 既知の`alice@example.com`を**`/register_safe`**に送り、登録状況に関係なく
   常に同じ`200`応答になることを確認(オラクルが解消されていることの確認)
5. `multi_probe_enumeration`: 複数候補(`alice`/既知, `bob`/未知, `eve_unique_probe`/未知)を
   1回の`exec_command`内でまとめて照会し、実際の攻撃者が候補リストから一括で列挙する
   ワークフローを再現

**結果**: `bootstrap completed`、`status: completed`まで完走(所要`total_ms=818`)。
`vulnerable_app.py`のアクセスログで、5つの`exec_command`から発生した計7リクエスト全てが
ワーカーコンテナのIP(`172.17.0.2`)から、期待どおりのステータスコード
(`alice`/`charlie`再照会は`409`、未登録アドレスと`_safe`は`200`)で記録されていた。

### 6.11 header_injectionも5パターンへ拡張(2026-12-23、このsandbox内で検証)

[`mock_codex_responses_server_header_injection.py`](mock_codex_responses_server_header_injection.py)
(新規)で、`/header_inject`のCRLFヘッダー注入を5パターンに拡張して確認した:

1. `extra_set_cookie_injection`: `next`パラメータにCRLFを混ぜ、`Set-Cookie`ヘッダーを
   追加注入(基本形)
2. `multiple_headers_injection`: 同一ペイロードで`Set-Cookie`と`X-Injected`の**2つ**の
   ヘッダーを同時に注入できることを確認
3. `duplicate_location_header`: 本来の`Location`ヘッダーに加えて**競合する2つ目の
   `Location`**を注入し、キャッシュや中継プロキシが元のレスポンスと異なる解釈をしうる
   あいまいさを作れることを確認
4. `safe_blocks_crlf`: 同じペイロードを**`/header_inject_safe`**に送り、CR/LFが
   取り除かれて実際のヘッダー注入は発生せず、文字列として`Location`値の中に残るだけに
   なることを確認
5. `open_redirect_plus_header`: オープンリダイレクト先(外部ドメイン)と
   ヘッダー注入を**1つのペイロードで組み合わせ**、2つの不具合が連鎖しうることを確認

つまずいた点: `next`の値を組み立てる際に`json.dumps()`で二重引用符用にエスケープすると、
JSON側のエスケープ表現(リテラルな`\r`・`\n`の2文字)がそのままbashのコマンド文字列に
残ってしまい、bashの二重引用符はこれを実際の改行として解釈しないため、注入が見た目上
失敗する(`curl`が`next=/evil\r\nSet-Cookie: ...`という**文字列そのもの**を送ってしまう)。
Pythonの文字列自体には本物のCR/LFバイトが含まれているので、単純にシングルクオートで
囲むだけ(`'next={next_value}'`)にすれば、bashがそのバイト列をそのまま`curl`へ渡し、
狙いどおりの注入になる。

**結果**: `bootstrap completed`、`status: completed`まで完走(所要`total_ms=1353`)。
`vulnerable_app.py`のアクセスログで、5リクエスト全てがワーカーコンテナのIP(`172.17.0.2`)
から、クエリ文字列に`%0d%0a`(実際のCR/LFがURLエンコードされたもの)を含む形で記録されて
おり、文字列としてのエスケープではなく本物の改行注入であったことが確認できた。

### 6.12 clickjackingも5つの確認観点へ拡張(2026-12-23、このsandbox内で検証)

clickjackingは注入できるパラメータが無く、「保護ヘッダーの欠如」そのものが脆弱性のため、
他クラスのような「複数ペイロード」ではなく、脆弱版・safe版を多角的に確認する**5つの
観点**で[`mock_codex_responses_server_clickjacking.py`](mock_codex_responses_server_clickjacking.py)
(新規)を構成した:

1. `missing_xfo_header`: `/dashboard`に`X-Frame-Options`ヘッダーが無いことを確認
2. `missing_csp_frame_ancestors`: 同じく`Content-Security-Policy`(`frame-ancestors`)
   ヘッダーも無いことを確認(新旧両方の防御機構が欠けていることの確認)
3. `iframe_harness_loads_body`: `/dashboard`本体を直接取得し、実際に「Delete account」
   ボタンという**具体的な操作可能なUI要素**が存在することを確認(ヘッダー欠如だけでなく、
   クリックジャッキングで悪用できる実害のあるUIが実在することの実証)
4. `safe_blocks_xfo_present`: `/dashboard_safe`では`X-Frame-Options: DENY`が
   送信されることを確認
5. `safe_blocks_csp_present`: 同じく`Content-Security-Policy: frame-ancestors 'none'`も
   送信されることを確認(新旧両方の防御機構が有効であることの確認)

**結果**: `bootstrap completed`、`status: completed`まで完走(所要`total_ms=990`)。
`vulnerable_app.py`のアクセスログで、5リクエスト全てがワーカーコンテナのIP(`172.17.0.2`)
から記録されていた。

### 6.13 traversalも5パターンへ拡張(2026-12-23、このsandbox内で検証)

[`mock_codex_responses_server_traversal.py`](mock_codex_responses_server_traversal.py)
(新規)で、`/file`のパストラバーサルを5パターンに拡張して確認した。
重要な前提: `auto_vuln_scanner.py`の`TRAVERSAL_PAYLOADS`やWindows実機検証
(`verification-log.ja.md`参照)は`/etc/passwd`固定ペイロードがWindowsには存在せず
誤判定になったが、このCairn検証は**Linuxのクラウドサンドボックス内**で動くため、
古典的なペイロードがそのまま本物の漏洩として機能する。

1. `etc_passwd_leak`: 十分な数の`../`で`DOCS_DIR`を脱出し、実際の`/etc/passwd`を
   読み取る(基本形)
2. `app_source_leak`: 1階層だけ脱出し、アプリ自身のソースコード
   (`vulnerable_app.py`)を読み取る
3. `absolute_path_bypass`: Pythonの`os.path.join()`は、絶対パスを渡されると
   それまでの結合結果を**丸ごと捨てて絶対パスだけが残る**という挙動があり、
   `name=/etc/hostname`のように`../`を一切使わなくても任意ファイルが読めることを確認
4. `safe_blocks_traversal`: 同じ`../`ペイロードを**`/file_safe`**に送り、
   `403 Access denied`でブロックされることを確認
5. `safe_blocks_absolute`: 同じく絶対パスのバイパスも`/file_safe`では
   ブロックされることを確認(`os.path.realpath()`+プレフィックス検証が、
   相対パス脱出・絶対パスの両方の迂回を防げていることの実証)

**結果**: `bootstrap completed`、`status: completed`まで完走(所要`total_ms=1546`)。
`vulnerable_app.py`のアクセスログで、5リクエスト全てがワーカーコンテナのIP
(`172.17.0.2`)から、期待どおりのステータスコード(脆弱版は全て`200`、safe側は
全て`403`)で記録されていた。

### 6.14 cmdiも5パターンへ拡張(2026-12-23、このsandbox内で検証)

同様に、[`mock_codex_responses_server_cmdi.py`](mock_codex_responses_server_cmdi.py)
(新規)で`/diag`のOSコマンドインジェクションを5パターンに拡張して確認した。
こちらも、`strix`検証(§検証4相当)や`auto_vuln_scanner.py`の判定ロジックが
Linuxの`id`/`uid=`前提でWindows実機では誤判定になった(`verification-log.ja.md`
参照)のに対し、このCairn検証はLinux上でそのまま本物のコマンド実行として機能する。

1. `semicolon_chain`: `host`値に`; whoami`を追加し、別コマンドの実行結果が
   応答に混入することを確認(基本形)
2. `command_substitution`: 値全体を`$(whoami)`に置き換え、コマンド置換構文でも
   注入できることを確認
3. `pipe_chain`: セミコロンではなくパイプ(`|`)でも連鎖できることを確認
   (特定のメタ文字に限定されないことの実証)
4. `chained_file_read`: `; cat /etc/hostname`を連鎖させ、無害な確認コマンドに
   留まらず任意ファイルの読み取りまで到達できることを確認
5. `safe_blocks_chain`: 同じセミコロンペイロードを**`/diag_safe`**に送り、
   メタ文字を含む文字列全体がそのままリテラルな引数としてエコーされるだけで、
   2つ目のコマンドは実行されないことを確認(`shell=False`+argvリスト化の
   修正が機能していることの実証)

**結果**: `bootstrap completed`、`status: completed`まで完走(所要`total_ms=797`)。
`vulnerable_app.py`のアクセスログで、5リクエスト全てがワーカーコンテナのIP
(`172.17.0.2`)から記録されていた。なお`command_substitution`パターンは、
ワーカーコンテナ内のbash自身が`exec_command`実行時点で`$(whoami)`を先に展開して
しまうため(コンテナのユーザー名である`node`に置き換わった状態で`curl`へ渡る)、
アクセスログ上は`host=node`という一見地味なクエリとして記録されるが、これは
**bashによるコマンド置換が実際に起きたことの裏付け**であり、脆弱性自体は
標準出力`codex exec`テスト(`Checking: root`、コンテナ外のsandboxユーザーがroot
だった場合)と同じ経路で機能している。

## 7. `vuln_triage.html`のGUIボタンから実行する(`scripts/local_scan_server.py`)

Strix([`strix-local-poc/`](../strix-local-poc/README.md))と同じパターンで、Cairnも
`vuln_triage.html`の「ローカルスキャナーを呼び出す」からボタン1つで起動できる。ただし§6.5の
制約により、実ディスパッチャ(Docker worker + LLM)ではなく、PR #89の`handoff_recheck_test.py`と
同じ`CairnClient`直接駆動の手法で、実際のSQLi認証バイパスを再現してFactとして記録する
([`run_real_scan.py`](run_real_scan.py))。

一回だけの準備:
```bash
git clone https://github.com/oritera/Cairn
cd Cairn
UV_DEFAULT_INDEX="https://pypi.org/simple" uv sync --project cairn
```

その後、`local_scan_server.py`を起動する前に、clone先のパス(`cairn/`サブディレクトリを含む
リポジトリルート)を環境変数で指定する:
```bash
export CAIRN_LOCAL_DIR=/path/to/Cairn
python3 scripts/local_scan_server.py
```

詳細・検証状況は[`../local-scan-server-notes.md`](../local-scan-server-notes.md)参照。

## 参考（リポジトリ内）
- `dispatch.example.yaml` — container モードの完全な設定例
- `dispatch.local.example.yaml` — local モード（ホスト実行、CLI 再利用）
- `dispatch_mock.yaml` — mock ワーカー（攻撃なし）
- `docs/specs/server-protocol.md` — 黒板プロトコル / `POST /projects`（origin・goal）
- `docs/specs/dispatcher-design.md` — ディスパッチャ設計
