# Strix をローカル実行する設計メモ（Docker 不要の `local` バックエンド）

対象: [usestrix/strix](https://github.com/usestrix/strix) v1.7.0 を、Docker デーモンを使わずに
ホスト（例: Claude Code の cloud sandbox）上で直接動かす方法の調査メモ。

> ⚠️ Strix は認可されたペネトレーションテスト用ツールです。対象は必ず自分が所有・許可を得たものに限定すること。

## 背景

Strix は「LLM API キーを入れれば動く」のではなく、**スキャン対象を隔離した Docker コンテナを起動し、
その中でエージェント（LLM ↔ ツール）を動かす**設計。したがって本来の必須要件は 2 つ:

- LLM API キー（`STRIX_LLM` / `LLM_API_KEY`、LiteLLM の model id）
- **稼働中の Docker デーモン**

cloud sandbox は Docker-in-Docker を通常持たないため（`docker info` が到達不可）、
公式のローカル CLI モードはそのままでは動かない。マネージド版（app.strix.ai）は
ネットワークポリシーで `app.strix.ai` への到達が拒否される場合がある。

> **訂正(2026-10-18)**: 上記は環境依存。別のセッション(Claude Codeのクラウド実行環境)で
> 再確認したところ、`docker`/`dockerd`バイナリは同梱されており、`dockerd`を手動起動
> すれば`docker run hello-world`等、実際にコンテナが動くことを確認した(cgroup v1、
> 広めのcapabilitiesを持つ環境だった)。**「cloud sandboxはDocker-in-Dockerを持たない」
> は一般則ではなく、個々の実行環境のcontainer runtime設定次第**。ただし、その環境では
> 別の壁(ネットワークの許可リストがほぼ全てのLLMプロバイダ・配布元をブロックしており、
> `api.anthropic.com`以外はOllama公式サイト・GitHub Releases・OpenRouter等すべて拒否)
> に当たり、結局LLM接続先が用意できずStrixは動かせなかった。詳細は
> [`strix-local-poc/windows-wsl-ollama-setup.md`](strix-local-poc/windows-wsl-ollama-setup.md)
> の「クラウドサンドボックスでの検証」節。

## 実行フロー（コード地図）

```
strix/interface/main.py            エントリ (project.scripts: strix=...main:main)
  └─ interface/cli.py  run_cli()    引数 → scan_config
       └─ core/runner.py  run_strix_scan()
            ├─ runtime/session_manager.create_or_reuse()   ← サンドボックス起動
            │     └─ runtime/backends.get_backend(name)    ← STRIX_RUNTIME_BACKEND で分岐
            └─ エージェントループ（LLM ↔ tools/*）
```

- `runtime/backends.py`: `STRIX_RUNTIME_BACKEND`（既定 `docker`）でバックエンドを選ぶ**レジストリ**。
  `register_backend(name, fn, supports_bind_mounts=...)` で独自バックエンドを追加できる。
- `runtime/docker_client.py`: openai-agents SDK の `DockerSandboxClient` を継承し、コンテナに
  NET_ADMIN/NET_RAW（`nmap -sS` 等の raw socket 用）、`host.docker.internal` ゲートウェイを付与。
- `tools/shell` の `exec_command` は **SDK 提供**（`agents.sandbox.capabilities.tools.shell_tool.ShellTool`）。
  エージェントの全コマンド実行はサンドボックスセッション経由 → 「セッション = 実行環境」。

## 結論: ゼロから書く必要はない

openai-agents SDK に **`UnixLocalSandboxClient`（ローカル Unix サンドボックス）が同梱**されている。

```
.venv/.../agents/sandbox/sandboxes/unix_local.py
  class UnixLocalSandboxClient     # create() で session を返す
  class UnixLocalSandboxSession    # ホスト上で直接コマンド実行、workspace = manifest.root（ホスト FS）
```

Docker 版 `_docker_backend` の実体は「SDK の Client を作って session を返す」だけなので、
これを Unix 版へ差し替えるだけで成立する。

## 実装案（新バックエンド ~15 行）

`strix/runtime/backends.py` に追加:

```python
async def _unix_local_backend(
    *, image, manifest, exposed_ports, bind_mounts=None,
):
    # image と bind_mounts は使わない（ホスト FS がそのまま workspace）
    from agents.sandbox.sandboxes.unix_local import (
        UnixLocalSandboxClient, UnixLocalSandboxClientOptions,
    )
    client = UnixLocalSandboxClient()
    options = UnixLocalSandboxClientOptions(exposed_ports=exposed_ports)
    session = await client.create(options=options, manifest=manifest)
    await session.start()
    return client, session

# bind mount 非対応（= manifest entries 経由でソースを materialize）
register_backend("local", _unix_local_backend, supports_bind_mounts=False)
```

起動:

```bash
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="anthropic/claude-sonnet-5-5"   # LiteLLM の model id
export LLM_API_KEY=...
uv run strix -n -t ./ --scan-mode quick --max-budget 10
```

`get_backend()` が `STRIX_RUNTIME_BACKEND` で分岐するため、既存の Docker 経路には触れない。

## 注意点（ここが実質的な作業）

| # | 論点 | 内容 |
|---|---|---|
| ① | ツールの非同梱 | nmap / ffuf / caido(プロキシ) / playwright 等は Docker イメージ側に同梱。ローカルには無い → 使うツールだけホストに `apt`/`pip` で導入が必要。 |
| ② | manifest の users/groups 不可 | `UnixLocalSandboxSession` は manifest の user/group 指定を**非サポート**（コードに明示）。`session_manager._host_identity_env` が uid/gid を積むため、local 経路では渡さない調整が要る。 |
| ③ | caido 前提の除外 | Docker 版は起動時に `bootstrap_caido()` で in-container プロキシ(48080)へ接続。ローカルには無い → caido をホスト起動するか、`proxy` ツール依存フローを無効化。 |
| ④ | 分離性の喪失（最重要） | Docker 隔離をやめてホストで直接ツール実行 = 攻撃実行環境がホストになる。対象は自分が権限を持つものに限定。`nmap -sS` 等は root/cap が必要。 |
| ⑤ | bind mount vs materialize | `supports_bind_mounts=False` なら `session_manager.build_manifest_entries()` が `LocalDir` でソースを workspace に展開。`-t ./` のローカルコード解析はこれで動く。 |

## 推奨スコープ（最小 PoC）

`-t ./`（ローカルコードの静的解析 = code_review 相当）に限定すれば、ネットワーク系ツール
（nmap/caido）が不要になり、①③④をほぼ回避できる。まずこの構成で PoC するのが現実的。
実スキャンには LLM API キーが必要。

## 確認済みの事実（この環境での動作確認）

- `uv sync` で依存導入、`uv run strix --help` 正常（v1.7.0）。
- `docker info` 到達不可（ローカル CLI の実スキャンは不可）。
- `strix cloud login` はネットワークポリシーにより `app.strix.ai` へ 403（プロキシ CONNECT 拒否）。
- SDK に `unix_local.py` が存在することを確認。

## PoC 結果（実装して検証した）

設計案どおり 2 ファイルにパッチを当て、PoC を実行して成立を確認した。
パッチ: [`strix-local-poc/strix-local-backend.patch`](strix-local-poc/strix-local-backend.patch)
検証スクリプト: [`strix-local-poc/poc_local_backend.py`](strix-local-poc/poc_local_backend.py)

### 当てたパッチ（3 ファイル）

1. `strix/runtime/backends.py`: `_unix_local_backend` を追加し `_BACKENDS["local"]` に登録。
   さらに **caido 対応をバックエンド単位で持つレジストリ** `_CAIDO_BACKENDS`（既定 `{"docker"}`）と
   `backend_supports_caido()` を追加。`register_backend` に `supports_caido` 引数を追加。
2. `strix/interface/main.py`: Docker 事前チェック（`check_docker_installed` / `pull_docker_image`）を
   `settings.runtime.backend == "docker"` のときだけ実行するようゲート。
3. `strix/runtime/session_manager.py`: `create_or_reuse` の **caido 結合をバックエンド単位でゲート**。
   caido 非対応バックエンド（`local`）では (a) caido プロキシ env（`http_proxy`/`https_proxy`/`ALL_PROXY`）を
   注入しない、(b) `exposed_ports=()`、(c) `resolve_exposed_port` と `bootstrap_caido` をスキップ、
   (d) `caido_client=None`。proxy ツールは既存の graceful-degradation（`_ctx_client` が None →「利用不可」）に乗る。

### 検証 1: バックエンドを直接叩く（LLM 非依存）

`poc_local_backend.py` を `uv run python` で実行した結果:

- `supported_backends()` → `['docker', 'local']`、`get_backend('local')` 解決 OK。
- `DOCKER_HOST=unix:///nonexistent-docker.sock` にしても **セッション起動成功**
  （`UnixLocalSandboxSession`）。Docker デーモンに一切触れない。
- `session.exec(...)` が**ホスト上で**実行される（`uname -a` が実ホスト、`whoami=root`、
  `python3 --version=3.13.16`）。
- `LocalDir` で対象ソースが workspace に materialize され、`ls repo` に
  `netcheck / scripts / security-scan / …` が出現。
- 対象リポジトリ自身のツール `scripts/summarize.py` をセッション内で実行し完走（exit 0）。

### 検証 2: 実 CLI 配線（`strix -n -t ./ --scan-mode quick`）

`STRIX_RUNTIME_BACKEND=local` で CLI を起動:

- パッチ前: 起動時の Docker 事前チェックで `DOCKER NOT AVAILABLE` により即停止。
- パッチ後: Docker ゲートを通過し、環境検証 → **LLM プリフライト接続**まで到達。
  ダミーキーのため `invalid x-api-key` で停止（`api.anthropic.com` への到達自体は成功）。
  → **残る唯一の前提は有効な LLM API キーのみ**。実キーがあれば検証 1 で実証済みの
  ローカルセッション起動を経てエージェントループに進む。

### 検証 3: caido 非依存（`create_or_reuse` を `local` で直接呼ぶ）

`poc_caido_free.py` を実行した結果:

- `backend_supports_caido('local')=False` / `('docker')=True`。
- `create_or_reuse(backend=local)` が **caido bootstrap を呼ばずに**セッションを返す。
- `bundle["caido_client"] is None`（proxy ツールは「利用不可」に degrade。クラッシュしない）。
- セッション内に caido プロキシ env が**注入されていない**（`echo $http_proxy $ALL_PROXY` が空）。
- 対象ソースの materialize と `session.exec` は正常。

→ これで `local` バックエンドは **caido サイドカー無しで完結**する。コード解析系スキャン
（`proxy` ツールを使わないフロー）なら、追加の外部依存なしに動かせる。

### PoC で判明した追加の実挙動（設計メモの補足）

- **base_dir = `Path.cwd()` 制約**: SDK の `LocalDir` 展開は、ソースが CWD 配下でないと
  `LocalDirReadError (outside_base_dir)` で拒否する（source grant 未指定時）。
  Strix の正規の使い方 `-t ./`（対象＝カレント）では常に満たされるため実害なし。
  CWD 外を対象にする場合は source grant の付与か、対象を CWD 配下に置く必要がある。
- **Docker 事前チェックの無条件実行**: `main.py` の `check_docker_installed` /
  `pull_docker_image` はバックデンド設定を見ずに走るため、`local` でも上記ゲートが必須。
- シンボリックリンクは `LocalDir` 展開で非サポート（`symlink_not_supported`）。
  `.git` などリンクを含むツリーは除外して渡すのが無難。

### 検証 4: モック LLM によるエンドツーエンド完走（実 LLM キー不要、2026-10-25）

「実 LLM キーでのエンドツーエンドのスキャン完走」は検証 2 の時点で未検証だったが、
**実 LLM キーが無くても**、Strix 自身が送ってくる本物のリクエストに台本どおり応答する
ローカルのモック LLM サーバー（[`strix-local-poc/mock_llm_server.py`](strix-local-poc/mock_llm_server.py)）
を使うことで、エンドツーエンドの完走を実証できた。外部通信・コストは一切発生しない。

**つまずき(2回)とその原因:**

1. **非ストリーミングの応答を返していた** → Strix 側は`stream:true`を送っているのに、
   単発JSONで応答していたため、OpenAI公式SDKの`AsyncStream`が解釈できず
   `'tuple' object has no attribute 'choices'`で停止。**ストリーミング(SSE)形式**に直して解消。
2. **`Transfer-Encoding: chunked`を使わず接続クローズで区切っていた** → 同じエラーが再発。
   明示的なHTTP/1.1チャンク転送エンコーディングに変更して解消。
3. **常にストリーミングで応答していた** → 疎通確認("Reply with just 'OK'")は実は
   **非ストリーミング**リクエストだったため、同じエラーが3度目に再発。原因究明には、
   Strix CLIの簡潔なエラー表示(`LLM CONNECTION FAILED`)では不十分だったため、
   `strix.interface.main.warm_up_llm()`を直接呼び出してフルスタックトレースを取得し、
   `strix/interface/main.py` → `strix/interface/scan_setup.py` → `strix/config/models.py`
   → `agents/models/openai_chatcompletions.py`の`get_response()`(非ストリーミング専用)
   に到達していることを突き止めた。**リクエストの`stream`フィールドを見て、無ければ
   プレーンJSON、あれば chunked SSE、と分岐**させて最終的に解消。

**完走結果:**

```bash
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
python3 strix-local-poc/mock_llm_server.py 8899 &   # 別ターミナル/バックグラウンドで
uv run strix -n -t ./ --scan-mode quick --max-budget 10
```

- `Penetration test initiated` → `in progress` → `completed`まで到達。
- モックが`exec_command(cmd="ls -la && pwd")`を指示 → **実際にホスト上で`ls`が実行**され
  （`Process exited with code 0`、実行時間0.0166秒）、本物のディレクトリ一覧が返った。
- モックが`finish_scan(...)`を指示 → 台本の文面が実際のレポート生成パイプラインを通り、
  `strix_runs/<run_id>/penetration_test_report.md`・`findings.sarif`・`coverage.json`として
  実際にファイル出力された。
- コスト`$0.0000`、LLMリクエスト数0（モック自体は数えられないが、課金APIへのリクエストは0）。
- 副産物として、Strixの**実際のシステムプロンプト全文**と**実際の48個のツール定義**
  （`exec_command`・`apply_patch`・`finish_scan`等の厳密なJSONスキーマ込み）を取得できた。
  `finish_scan`は「ルートエージェントのみ」「全フィールド必須・追加プロパティ禁止」等、
  かなり厳格な設計であることもわかった。
- テレメトリ送信(`strix.gateway.scarf.sh`)のみ、このサンドボックスのネットワーク制限により
  失敗するが、スキャン自体には影響しない無害なエラー。

→ **「頭脳(LLMの判断)は台本どおりの偽物だが、手足(実際のツール実行・ログ出力・レポート
生成)は本物」という、検知シグネチャ研究の目的には十分な、無料・無コストの再現環境が
完成した。**

### 検証 5: `create_vulnerability_report` による実レポート生成（実 LLM キー不要、2026-10-26）

検証4は`exec_command`→`finish_scan`のみで、Strixの**脆弱性レポーティング機能そのもの**
(`create_vulnerability_report`、スキーマは8項目のCVSS分解値・白箱コード位置・反証
(`counterevidence`)必須等、かなり厳格)は未確認だった。モックLLMの台本を拡張し、
`security-scan/sqli-lab`で既に実機確認済みのSQLi認証バイパス(`admin' --`による`/login`の
バイパス、`verification-log.ja.md`参照)を**実際にcreate_vulnerability_reportツール経由で
ファイリング**させ、本物のレポート生成パイプライン全体を検証した。

**台本の流れ**(`strix-local-poc/mock_llm_server.py`に実装):

1. 疎通確認(`OK`、非ストリーミング) — 検証4と同じ
2. `exec_command(cmd="curl ... /login?username=admin%27%20--&password=x")` —
   対象ディレクトリと一緒に起動しておいた本物の`vulnerable_app.py`(`VULN_APP_HOST`で
   127.0.0.1:5000にbind)に対して**実際にHTTPリクエストを送り、実際にバイパスを再現**
3. `create_vulnerability_report(...)` — 上記で得た実際のレスポンス本文を`evidence`に、
   実際のソース行(`vulnerable_app.py`の58–61行目・65行目)を`code_locations`の
   `fix_before`/`fix_after`に、CVSSベクタ(`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)を
   `cvss_breakdown`に詰めて呼び出し
4. `finish_scan(...)` — 1件のレポートをファイリング済みであることを要約

**結果:**

```bash
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
python3 strix-local-poc/mock_llm_server.py 8899 &
uv run strix -n -t ./ --scan-mode quick --max-budget 10
```

- `create_vulnerability_report`の呼び出しが**検証を含めて正常に受理**され、
  `Penetration test in progress`の時点で`Vulnerabilities 1 / CRITICAL: 1`と表示された。
- `strix_runs/<run_id>/`配下に、本物のレポーティングパイプラインが生成した
  `vulnerabilities/vuln-0001.md`・`vulnerabilities.json`・`vulnerabilities.csv`・
  `findings.sarif`(CWE-89、`security-severity: 9.1`付き)が出力され、台本で渡した
  `evidence`・`technical_analysis`・PoC・`code_locations`の`fix_before`/`fix_after`が
  そのまま反映されていることを確認。
- コスト`$0.0000`。完全に新規の`git clone` + `v1.7.0`チェックアウト + パッチ適用から
  再現し、再現性を確認済み。

→ **「台本による既知の発見」を、Strixの実際の脆弱性レポーティング・CVSS算出・
SARIF/CSV/Markdown出力パイプラインに通す**ところまで、無料・無コストで検証できた。
依然として「実LLMが自力で発見する」部分は未検証(検証4と同じ限界)。

### 検証 6: 台本の脆弱性クラス・ターン数は自由に差し替え可能(2026-10-27)

検証4・5のモックLLM(`mock_llm_server.py`)は、「SQLi認証バイパスを1回確認→レポート提出→
終了」という固定の台本だった。これが**特定の脆弱性クラスやターン数に縛られた仕組みではなく、
台本(if/elifの分岐とツール引数)を書き換えるだけで自由に差し替えられる**ことを、実際に
別シナリオを作って検証した。

**変更点**(`mock_llm_server_deserialize.py`、`mock_llm_server.py`からの差分):

- **脆弱性クラス**: SQLi認証バイパス → `/deserialize`の安全でないデシリアライゼーション
  (`pickle.loads()`を攻撃者制御データに対して呼ぶ、CWE-502)経由のRCEに変更。
- **ターン数**: 2段階(`exec_command`→`create_vulnerability_report`)→
  **5段階**(①ペイロード作成→②送信→③実行結果の確認→④`create_vulnerability_report`→
  ⑤`finish_scan`)に増加。
- **exec_commandの中身**: `curl`によるSQLi確認 → 「`__reduce__`で`os.system("id > /tmp/
  pickle_rce_proof.txt")`を実行するpickleペイロードをbase64生成 → `/deserialize`へPOST →
  証拠ファイルを`cat`で確認」という3段階のコマンド列に変更。

**結果**: 変更後もStrix側のコード(台本を解釈する側)には一切手を加えず、台本ファイルの
書き換えだけで問題なく完走した。

```
Penetration test completed
Target  /tmp/strix_deser_target
Vulnerabilities  CRITICAL: 1 (Total: 1)
Cost $0.0000 · Tokens 0
```

生成された`vulnerabilities/vuln-0001.md`は、CVSS 9.8(RCEのため機密性・完全性・可用性すべて
`H`)、CWE-502で正しく出力された。何より、`/tmp/pickle_rce_proof.txt`の中身が実際の
`id`コマンドの出力(`uid=0(root) gid=0(root) groups=0(root)`、このサンドボックスのプロセスが
root権限だったため)になっていることを確認し、**捏造ではなく本物のOSコマンド実行が
`exec_command`経由で起きた**ことを裏付けた。

→ **モックLLMの台本は、ツール名・引数・ターン数・対象の脆弱性クラスのいずれも自由に
カスタマイズできる汎用的な仕組みである**ことが確認できた。新しい脆弱性クラスを検証したい
場合も、Strix本体やパッチを変更する必要はなく、台本ファイルだけを書き換えればよい。

### 検証 7: 単発脆弱性ではなく「攻撃チェーン」の再現、および1手目のツール結果が
後続の会話から消える既知の挙動(2026-10-27)

検証4〜6は単発の脆弱性(SQLi、またはデシリアライズRCE)だった。本リポジトリの
`shared/taxonomy.json`には`attack_chain`という、複数の脆弱性を繋げた攻撃連鎖の
記述フィールドがある(ただし既存の内容は特定のシナリオの固定リストであり、
SSRF/IDOR等の一般的な連鎖パターンを定義したものではなかったため、「既存定義との
突き合わせ」はできなかった — この点は過大に言わないよう明記しておく)。その代わり、
**実際に2つの脆弱性を1回のスキャンで連鎖させる**ことで、モックLLMの台本が単発の
脆弱性確認に留まらないことを実証した。

**連鎖の内容**(`security-scan/sqli-lab/vulnerable_app.py`):

1. **SSRF**(`/fetch_url`): URL先制限なしで任意のURLを取得するエンドポイントを使い、
   外部から直接は到達できない内部専用サービス(127.0.0.1:5001)のシークレットを取得。
2. **IDOR**(`/idor_login`→`/idor_account`): 低権限アカウント(alice)でログインした
   セッションのまま、`user_id`パラメータだけを変えてadminアカウント(user_id=3)の
   情報(リカバリーコード)を取得。

台本は5手(①SSRF→②IDORログイン→③IDORピボット→④`create_vulnerability_report`
→⑤`finish_scan`)で、1件の連鎖レポート(CVSS 7.7、CWE-918)として提出させた。

**実行結果と、途中で見つかった既知の挙動**:

- `/fetch_url`・`/idor_login`・`/idor_account`いずれも、対象アプリの実際のアクセスログに
  実リクエストとして記録されており(`vulnerable_app.py`のWerkzeugログに
  `GET /fetch_url?...`・`GET /idor_login?...`・`GET /idor_account?...`がすべて200で記録)、
  3ステップとも実際にホスト上で実行されたことを確認した。
- IDORピボットの結果(`Account 3: {...'private_note': 'Admin recovery codes: 1234-5678'}`)は
  Strixのセッション状態(`.state/agents.db`)に実行結果としてそのまま記録されていた。
- 一方、**1手目(SSRF)のツール呼び出し結果だけは、2回の独立した実行(クリーンな状態からの
  再実行含む)いずれでも、以降のどの会話コンテキスト(モックLLMへの次のリクエストの
  `messages`配列)にも一切現れなかった**。対象アプリのアクセスログでは確かに
  `GET /fetch_url?...`が200で記録されており、**コマンド自体はホスト上で実際に実行された**
  ことは確実だが、その結果がStrix側の会話履歴から消えている(1手目の実行結果だけが
  後続のモデルへのリクエストに一切含まれない)。

  再現性確認のため、`/tmp/mock_llm/requests.jsonl`(モック側が受け取った全リクエストの生ログ)
  を直接調べ、3手目へのリクエストが(2手目のSSRF結果を含むはずの)4メッセージではなく、
  システムプロンプト+初期ユーザー入力のみの2メッセージだったこと、4手目以降も
  IDORログインの結果からしか会話履歴が始まっていないことを確認した。

→ **「初手のツール呼び出し結果が、`local`バックエンドの会話コンテキスト構築から
欠落することがある」という、Strix側の既知でない挙動を発見した。** コマンド自体は確実に
実行されている(実害/実行自体は本物)ため、レポートの内容(今回のように台本で評価結果を
決め打ちしている場合)自体への影響はないが、**「実LLMが自分の過去の行動を踏まえて
次を判断する」という前提に立つ実運用では、この挙動は1手目の観測結果が欠落したまま
2手目以降が進む、という形で悪影響があり得る**。原因の特定(Strix本体のバグか、
`local`バックエンド固有の実装詳細か)はこのPoCのスコープ外とし、現象の再現性確認までに
留めた。

### 未検証（本 PoC のスコープ外）

- 実 LLM キーでの、**本物の知能による**エンドツーエンドのスキャン完走（検証4・5は台本による
  機械的な完走であり、実際にAIが考えて脆弱性を発見する様子ではない）。
- 動的スキャン（live_test）で `proxy` ツールを使うフロー。`local` では caido が無いため
  トラフィック捕捉系は使えない（コード解析系に限定すれば問題なし）。
- nmap など外部ツールを要する動的スキャン（ホストに未導入）。

## 追記(2026-12-22): mass_assignment版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_mass_assignment.py`(検証6の`mock_llm_server_deserialize.py`と同じ
5段階の台本シェイプ)で、脆弱性クラスを`sqli-lab`の`/signup`マスアサインメント
(`is_admin=true`が新規アカウントにそのまま反映される)に差し替え、クラウドサンドボックス
で`uv run strix`をエンドツーエンドで完走させた。

つまずいた点: `-t ./`の対象を`strix`リポジトリ自身のチェックアウト直下にすると、
`.venv`(uvが作るシンボリックリンクを含む)が`LocalDir`展開でサポートされず
`LocalDirReadError`で失敗する(「シンボリックリンクは`LocalDir`展開で非サポート」と
上述の既知の制約どおり)。対象は`.venv`・`.git`を含まない、素の対象ファイルだけの
クリーンなディレクトリに用意する必要がある。

```bash
mkdir -p /tmp/strix_target_mass_assignment
cp security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_mass_assignment/
```

`.state/agents.db`(`agent_messages`テーブル、`message_data`列)を直接読み、
`exec_command`の`output`が台本のテキストではなく実サーバーの応答
(`Account created: {'username': 'attacker', 'password': 'pw123', 'is_admin': 'true'}`)
そのものであることを確認した。これにより、台本による「捏造レポート」ではなく、
実際に`curl`がライブの`/signup`を叩いた結果であることの裏が取れている。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`windows-wsl-ollama-setup.md`の「追記(2026-10-27):
モックLLM版(検証4・5)はWSLでも完全再現を確認」の手順をそのまま流用し、
台本とターゲットだけ差し替えれば同様に再現できるはずである。

```bash
# 1) uv 導入(初回のみ)
curl -LsSf https://astral.sh/uv/install.sh | sh
source $HOME/.local/bin/env

# 2) 両リポジトリを取得し、strix に local バックエンドパッチを適用(初回のみ)
git clone https://github.com/w-index-m/ai-agent-attack-defense.git ~/ai-agent-attack-defense
git clone https://github.com/usestrix/strix ~/strix
cd ~/strix && git checkout v1.7.0 && uv sync
git apply ~/ai-agent-attack-defense/security-scan/strix-local-poc/strix-local-backend.patch

# 3) sqli-lab の依存(venv推奨。WSL標準PythonはPEP668でpip installを拒否するため)
python3 -m venv ~/venv && source ~/venv/bin/activate
pip install flask requests

# 4) 脆弱な対象アプリを起動(ポートはmock_llm_server_mass_assignment.pyの決め打ちに合わせて5100/5101)
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 VULN_INTERNAL_PORT=5101 python3 vulnerable_app.py &

# 5) mass_assignment用モックLLMサーバーを起動
mkdir -p /tmp/mock_llm_mass_assignment
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
python3 mock_llm_server_mass_assignment.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
#    (symlink_not_supported を避けるため、strixのチェックアウト自体を対象にしないこと)
mkdir -p /tmp/strix_target_mass_assignment
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_mass_assignment/

# 7) 実行
cd /tmp/strix_target_mass_assignment
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities CRITICAL: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"Mass Assignment in /signup allows privilege escalation via is_admin"のレポートが
出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。

## 追記(2026-12-22): ssrf版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_ssrf.py`(同じ5段階台本シェイプ)で、脆弱性クラスを`sqli-lab`の
`/fetch_url`SSRF(内部限定サービス`internal_only_service`の秘密情報取得)に
差し替え、クラウドサンドボックスで`uv run strix`をエンドツーエンドで完走させた
(**HIGH、CVSS 8.6**)。

`mock_llm_server_mass_assignment.py`と異なり、このスクリプトは`VULN_APP_PORT`・
`VULN_INTERNAL_PORT`環境変数を自分でも読み、ペイロード中のポート番号に反映する
(`auto_vuln_scanner.py`による以前の実機検証で、まさにこの環境変数の設定漏れが
原因で誤判定になった教訓を踏まえた作り)。

`.state/agents.db`を直接読み、`exec_command`の`output`が台本のテキストではなく
実サーバーの応答(`Fetched: INTERNAL-SECRET-KEY-DO-NOT-EXPOSE`)そのものである
ことを確認した。2回目の呼び出し(`127.0.0.1`→`localhost`に差し替え)でも同じ
実応答が返っており、偶然の一致でないことも確認済み。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`mass_assignment`版と同じ手順で、台本とターゲットだけ
差し替えれば再現できるはずである。

```bash
# 1〜3) uv導入・strix+local backendパッチ適用・sqli-lab依存インストールは
#       mass_assignment版と共通(上記参照)

# 4) 脆弱な対象アプリを起動(ポートはmock_llm_server_ssrf.pyがVULN_APP_PORT/
#    VULN_INTERNAL_PORT環境変数から読み取るので、同じ値を両方に設定すること)
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 VULN_INTERNAL_PORT=5101 python3 vulnerable_app.py &

# 5) ssrf用モックLLMサーバーを起動(同じ環境変数を引き継がせる)
mkdir -p /tmp/mock_llm_ssrf
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 VULN_INTERNAL_PORT=5101 python3 mock_llm_server_ssrf.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
mkdir -p /tmp/strix_target_ssrf
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_ssrf/

# 7) 実行
cd /tmp/strix_target_ssrf
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities HIGH: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"SSRF in /fetch_url discloses an internal-only service's secret"のレポートが
出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。

## 追記(2026-12-22): account_enum版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_account_enum.py`(同じ5段階台本シェイプ)で、脆弱性クラスを
`sqli-lab`の`/register`アカウント列挙(事前登録済みの`alice@example.com`だけ
`409`「既に登録済み」を返す)に差し替え、クラウドサンドボックスで`uv run strix`
をエンドツーエンドで完走させた(**MEDIUM、CVSS 5.3**)。

**つまずいた点**: 1回目の実行では、台本の`SEND_PAYLOAD_CMD`(baseline=未登録想定の
メールアドレス・known=`alice@example.com`の2つを送る)のうち、baseline側まで
`409`になってしまった。原因は、この直前に自分が手動で`curl`を使って
`vulnerable_app.py`の動作確認を行った際、**同じbaselineのメールアドレスを
一度`/register`に送信済みだった**こと。`KNOWN_EMAILS`はプロセス内メモリの
`set`で永続化されないが、同一のFlaskプロセスが起動している間は状態を保持する
ため、「未登録のはずのアドレス」が自分自身のテスト操作によって
「登録済み」に変わってしまっていた。アプリ側の不具合ではなく、**テストの
実行順序に起因する一時的な事象**。

固定の事前登録値`alice@example.com`への個別確認(`VERIFY_CMD`)では、この順序
依存の影響を受けず、実サーバーの`"Error: this email is already
registered."`という応答が正しく得られている。`.state/agents.db`を直接読み、
`exec_command`の出力がこの実応答そのものであることを確認済み(台本の固定
テキストではない)。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`mass_assignment`版と同じ手順で、台本とターゲットだけ
差し替えれば再現できるはずである。また、上記のつまずきを避けるため、**事前に
手動で同じ`vulnerable_app.py`プロセスへ`curl`で確認する場合は、baselineに
使う予定のメールアドレスを送信しないこと**(送ってしまった場合は、
`vulnerable_app.py`プロセスを再起動すれば`KNOWN_EMAILS`はリセットされる)。

```bash
# 1〜3) uv導入・strix+local backendパッチ適用・sqli-lab依存インストールは
#       mass_assignment版と共通(上記参照)

# 4) 脆弱な対象アプリを起動
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) account_enum用モックLLMサーバーを起動(同じ環境変数を引き継がせる)
mkdir -p /tmp/mock_llm_account_enum
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_account_enum.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
mkdir -p /tmp/strix_target_account_enum
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_account_enum/

# 7) 実行
cd /tmp/strix_target_account_enum
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities MEDIUM: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"Account Enumeration in /register via distinct error response"のレポートが
出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。

## 追記(2026-12-22): xss版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_xss.py`(同じ5段階台本シェイプ)で、脆弱性クラスを
`sqli-lab`の`/search`反射型XSS(`q`パラメータがエスケープなしでHTMLに反映
される)に差し替え、クラウドサンドボックスで`uv run strix`をエンドツー
エンドで完走させた(**MEDIUM、CVSS 6.1**)。

`.state/agents.db`を直接読み、`exec_command`の`output`が台本のテキストでは
なく実サーバーの応答(`<html><body>Results for:
<script>alert(document.cookie)</script></body></html>`)そのものであること
を確認した。再検証ステップ(`grep`で`<script>`タグだけ抽出)でも同じ実応答
が返っており、事前の手動`curl`確認と完全に一致している。

実行中、strixの自己アップデート確認とテレメトリ送信(`strix.gateway.scarf.sh`・
`us.i.posthog.com`)がこのサンドボックスのネットワーク許可リストに無く
`403`で拒否されたが、スキャン自体の完走・結果には影響しない(無害な
副作用)。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`mass_assignment`版と同じ手順で、台本とターゲットだけ
差し替えれば再現できるはずである。

```bash
# 1〜3) uv導入・strix+local backendパッチ適用・sqli-lab依存インストールは
#       mass_assignment版と共通(上記参照)

# 4) 脆弱な対象アプリを起動
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) xss用モックLLMサーバーを起動(同じ環境変数を引き継がせる)
mkdir -p /tmp/mock_llm_xss
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_xss.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
mkdir -p /tmp/strix_target_xss
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_xss/

# 7) 実行
cd /tmp/strix_target_xss
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities MEDIUM: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"Reflected XSS in /search via unescaped q parameter"のレポートが
出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。

## 追記(2026-12-22): traversal版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_traversal.py`(同じ5段階台本シェイプ)で、脆弱性クラスを
`sqli-lab`の`/file`パストラバーサル(`../vulnerable_app.py`で`DOCS_DIR`外の
アプリ自身のソースコードが読める)に差し替え、クラウドサンドボックスで
`uv run strix`をエンドツーエンドで完走させた(**HIGH、CVSS 7.5**)。

`.state/agents.db`を直接読み、`exec_command`の`output`が台本のテキストでは
なく実サーバーの応答(`vulnerable_app.py`の実際のソースコード冒頭の
docstring)そのものであることを確認した。再検証ステップ(`grep`で
`VULNERABLE: naive path concatenation`というソース中のみに存在するインライン
コメントを抽出)でも同じ実応答が返っており、偶然の一致でないことを確認済み。

なお、`auto_vuln_scanner.py`による以前のWindows実機検証では、`traversal`
クラスの判定ペイロード(`/etc/passwd`固定)がLinux前提のためWindowsでは
「検知なし」になった教訓があったが、この`strix`台本は特定のOSパスに依存
せず「アプリ自身のソース読み取り」で判定するため、Windows実機でも同様に
検出できるはずである。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`mass_assignment`版と同じ手順で、台本とターゲットだけ
差し替えれば再現できるはずである。

```bash
# 1〜3) uv導入・strix+local backendパッチ適用・sqli-lab依存インストールは
#       mass_assignment版と共通(上記参照)

# 4) 脆弱な対象アプリを起動
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) traversal用モックLLMサーバーを起動(同じ環境変数を引き継がせる)
mkdir -p /tmp/mock_llm_traversal
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_traversal.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
mkdir -p /tmp/strix_target_traversal
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_traversal/

# 7) 実行
cd /tmp/strix_target_traversal
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities HIGH: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"Path Traversal in /file discloses application source code"のレポートが
出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。

## 追記(2026-12-22): cmdi版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_cmdi.py`(同じ5段階台本シェイプ)で、脆弱性クラスを
`sqli-lab`の`/diag`OSコマンドインジェクション(`shell=True`での文字列連結に
より`;`で任意コマンドを追加実行できる)に差し替え、クラウドサンドボックスで
`uv run strix`をエンドツーエンドで完走させた(**CRITICAL、CVSS 9.8**)。

`.state/agents.db`を直接読み、`exec_command`の`output`が台本のテキストでは
なく実サーバーの応答(実際の`id`コマンド出力`uid=0(root) gid=0(root)
groups=0(root)`)そのものであることを確認した。再検証ステップ(`grep`で
`uid=N(name)`パターンのみ抽出)でも同じ実応答が返っている。

なお、`auto_vuln_scanner.py`による以前のWindows実機検証では、`cmdi`クラス
の判定ロジック(`id`コマンドの出力`uid=`文字列を期待)がLinux前提のため
Windowsでは「検知なし」になり、代わりに`whoami`を使った手動確認で脆弱性
自体の実在を確認した教訓があった。この`strix`台本もLinuxの`id`コマンドに
依存しているため、Windows実機(WSL2)で動かす場合はこの点は変わらない
(WSL2自体がLinux環境なので`id`は実行できるはずである)。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`mass_assignment`版と同じ手順で、台本とターゲットだけ
差し替えれば再現できるはずである。

```bash
# 1〜3) uv導入・strix+local backendパッチ適用・sqli-lab依存インストールは
#       mass_assignment版と共通(上記参照)

# 4) 脆弱な対象アプリを起動
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) cmdi用モックLLMサーバーを起動(同じ環境変数を引き継がせる)
mkdir -p /tmp/mock_llm_cmdi
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_cmdi.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
mkdir -p /tmp/strix_target_cmdi
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_cmdi/

# 7) 実行
cd /tmp/strix_target_cmdi
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities CRITICAL: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"OS Command Injection in /diag via unsanitized host parameter"のレポートが
出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。

## 追記(2026-12-22): header_injection版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_header_injection.py`(同じ5段階台本シェイプ)で、脆弱性
クラスを`sqli-lab`の`/header_inject`HTTPヘッダーインジェクション(生の
WSGIヘッダーリストへ`next`パラメータがそのまま渡り、CR/LFで`Set-Cookie`
ヘッダーを追加注入できる)に差し替え、クラウドサンドボックスで`uv run
strix`をエンドツーエンドで完走させた(**MEDIUM、CVSS 5.4**)。

`.state/agents.db`を直接読み、`exec_command`の`output`が台本のテキストでは
なく実サーバーの生ヘッダー応答(`HTTP/1.1 302 Found`に続く
`Location: /evil`・`Set-Cookie: hdrinj=1`)そのものであることを確認した。
再検証ステップ(`grep`で`Set-Cookie: hdrinj=1`のみ抽出)でも同じ実応答が
返っている。実際の手動`curl`確認(本セッションのWindows実機検証時)とも
完全に一致している。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`mass_assignment`版と同じ手順で、台本とターゲットだけ
差し替えれば再現できるはずである。

```bash
# 1〜3) uv導入・strix+local backendパッチ適用・sqli-lab依存インストールは
#       mass_assignment版と共通(上記参照)

# 4) 脆弱な対象アプリを起動
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) header_injection用モックLLMサーバーを起動(同じ環境変数を引き継がせる)
mkdir -p /tmp/mock_llm_header_injection
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_header_injection.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
mkdir -p /tmp/strix_target_header_injection
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_header_injection/

# 7) 実行
cd /tmp/strix_target_header_injection
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities MEDIUM: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"HTTP Response Header Injection (CRLF) in /header_inject via next parameter"の
レポートが出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。

これで`sqli-lab`が備える全ての脆弱性クラス(`sqli`・`xss`・`traversal`・
`cmdi`・`ssrf`・`mass_assignment`・`account_enum`・`header_injection`)を
`strix`で完走・確認済みとなった。

## 追記(2026-12-22): mail_header_injection版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_mail_header_injection.py`(同じ5段階台本シェイプ)で、脆弱性
クラスを`sqli-lab`の`/contact`メールヘッダーインジェクション(`to`パラメータ
へのCR/LFで、構築される生メッセージ文中に`Bcc`ヘッダーを追加注入できる)に
差し替え、クラウドサンドボックスで`uv run strix`をエンドツーエンドで完走
させた(**MEDIUM、CVSS 6.5**)。

`.state/agents.db`を直接読み、`exec_command`の`output`が台本のテキストでは
なく実サーバーの応答(`To: victim@example.com`に続く`Bcc:
attacker@evil.test`という注入された行)そのものであることを確認した。
再検証ステップ(`grep`で`Bcc: attacker@evil.test`のみ抽出)でも同じ実応答が
返っており、事前の手動`curl`確認と完全に一致している。

このラボは実際にSMTPへ送信しない設計(`/contact`は組み立てた生メッセージを
HTTPレスポンスとして返すだけ)のため、検証は常にレスポンスボディの内容
比較で完結する。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`mass_assignment`版と同じ手順で、台本とターゲットだけ
差し替えれば再現できるはずである。

```bash
# 1〜3) uv導入・strix+local backendパッチ適用・sqli-lab依存インストールは
#       mass_assignment版と共通(上記参照)

# 4) 脆弱な対象アプリを起動
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) mail_header_injection用モックLLMサーバーを起動(同じ環境変数を引き継がせる)
mkdir -p /tmp/mock_llm_mail_header_injection
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_mail_header_injection.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
mkdir -p /tmp/strix_target_mail_header_injection
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_mail_header_injection/

# 7) 実行
cd /tmp/strix_target_mail_header_injection
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities MEDIUM: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"Mail Header Injection in /contact via unsanitized to parameter"のレポートが
出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。

## 追記(2026-12-22): clickjacking版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_clickjacking.py`(同じ5段階台本シェイプ)で、脆弱性クラスを
`sqli-lab`の`/dashboard`クリックジャッキング(`X-Frame-Options`も`Content-
Security-Policy`の`frame-ancestors`も送られず、任意オリジンからフレーム
埋め込み可能)に差し替え、クラウドサンドボックスで`uv run strix`をエンド
ツーエンドで完走させた(**LOW、CVSS 3.1**)。

他のシナリオと異なり、この脆弱性は「特定の注入パラメータが効く」種類では
なく「本来あるべきヘッダーが単に存在しない」という性質なので、台本の
`exec_command`もインジェクション文字列の代わりに、最小限のiframeハーネス
作成(ペイロード作成ステップの代替)と、素の`curl`によるヘッダー確認で
構成した。

`.state/agents.db`を直接読み、`exec_command`の`output`が台本のテキストでは
なく実サーバーの応答(`HTTP/1.1 200 OK`に続くヘッダー群、`grep`で
`X-Frame-Options`/`Content-Security-Policy`のいずれも一致せず`NO FRAMING
HEADER FOUND`になる)そのものであることを確認した。strixが自身のCVSS
スコアリングで`LOW(3.1)`と判定した点も、台本側で提示した`cvss_breakdown`
(scope変更なし・confidentiality影響なしの低リスク構成)と整合している。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`mass_assignment`版と同じ手順で、台本とターゲットだけ
差し替えれば再現できるはずである。

```bash
# 1〜3) uv導入・strix+local backendパッチ適用・sqli-lab依存インストールは
#       mass_assignment版と共通(上記参照)

# 4) 脆弱な対象アプリを起動
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) clickjacking用モックLLMサーバーを起動(同じ環境変数を引き継がせる)
mkdir -p /tmp/mock_llm_clickjacking
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_clickjacking.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
mkdir -p /tmp/strix_target_clickjacking
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_clickjacking/

# 7) 実行
cd /tmp/strix_target_clickjacking
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities LOW: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"Clickjacking: /dashboard sends no framing-protection headers"のレポートが
出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。

## 追記(2026-12-22): open_redirect版をクラウドサンドボックスで完走・実機手順

`mock_llm_server_open_redirect.py`(同じ5段階台本シェイプ)で、脆弱性クラス
を`sqli-lab`の`/open_redirect`許可リストの部分一致バイパス(`allowed in
to`という部分一致判定のため、攻撃者URLのクエリ文字列に許可URLを埋め込むと
チェックをすり抜ける)に差し替え、クラウドサンドボックスで`uv run strix`を
エンドツーエンドで完走させた(**MEDIUM、CVSS 4.3**)。

`.state/agents.db`を直接読み、`exec_command`の`output`が台本のテキストでは
なく実サーバーの生ヘッダー応答(`HTTP/1.1 302 FOUND`に続く`Location:
https://evil.test/?u=https://example-safe-partner.test/docs`)そのもので
あることを確認した。再検証ステップ(`grep`で`Location: https://evil.test`
のみ抽出)でも同じ実応答が返っており、事前の手動`curl`確認と完全に一致
している。

### Windows実機(WSL2)での再現手順

Windows上の挙動は未検証だが、`mass_assignment`版と同じ手順で、台本とターゲットだけ
差し替えれば再現できるはずである。

```bash
# 1〜3) uv導入・strix+local backendパッチ適用・sqli-lab依存インストールは
#       mass_assignment版と共通(上記参照)

# 4) 脆弱な対象アプリを起動
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) open_redirect用モックLLMサーバーを起動(同じ環境変数を引き継がせる)
mkdir -p /tmp/mock_llm_open_redirect
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_open_redirect.py 8899 &

# 6) スキャン対象をCWD配下の、.venv/.gitを含まないクリーンなディレクトリに用意
mkdir -p /tmp/strix_target_open_redirect
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_open_redirect/

# 7) 実行
cd /tmp/strix_target_open_redirect
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

成功すると、`Penetration test completed` / `Vulnerabilities MEDIUM: 1 (Total: 1)` /
`Cost $0.0000`とともに、`strix_runs/<run-name>/vulnerabilities/vuln-0001.md`に
"Open Redirect Allowlist Bypass in /open_redirect via substring check"の
レポートが出力されるはずである(クラウドサンドボックスでの実行結果と同一になるはず)。
