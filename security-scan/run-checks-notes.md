# run_checks.py 運用メモ: 会社サーバーのホスト側チェック(確認専用)

English summary: see the bottom of this file.

`scripts/run_checks.py` は、`scripts/` 配下の「ホスト側・確認専用」チェック(OSパッチ・各ソフトの
バージョン・設定監査)を、1コマンドでまとめて実行するランナー。ここでは、会社サーバーの脆弱性
確認に使うときの運用と、正直な限界をまとめる。

## 大前提(この種のツールの性質)

- **確認専用・読み取りのみ**。攻撃・悪用・設定変更はしない。既定ではネットワークにも出ない。
- **リモートスキャナではない**。「実行したマシン自身」のパッケージマネージャやコマンド出力
  (`dnf` / `php -v` / `named -v` / Windows の `Get-HotFix` など)を読むだけ。1台のマシンから
  ネットワーク越しに他サーバーを調べるものではない。→ N台を見るなら、各サーバー上で実行する。
- **網羅的な脆弱性スキャナ(Nessus / Qualys / OpenVAS 等)の代わりにはならない**。
  `scripts/` に実装された特定のCVE・ソフトだけが対象。軽量・透明・確認専用の「補完」として使う。

## 基本的な使い方

```
python3 scripts/run_checks.py            # 既定の安全なチェックを全部(ローカル・読み取りのみ)
python3 scripts/run_checks.py --list     # 対象一覧だけ(実行しない)
python3 scripts/run_checks.py --only os_patch_linux   # 指定だけ
python3 scripts/run_checks.py --json     # 構造化結果を標準出力にJSON(進捗は標準エラー)
python3 scripts/run_checks.py --include-network        # OSV照合など外部通信ありも含める
```

- 対象外の環境(`dnf` が無い / Windows でない / `php` 未インストール等)は、各スクリプトが自分で
  判断し、ランナーは `skip(非該当)` として先へ進む。1本が失敗しても全体は止めない。
- 各チェックの SARIF は `results/` に出力。一覧サマリは `results/host_checks_summary.md`。
- 終了コードは、high(SARIF の `level: error`)が1件でもあれば 1、無ければ 0。

## 会社サーバーでの運用パターン

### 1. 主軸はOSパッチ確認(ここが一番確実)

OSのパッケージマネージャ/Windows Update に直接聞くので、「古い未適用のセキュリティ更新が
あるか」を確実に出せる。

- RHEL系(RHEL / Rocky / AlmaLinux): `os_patch_check_linux.py`(未適用RHSAの一覧)
- Windows: `os_patch_check_windows.py --windows-pending`(未適用更新も調べる)

ランナーはその環境で該当する方だけを走らせ、非該当側は自動でスキップする。

### 2. 各ホストで実行し、結果を中央に集める

リモートスキャンではないので、構成管理(Ansible 等)・SSH ループ・cron で「各ホスト上で実行 →
出力を回収」する。`--json` は標準出力が純粋なJSONなので、収集に向く。

SSH で回す素朴な例(対象は自社保有ホストに限ること):

```bash
for host in web01 web02 db01; do
  ssh "$host" 'cd /opt/ai-agent-attack-defense && python3 scripts/run_checks.py --json' \
    > "collected/${host}.json" 2> "collected/${host}.log"
done
```

- `collected/<host>.json` に構造化結果、`.log` に人向けの進捗(標準エラー)が分かれて残る。
- 各ホストに SARIF も残したい場合は `--results-dir /var/log/host-checks` 等を指定する。

#### 定期再スキャン(スケジュール)

「直ったか・再発していないか」を見るには、各ホストで定期実行して結果を貯める。確認専用なので
cron 等に載せて問題ない(攻撃も外部送信もしない)。ダッシュボードの「再スキャン差分」と
組み合わせると、前回との差分(新規/直った high)が追える。

```bash
# Linux: 毎朝6時に実行(crontab -e)。確認専用。
0 6 * * * cd /opt/ai-agent-attack-defense && python3 scripts/run_checks.py --json > "/var/log/host-checks/$(hostname)-$(date +\%F).json" 2>/dev/null
```

```text
# systemd timer を使う場合は run_checks.py を ExecStart にした .service + .timer を置く。
# Windows: タスクスケジューラで "python scripts\run_checks.py --json" を毎日実行し、
#          出力を共有フォルダに保存する。
```

### 3. ホスト横断で集約

集めた `collected/*.json` は `scripts/aggregate_host_checks.py` で1つにまとめられる。ホスト別
サマリ・チェック×ホストのマトリクス・「high ロールアップ(どのホストのどのチェックに high が
あるか)」を Markdown で出し、`--json-out` で機械可読な集約も出す。

```bash
python3 scripts/aggregate_host_checks.py collected/ --out fleet.md --json-out fleet.json
```

- どれか1ホストでも high があれば終了コード 1(CI や通知のトリガに使える)。
- 壊れた/形の違う入力は「読み込めなかった入力」としてまとめて報告し、全体は止めない。

### 4. 俯瞰する / 画面から実行する(ブラウザ)

`security-scan/fleet-dashboard.html` をブラウザで開く。2通りの使い方ができる。

- **画面から実行(CLIほぼ不要)**: 同じPCで `python3 scripts/local_scan_server.py`(127.0.0.1 限定・
  確認専用)を起動し、ブラウザで `http://127.0.0.1:8766/` を開く(サーバーがこのダッシュボードを
  配る)。「このホストで今すぐ実行」ボタンを押すと、その場で `run_checks.py` が走り、結果が
  ヒートマップに出る。CLIで打つのはサーバー起動の1回だけ。`fleet-dashboard.html` を file:// で
  開いても同じボタンは使える(その場合は 127.0.0.1:8766 を直接呼ぶ)。
- **結果を読み込む**: `aggregate_host_checks.py --json-out` の JSON、または各ホストの
  `run_checks.py --json` 出力(複数可)を、ファイル選択・ドロップ・貼り付けで読み込む。別PCの
  結果を集めて見るときはこちら。

チェック×ホストのヒートマップ・ホスト別サマリに加え、次の2つが同じ画面で使える。

- **トリアージ(例外管理)**: high の各指摘に「受容/緩和済み/誤検知」を理由メモ付きで記録できる
  (この端末のブラウザに保存)。記録したものは「未対応 high」から除外され、推奨対処も表示される。
  各ホストに業務重要度(高/中/低)を設定すると、重要度 × 影響ホスト数で「優先度」が付き、
  高優先だけに絞り込める。未対応の high は、チケットに貼れる Markdown として書き出せる。
  トリアージ内容は JSON でもエクスポートできる。
- **再スキャン差分**: 現在の結果を「ベースライン」として保存し、後日の再スキャンと比べて
  「新規に出た high(再発・新規)」「直った high」を一覧できる。

自己完結のローカルHTMLで、画面自体はネットワークに出ない(ボタン実行はローカルサーバー経由。
サーバーも既定では外部送信しない。トリアージ/ベースラインはブラウザの localStorage に保存)。

### 5. SARIF の集約・可視化

- 集めた SARIF は `scripts/summarize.py` で Markdown / Elastic(ECS NDJSON)/ Datadog 形式に集計し、
  SIEM やダッシュボードへ流せる。
- `vuln_triage.html` の「脆弱性トリアージ」ページにも SARIF を読み込める。
- 依存関係のCVEは、別途 `dep_cve_check.py`(OSV照合)や `ghsa_lookup.py`(GHSA)をアプリの
  リポジトリに対して使う。

## 認可・データ取扱いの注意

- **自社サーバーでも、システム所有部門の了解・変更管理の手順に沿って**実施する。読み取りのみで
  低リスクだが、運用上の筋として。
- **`--include-network`(OSV照合)は外部送信を伴う**。動かしているパッケージ名とバージョンを
  `api.osv.dev` へ送るため、社内サーバーの構成情報が外に出る。社内のデータ取扱いルールに沿って
  判断する。既定ではオフ。
- `bind` の `--query` のような「所有権の明示が要る」ネットワークモードは、ランナーからは一切
  呼ばない(`named -v` のローカル読み取りだけを使う)。

## できないこと・限界(正直なところ)

- **網羅性はない**。実装済みの特定CVE・ソフトだけが対象。「全部見た」ことにはならない。
- **バージョン/バナー判定は「該当しうる」まで**。実際に悪用可能かは設定次第で、断定はしない。
  `ServerTokens Prod` 相当でバナーを隠した環境では、バナー経由の判定はできない。
- **info レベルの多くは「未インストール/非該当」の通知**で、脆弱性そのものではない。
  件数をそのまま「脆弱性n件」と読まないこと(high / medium / info で分けている)。
- ログ解析系(A群の検知スクリプト)は入力ログが前提のため、このランナーの対象外。
  それらは `run_detection_regression.py` や各スクリプトを直接使う。

## 関連

- スクリプト一覧と各説明: [`../scripts/README.ja.md`](../scripts/README.ja.md)
- 集計: `scripts/summarize.py` / 可視化: `vuln_triage.html`
- OSV / GHSA 取得: `scripts/dep_cve_check.py` / `scripts/ghsa_lookup.py`（[ghsa-lookup-notes.md](ghsa-lookup-notes.md)）

---

## English summary

`scripts/run_checks.py` runs the host-side, check-only scripts (OS patch, per-software version, config
audit) in one pass. It is **check-only and local**: it reads the machine it runs on (`dnf`, `php -v`,
`named -v`, Windows `Get-HotFix`, …), and is **not a remote scanner** — run it on each target host and
collect the output. It is **not a replacement for a full vulnerability scanner**; it covers only the
specific CVEs/software coded in `scripts/`.

For company servers:
- The strongest part is the OS-patch check (`os_patch_check_linux.py` for RHEL-family, 
  `os_patch_check_windows.py --windows-pending` for Windows) — it asks the package manager / Windows
  Update directly for pending security updates. The runner runs whichever applies and skips the rest.
- Collect results centrally with `--json` (pure JSON on stdout, human progress on stderr), e.g. over
  SSH/Ansible/cron. Merge the collected per-host JSON into one fleet view (per-host summary, check×host
  matrix, high rollup) with `scripts/aggregate_host_checks.py`, or open `security-scan/fleet-dashboard.html`
  in a browser and load that JSON for a heatmap view. Aggregate SARIF with `scripts/summarize.py` into
  SIEM/dashboards.
- `--include-network` (OSV lookup) sends your package names/versions to `api.osv.dev`; off by default.
  Mind your data-handling policy. Get sign-off/change-management even for your own servers.
- Limits: not comprehensive; version/banner checks say "possibly affected", not "exploitable"; hosts
  with the version banner hidden are blind to banner checks; many info-level results are just
  "not installed / not applicable", not vulnerabilities.
