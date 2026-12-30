# 外部防御パック対応メモ: `agentic-defense-pack`（Daily Dark Web）

AIエージェント型攻撃フレームワークを“守る側”で検知する外部パックの要約と、本リポジトリの
防御資産（`detections/`・`shared/taxonomy.json`・各フレーム解析）および攻撃PoC
（`claude-agent-poc/`）との**対応表**。取り込みは本メモ（参照とマッピング）まで。ルール本体の
再配布はしていない。

- 出典: <https://huggingface.co/DailyDarkWeb/agentic-defense-pack>（作者: Daily Dark Web, MIT）
- 位置づけ: **防御（ブルーチーム）専用**。監視権限のある自分の資産でのみ使うもの。
- 注意: ここに書いた内容は上記ページの記述（README・ファイル一覧）に基づく要約であり、
  外部著者のデータ。ルールは実在ツールと名前が被る正当なツールに合わせて要チューニング。

---

## 1. パックの中身（要約）

| 区分 | 内容 |
|---|---|
| 検知ルール | **Sigma / KQL(Sentinel・Defender) / Splunk SPL / Elastic(Lucene・ES\|QL) / Suricata / Zeek / YARA** |
| IOC | STIX 2.1 バンドル（挙動ベースのフレームワーク指標） |
| クラウド | AWS CloudTrail／Azure の“盗まれた鍵”系検知＋相関、デコイ生成(AWS/Azure/Entra/M365/OpenSearch)＋ElastAlert |
| 検証 | `tools/validate.py`＋サンプルリプレイで TP/FP/漏れを数え、各相関が攻撃ラベルのみで発火するか検査 |
| 着眼点 | **HTTP User-Agent／プロセスのコマンドライン／ホストのファイル**（挙動マーカー。侵害の証明ではない） |

### 対象フレームワーク（★＝本リポジトリで実機検証/解析済み）
ARTEX★・Cairn★・PentAGI★・HexStrike★・CyberStrikeAI★・Strix★・RedAmon★・Pentest Swarm AI★・
Hermes Agent★・Agent Zero・Xalgorix・CLPZ

→ **大半が本セッションで触ったフレームワークと一致**。つまり「攻撃側で動かした相手」を
「守る側で検知する」ルールが、同じ名前で揃っている。

---

## 2. 本リポジトリの防御資産との対応

| 観点 | 本リポジトリ | agentic-defense-pack | 関係 |
|---|---|---|---|
| 検知ルール形式 | `detections/` に sigma / elastic / falco / datadog / signatures | sigma / kql / splunk / elastic / suricata / zeek / yara | **形式が広い**（kql/splunk/suricata/zeek/yara は本repoに薄い→補完候補） |
| R番号体系 | `shared/taxonomy.json`（R1–R8 等、唯一の定義）＋ `detections/` 実ルール | フレーム名＝User-Agent/cmdline の挙動マーカー | 粒度が違う（本repo=攻撃段階R、pack=フレーム識別）。**相互補完** |
| フレーム解析 | `artex-analysis` / `oss-pentest-agent-*` 等 | 同フレームの検知マーカー | 解析（何者か）↔ 検知（痕跡の捕まえ方）で**ペアになる** |
| Webログ痕跡 | R53–R57（ARTEX実ログ由来のWeb痕跡 等） | web_ua_*/web_framework_burst/AI assistant file probe | **同じ発想**（UA・バースト・設定ファイル改ざん） |
| クラウド | （本repoは手薄） | AWS CloudTrail/Azure 盗難鍵系＋相関＋デコイ | **新規領域の補完候補** |

---

## 3. 攻撃PoC（`claude-agent-poc/`）↔ 検知の対応

PoCが生成する攻撃と、このパックで“守る側”が拾える痕跡の対応。PoCは攻撃面、packは観測面。

| PoCの攻撃/挙動 | 残る痕跡 | pack側の該当（例） |
|---|---|---|
| recon（ポート/バナー/spider/露出テンプレ） | 短時間の多リクエスト・既知パス探索 | `web_framework_burst`、framework UA ルール |
| SQLi（OR 1=1 / UNION、エラー誘発） | SQLエラーの急増・ログ汚染 | 本repo R57（injection error spike / log forging）＋ pack web ルール |
| cmdi / SSTI / eval（RCE） | 異常プロセス起動・cmdline | pack `proc_cmdline_*`（各フレーム）、本repo Falco/プロセス系 |
| traversal（`/etc/passwd`） | `..%2f`・バックスラッシュ・多重エンコード | pack Web（double-encoded/backslash traversal）、本repo R56系 |
| 本物LLM駆動（Groq/NVIDIA/ローカル） | **LLM APIへの継続的 egress** | 本repo defense-detection-notes の“共通の土台”＝最も安定した観測点 |
| フレームワーク実行（Strix/HexStrike等） | 固有 User-Agent / cmdline | pack `web_ua_*` / `proc_cmdline_*`（★検証済みと一致） |

> ポイント: **PoC（攻撃）→ 痕跡 → pack/自repoルール（検知）** の一周が、本リポジトリの
> 「攻撃↔防御の両輪」をそのまま強化する。PoCで出した通信・プロセスを、これらのルールで
> “ちゃんと捕まるか”検証するループに繋げられる。

---

## 4. 取り込みの段階

1. **①対応表（本メモ）** — 中身と自repo資産・PoCとの対応整理（再配布なし・参照のみ）。✅ 完了
2. **②検証ループ** — ✅ 完了。pack の Sigma(frameworks) をサンプル再生で検証（TP37/miss0/FP0）し、
   OSSフレーム通信↔自作PoC通信を突き合わせ。→ 結果は
   [`detections/external/agentic-defense-pack/PROVENANCE.md`](detections/external/agentic-defense-pack/PROVENANCE.md)、
   再現は同ディレクトリの `verify_pack.py`。
3. **③ルール取り込み(vendor)** — ✅ 完了。検証済みフレーム中心の Sigma/YARA/Suricata/Zeek を
   **LICENSE＋出典(PROVENANCE)つき**で
   [`detections/external/agentic-defense-pack/`](detections/external/agentic-defense-pack/) に取り込み（MIT）。
   KQL/Splunk/Elastic一式・STIX・クラウド検知/デコイは未取り込み（必要時に上流から追加）。

### ②の主要な発見
- 既製OSSフレーム（Strix/HexStrike/RedAmon…）は**固有UA/プロセス名**で pack の名前ベース検知に拾われる。
- 自作 claude-agent-poc は既定 `python-requests` UA でフレーム名を名乗らず**名前ベースを回避** →
  **挙動ベース検知が必須**。
- ＝ **名前ベース（pack）＋挙動ベース（本repo R検知）の二層**で互いの穴を埋め合う。

### 発見を受けて本repoに追加した挙動ベース検知
- **R51** に SSTI/eval の印を追加（`{{7*7}}`・`__globals__`・`__import__`・`eval()`・`os.popen`）。
- **R1**（LLM API egress）に NVIDIA（`integrate.api.nvidia.com`）を追加。
- **R58**（新規: `r58_headless_agent_path_sweep.yml`）＝**UA非依存**の「非ブラウザHTTPクライアントが短時間に
  多数の“異なるパス”を叩く」バーストを捕捉。pack の `web_framework_burst`（フレームUA依存）や R3（機微パス30+）、
  R51（ペイロード必須）が取りこぼす**無名・未知エージェントの一斉探索**を埋める。
- PoC 側：各所見カード／MDレポートに「検知可能性」を表示（名前ベース=回避 / 挙動ベース=R51・R57・R56・R58・R1）。

### 補完が大きい領域（②③で優先したい）
- **KQL(Sentinel/Defender) / Splunk SPL / Suricata / Zeek / YARA**（本repoに薄い形式）
- **クラウド（AWS CloudTrail / Azure 盗難鍵系＋相関＋デコイ）**（本repoの新規領域）
- **AI assistant/editor 設定改ざん検知**（エンドポイント）

---

## 5. ライセンス/利用上の注意
- パックは **MIT**。取り込む場合は **LICENSE 文と出典（上記URL・作者名）を同梱**すれば再配布可。
- **防御用途限定**。検知マーカーは「同名の正当なツール」で誤検知し得るのでチューニング前提。
- 本メモは外部ページの要約であり、ルール内容の正確性は取り込み時に `validate.py` 等で各自検証する。
