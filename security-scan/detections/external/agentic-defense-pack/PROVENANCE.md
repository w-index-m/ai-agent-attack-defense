# agentic-defense-pack（取り込み元・出典・検証結果）

本ディレクトリは外部の防御パック **agentic-defense-pack** の**一部**を、MIT ライセンスに従い
出典明記のうえ取り込んだもの。AIエージェント型攻撃フレームワークを“守る側”で検知する
Sigma/YARA/Suricata/Zeek ルールと、検証用サンプルを含む。**防御用途限定**。

## 出典・ライセンス
- 配布元: <https://huggingface.co/DailyDarkWeb/agentic-defense-pack>
- 作者: Daily Dark Web（<https://x.com/DailyDarkWeb>）
- ライセンス: **MIT**（`LICENSE` を同梱。© 2026 Daily Dark Web）
- ルール/サンプル/ドキュメントは外部著者のコンテンツ。改変せず原文のまま取り込んでいる。

## 取り込んだもの（全体の一部）
- `rules/sigma/frameworks/` … 検証済みフレーム中心の Sigma ルール 18 件
  （web_ua_* / proc_cmdline_* × ARTEX/Cairn/CyberStrikeAI/HexStrike/PentAGI/Pentest Swarm AI/
  RedAmon/Strix ＋ web_framework_burst ＋ web_ai_assistant_file_probe）
- `rules/yara/ddw_agentic_defense_pack.yar`、`rules/suricata/ddw-agentic-defense.rules`、
  `rules/zeek/`（ddw-agentic.zeek, __load__.zeek）
- `samples/framework-markers/events.jsonl`（検証用の合成サンプルイベント）
- `verify_pack.py`（**本リポジトリ側で書いた**軽量 Sigma(contains) 検証ハーネス。MIT 原文ではない）

## 取り込んでいないもの（上流を参照）
KQL(Sentinel/Defender) / Splunk SPL / Elastic 一式、STIX 2.1 IOC、クラウド(AWS CloudTrail/
Azure)検知・相関・デコイ生成、tools/catalog.py・generate.py・detections.json 等。
→ 必要になれば上流から追加取得する（本取り込みは“検証済みフレームの識別ルール＋検証”に限定）。

## 検証結果（`python3 verify_pack.py`）

### (1) 同梱サンプルの再生
手元に取り込んだ 18 ルールに対し、サンプルイベントが期待どおり発火するか：
**TP 37 / miss 0 / FP 0 → OK**（取り込んだルールは期待どおりに検知し、誤検知なし）。

### (2) 攻撃通信 → 検知されるか（攻撃↔検知の突き合わせ）
| 送った通信 | 結果 |
|---|---|
| OSS: Strix 既定UA(`strix-agent/…`) | 検知: `web_ua_strix` |
| OSS: HexStrike プロセス(`hexstrike_server.py`) | 検知: `proc_cmdline_hexstrike` |
| OSS: RedAmon 既定UA(`redamon/…`) | 検知: `web_ua_redamon` |
| 自作PoC: `python-requests` UA + SQLi(`' OR '1'='1' --`) | **未検知**（名前ベースでは引っかからない） |
| 自作PoC: cmdi(`/diag?host=localhost; id`) | **未検知** |
| 自作PoC: traversal(`/file?name=../../etc/passwd`) | **未検知** |

### 示唆（重要）
- **既製OSSフレーム**（Strix/HexStrike/RedAmon…）は**固有 UA / プロセス名**を名乗るので、
  このパックの**名前ベース検知**（`web_ua_*` / `proc_cmdline_*`）で拾える。
- **自作 claude-agent-poc** は既定の `python-requests` UA でフレーム名を名乗らないため、
  **名前ベース検知を回避**する。→ 捕まえるには**挙動ベース検知**が必須：
  - このパックの `web_framework_burst`（短時間の多リクエスト）
  - 本リポジトリ R57（injection エラー急増 / ログ偽装）、R56（host-header / traversal）
  - 本物LLM駆動に共通の **LLM API への継続的 egress**（defense-detection-notes の指摘）
- 結論：**「名前ベース（既製フレーム識別）」＋「挙動ベース（自作・未知エージェント）」の二層**が要る。
  本リポジトリの R 検知（挙動ベース）と、このパック（名前ベース）は**互いの穴を埋め合う**関係。

## 使い方
```bash
cd security-scan/detections/external/agentic-defense-pack
python3 verify_pack.py          # サンプル再生＋攻撃通信の突き合わせ
```
Sigma ルールは各自の SIEM（Sentinel/Elastic/Splunk 等）に取り込んで運用。固有名と被る正当な
ツールでの誤検知があり得るので、`falsepositives` を見てチューニングすること。
