# Claude が自作したペンテストエージェントの全体像|2つのツールだけで動くPoC

| 項目 / Item | 内容 / Value |
|---|---|
| 動画 / Video | [`claude-agent-poc-explainer.mp4`](../claude-agent-poc-explainer.mp4) |
| リポジトリに入った日 / Added | 2026-12-28 |
| 長さ / Length | 1:52 |
| 言語 / Language | 日本語 |
| 声 / Voice | Piper ja_JP-kokoro-medium |
| 収益化 / Monetize | 保留 — この声の利用条件はまだ確かめていない / On hold — this voice's license has not been checked yet |

各ブロックの右上のコピーで、そのまま YouTube Studio に貼れます。/ Copy each block straight into YouTube Studio.

## 日本語(メイン)

### タイトル

```text
Claude が自作したペンテストエージェントの全体像|2つのツールだけで動くPoC
```

### 概要欄

```text
http_request と report_finding の2つのツールだけで動く、依存なしのペンテストエージェント PoC の全体像です。ペネトレーションテストの4ステップ(シナリオ設計・情報収集・攻撃・報告)のうち2〜4を自動化し、実際のレスポンスで成立を確認します。

▼ チャプター
0:00 全体像とペンテストの4ステップ
0:20 脆弱性スキャンとの違い・STEP1 シナリオ設計
0:37 STEP2 情報収集
0:51 STEP3 攻撃(証拠で確認)
1:05 STEP4 報告・定番ツールとの対応
1:23 OSS ペンテストツールの網羅
1:34 運用のくふうと、やらないこと

▼ 関連リンク
GitHub リポジトリ: https://github.com/w-index-m/ai-agent-attack-defense
PoC の機能一覧: https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/claude-agent-poc/CAPABILITIES.ja.md
スライド(pptx): https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/slides/claude-agent-poc-capabilities.pptx
関連資料(Gumroad): https://windexm.gumroad.com

ナレーション: Piper TTS(ja_JP-kokoro-medium)

※ 攻撃手法の説明は防御のためのものです。試すときは、自分の環境か、許可を得た環境だけで行ってください。

#AIセキュリティ #サイバーセキュリティ #AIエージェント
```

### タグ

```text
Claude, AIエージェント, ペネトレーションテスト, PoC, LLM, sqlmap, nuclei, OWASP ZAP, セキュリティ, ReAct, AI agent, pentest agent
```

### 固定コメント案

```text
攻撃は成立の証明(whoami 1回など)までで、権限昇格やバックドアはしません。試すときは必ず許可された環境(localhost や自分のラボ)で。
```

## English (translation: paste into YouTube Studio → Languages → Add language)

### Title

```text
The pentest agent Claude built from scratch | a two-tool, dependency-free PoC
```

### Description

```text
A dependency-free pentest agent PoC driven by just two tools (http_request and report_finding). It automates steps 2–4 of a pentest (recon, attack, report) and confirms every finding with a real response.

▼ Chapters
0:00 Overview and the four pentest steps
0:20 Scan vs. pentest, Step 1 scenario design
0:37 Step 2 recon
0:51 Step 3 attack (evidence-based)
1:05 Step 4 report, mapping to industry tools
1:23 OSS pentest tool coverage
1:34 Operations and boundaries

▼ Links
GitHub repo: https://github.com/w-index-m/ai-agent-attack-defense
PoC README: https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/claude-agent-poc/README.md
Slides (pptx): https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/slides/claude-agent-poc-capabilities_EN.pptx
Related guides (Gumroad): https://windexm.gumroad.com

Narration: Piper TTS (ja_JP-kokoro-medium)

※ This is for defenders. Only test systems you own or are explicitly authorized to test.

#cybersecurity #AIsecurity #blueteam
```
