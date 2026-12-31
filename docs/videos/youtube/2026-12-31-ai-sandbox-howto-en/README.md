# How to use an AI's sandbox for security testing | what it can do, how to ask, what happens when it fires, where to stop

| 項目 / Item | 内容 / Value |
|---|---|
| 動画 / Video | [`ai-sandbox-howto-en.mp4`](ai-sandbox-howto-en.mp4) |
| リポジトリに入った日 / Added | 2026-12-31 |
| 長さ / Length | 5:30 |
| 言語 / Language | English |
| 声 / Voice | eSpeak NG (en-us, synthetic) |
| 収益化 / Monetize | 可 — eSpeak NG の読み上げ音声には利用制限がない(ソフトは GPL-3) / Yes — eSpeak NG output has no usage restriction (the software is GPL-3) |
| 作り方 / Build | `python3 docs/videos/build_ai_sandbox_howto_video.py --lang en`(音声の作り直しは `--tts-en`) |

前の動画(サンドボックスで「実際に動かせる」話)の続きの実践編です。日本語版は [`../2026-12-31-ai-sandbox-howto/`](../2026-12-31-ai-sandbox-howto/)。
The practical follow-up to the previous sandbox video. Japanese version: [`../2026-12-31-ai-sandbox-howto/`](../2026-12-31-ai-sandbox-howto/).

各ブロックの右上のコピーで、そのまま YouTube Studio に貼れます。/ Copy each block straight into YouTube Studio.

## English (main)

### Title

```text
How to use an AI's sandbox for security testing | what it can do, how to ask, where to stop
```

### Description

```text
The practical follow-up to "Generative AI can run real security tests in its own sandbox". What an AI agent's cloud sandbox can and can't do, how to write the request, the five steps, what actually happens when a test fires (from this repo's own test records), the safe zone and how to stop a run, and the rules that keep it in scope.

▼ Chapters
0:00 Introduction
0:22 What it can and can't do
1:04 How to ask: four things in the request
1:35 Five steps
2:03 What happens when a test fires
2:56 The safe zone, and how to stop
3:52 Where to stop: the rules
4:31 Walls you will hit, and the fixes
5:02 Summary

▼ Links
GitHub repo: https://github.com/w-index-m/ai-agent-attack-defense
Previous video (slides): https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/slides/ai-sandbox-live-fire-testing_EN.pptx
Test method and notes (JA): https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/oss-pentest-agent-methodology-and-notes.ja.md
Related guides (Gumroad): https://windexm.gumroad.com

Narration: eSpeak NG (synthetic voice)

※ This is for defenders. Only test systems you own or are explicitly authorized to test. Never scan the sandbox platform itself.

#cybersecurity #AIsecurity #blueteam
```

### Tags

```text
AI sandbox, Claude Code, AI agents, AI pentest, security testing, Docker, Juice Shop, scope, authorized testing, blue team, LLM, 生成AI, AIエージェント, サンドボックス
```

### Pinned comment (draft)

```text
Every number in the "what happens when it fires" chapter comes from the test notes in the GitHub repo. What would you like an AI sandbox to test next?
```

## 日本語(翻訳:YouTube Studio の「言語を追加」に貼る)

### タイトル

```text
AI のサンドボックスの使い方|できること・頼み方・止めどころ(英語版)
```

### 概要欄

```text
「生成AIは自分のサンドボックスでセキュリティ検証を『発火』できる」の続きの実践編(英語版)です。できること・できないこと、依頼の書き方、5つのステップ、発火すると何が起きるか(このリポジトリの検証記録から)、安全な範囲と止め方、守ることを説明します。

▼ チャプター
0:00 はじめに
0:22 できること・できないこと
1:04 頼み方:依頼には4つを書く
1:35 5つのステップ
2:03 テストを発火すると、何が起きるか
2:56 安全な範囲と、止め方
3:52 ここで止める:守ること
4:31 よくぶつかる壁と、その対処
5:02 まとめ

▼ 関連リンク
GitHub リポジトリ: https://github.com/w-index-m/ai-agent-attack-defense
前回の動画のスライド(英語 pptx): https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/slides/ai-sandbox-live-fire-testing_EN.pptx
検証の方法と注意点: https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/oss-pentest-agent-methodology-and-notes.ja.md
関連資料(Gumroad): https://windexm.gumroad.com

ナレーション: eSpeak NG(合成音声)

※ 防御のための説明です。試すときは、自分の環境か、許可を得た環境だけで行ってください。サンドボックスの基盤そのものはスキャンしないでください。

#AIセキュリティ #サイバーセキュリティ #AIエージェント
```
