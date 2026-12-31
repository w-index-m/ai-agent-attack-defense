# AI のサンドボックスの使い方|セキュリティ検証の頼み方・発火したときの影響・止めどころ

| 項目 / Item | 内容 / Value |
|---|---|
| 動画 / Video | `ai-sandbox-howto.mp4`(**まだ無い。下の「動画の作り方」で自分の PC で作る**) |
| リポジトリに入った日 / Added | 2026-12-31(読み上げ文とスクリプト。mp4 は作ってから追加) |
| 長さ / Length | 音声を作ってから決まる(作ったときにスクリプトが表示する) |
| 言語 / Language | 日本語 |
| 声 / Voice | VOICEVOX:冥鳴ひまり |
| 収益化 / Monetize | 可 — 概要欄に VOICEVOX のクレジットを書く / Yes — with the VOICEVOX credit in the description |

前の動画([2026-12-23 サンドボックスの実弾テスト](../2026-12-23-ai-sandbox-live-fire-testing/))の続きの実践編です。英語版は [`../2026-12-31-ai-sandbox-howto-en/`](../2026-12-31-ai-sandbox-howto-en/)。

## 動画の作り方(自分の PC で)

クラウドの作業環境には VOICEVOX を入れられないため、日本語の音声と mp4 は自分の PC で作ります。

1. 必要なもの: VOICEVOX、Python 3、`pip install pillow`、ffmpeg(PATH に通す)、Noto Sans JP(Google Fonts の `static/NotoSansJP-Regular.ttf` と `-Bold.ttf` をインストール)。
2. VOICEVOX を起動しておく。
3. リポジトリの一番上のフォルダで実行する:

   ```bash
   python docs/videos/youtube/2026-12-31-ai-sandbox-howto/make_ja_voicevox.py
   ```

   `narration/narration-01.wav` 〜 `09.wav` ができ、続けてこのフォルダに `ai-sandbox-howto.mp4` ができます。最後に表示される「chapters」の時刻を、下の概要欄のチャプターに書き写してください。
4. 読み上げ文を直したいときは `narration/narration-NN.txt`(1枚に1ファイル)を書きかえて、もう一度実行します。速さは `--speed 1.1` などで変えられます。

各ブロックの右上のコピーで、そのまま YouTube Studio に貼れます。

## 日本語(メイン)

### タイトル

```text
AI のサンドボックスの使い方|セキュリティ検証の頼み方・発火したときの影響・止めどころ
```

### 概要欄

チャプターの時刻(`?:??`)は、動画を作ったときに表示される時刻に置きかえてください。

```text
「生成AIは自分のサンドボックスでセキュリティ検証を『発火』できる」の続きの実践編です。AI エージェントのクラウドのサンドボックスで、何ができて何ができないか、依頼の書き方、5つのステップ、テストを発火すると実際に何が起きるか(このリポジトリの検証記録から)、安全な範囲と止め方、守ることを説明します。

▼ チャプター
0:00 はじめに
?:?? できること・できないこと
?:?? 頼み方:依頼には4つを書く
?:?? 5つのステップ
?:?? テストを発火すると、何が起きるか
?:?? 安全な範囲と、止め方
?:?? ここで止める:守ること
?:?? よくぶつかる壁と、その対処
?:?? まとめ

▼ 関連リンク
GitHub リポジトリ: https://github.com/w-index-m/ai-agent-attack-defense
前回の動画のスライド(pptx): https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/slides/ai-sandbox-live-fire-testing.pptx
検証の方法と注意点: https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/oss-pentest-agent-methodology-and-notes.ja.md
関連資料(Gumroad): https://windexm.gumroad.com

ナレーション音声: VOICEVOX:冥鳴ひまり

※ 防御のための説明です。試すときは、自分の環境か、許可を得た環境だけで行ってください。サンドボックスの基盤そのものはスキャンしないでください。

#AIセキュリティ #サイバーセキュリティ #AIエージェント
```

### タグ

```text
生成AI, Claude Code, AIエージェント, サンドボックス, セキュリティ検証, ペネトレーションテスト, Docker, Juice Shop, スコープ, 許可を得た検証, サイバーセキュリティ, AI sandbox, AI agents, AI pentest, security testing
```

### 固定コメント案

```text
「発火すると何が起きるか」の数字は、すべて概要欄の GitHub にある検証記録からです。AI のサンドボックスで次に試してほしいことがあれば、コメントで教えてください。
```

## English (translation: paste into YouTube Studio → Languages → Add language)

### Title

```text
How to use an AI's sandbox for security testing | what it can do, how to ask, where to stop
```

### Description

```text
The practical follow-up to "Generative AI can run real security tests in its own sandbox": what an AI agent's cloud sandbox can and can't do, how to write the request, the five steps, what actually happens when a test fires (from this repo's own test records), the safe zone and how to stop a run, and the rules that keep it in scope.

▼ Chapters
0:00 Introduction
?:?? What it can and can't do
?:?? How to ask: four things in the request
?:?? Five steps
?:?? What happens when a test fires
?:?? The safe zone, and how to stop
?:?? Where to stop: the rules
?:?? Walls you will hit, and the fixes
?:?? Summary

▼ Links
GitHub repo: https://github.com/w-index-m/ai-agent-attack-defense
Related guides (Gumroad): https://windexm.gumroad.com

Narration voice: VOICEVOX:冥鳴ひまり (Meimei Himari)

※ This is for defenders. Only test systems you own or are explicitly authorized to test.

#cybersecurity #AIsecurity #blueteam
```
