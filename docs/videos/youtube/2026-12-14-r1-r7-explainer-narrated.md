# AIエージェント攻撃は「道具の動き」で捕まえる|R1〜R7 検知ルール解説

| 項目 / Item | 内容 / Value |
|---|---|
| 動画 / Video | [`r1-r7-explainer-narrated.mp4`](../r1-r7-explainer-narrated.mp4) |
| リポジトリに入った日 / Added | 2026-12-14 |
| 長さ / Length | 2:23 |
| 言語 / Language | 日本語 |
| 声 / Voice | VOICEVOX:冥鳴ひまり(BGMあり) |
| 収益化 / Monetize | 条件つき — 声は VOICEVOX のクレジットで可。BGM の出どころが記録に残っていないので、確かめてから / Conditional — the VOICEVOX voice is fine with credit, but the BGM's source is not recorded; check it first |

各ブロックの右上のコピーで、そのまま YouTube Studio に貼れます。/ Copy each block straight into YouTube Studio.

## 日本語(メイン)

### タイトル

```text
AIエージェント攻撃は「道具の動き」で捕まえる|R1〜R7 検知ルール解説
```

### 概要欄

```text
AI エージェントが何を考えたかではなく、道具(nmap・ffuf・sqlmap など)がどう動いたかをログで見る、7本の検知ルール R1〜R7 を図で解説します。

▼ チャプター
0:00 R1〜R7 検知ルール
0:11 判断(頭)と実行(手)は別もの
0:26 攻撃の3段階と7つの観測点
0:40 R3 管理画面パスの総当たり
0:52 R2 特権コンテナの起動
1:05 R7 攻撃ツールの連続起動
1:18 R5 cron・systemd の新規作成
1:29 R1 LLM API への外向き通信
1:45 R4 チャット API への外向き通信
1:58 R6 相関(連鎖を束ねる)
2:12 どれか1つが発火したら突き合わせる

▼ 関連リンク
GitHub リポジトリ: https://github.com/w-index-m/ai-agent-attack-defense
R1〜R7 ビジュアルガイド: https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/r1-r7-detection-rules-visual-guide.md
関連資料(Gumroad): https://windexm.gumroad.com

ナレーション音声: VOICEVOX:冥鳴ひまり

※ 攻撃手法の説明は防御のためのものです。試すときは、自分の環境か、許可を得た環境だけで行ってください。

#AIセキュリティ #サイバーセキュリティ #AIエージェント
```

### タグ

```text
AIエージェント, セキュリティ, 検知ルール, Sigma, SOC, ログ分析, ペネトレーションテスト, nmap, ffuf, サイバーセキュリティ, AI agent security, detection engineering, Sigma rules, threat detection, log analysis, pentest, blue team
```

### 固定コメント案

```text
ルールの条件(しきい値・見るログ)は概要欄の GitHub にあります。「うちの環境だとこのログが取れない」などあればコメントでどうぞ。
```

## English (translation: paste into YouTube Studio → Languages → Add language)

### Title

```text
Catch AI agent attacks by what their tools do | R1–R7 detection rules explained
```

### Description

```text
Seven detection rules (R1–R7) that catch autonomous AI agent attacks not by what the LLM "thinks" but by what its tools (nmap, ffuf, sqlmap…) leave in your logs.

▼ Chapters
0:00 R1–R7 detection rules
0:11 The head (LLM) and the hands (tools)
0:26 Three attack stages, seven observation points
0:40 R3 Admin-path brute forcing
0:52 R2 Privileged container launch
1:05 R7 Many attack tools in a row
1:18 R5 New cron / systemd entries
1:29 R1 Outbound traffic to LLM APIs
1:45 R4 Outbound traffic to chat APIs
1:58 R6 Correlation (tying the chain together)
2:12 When one fires, check the others

▼ Links
GitHub repo: https://github.com/w-index-m/ai-agent-attack-defense
R1–R7 visual guide: https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/r1-r7-detection-rules-visual-guide_EN.md
Related guides (Gumroad): https://windexm.gumroad.com

Narration voice: VOICEVOX:冥鳴ひまり (Meimei Himari)

※ This is for defenders. Only test systems you own or are explicitly authorized to test.

#cybersecurity #AIsecurity #blueteam
```
