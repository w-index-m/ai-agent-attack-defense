# YouTube 用の説明マークダウン / YouTube description files

このフォルダは、`docs/videos/` の動画を YouTube に上げるときに貼る文章(タイトル・概要欄・チャプター・タグ・固定コメント案)を、動画1本につき1ファイルでまとめたものです。
This folder holds one Markdown file per video in `docs/videos/`, with the text to paste into YouTube: title, description with chapters, tags, and a pinned-comment draft.

## 使い方 / How to use

1. YouTube Studio で mp4 をアップロードする。/ Upload the mp4 in YouTube Studio.
2. その動画の md を開き、メイン言語の「タイトル」「概要欄」「タグ」をコピーして貼る。/ Open the video's md and paste the main-language Title, Description and Tags.
3. もう一方の言語のブロックは、YouTube Studio の「言語を追加」(タイトルと概要欄の翻訳)に貼る。/ Paste the other-language block into Studio → Languages → Add language.
4. 公開後、「固定コメント案」を自分でコメントし、固定する。/ After publishing, post the pinned-comment draft and pin it.

チャプターは概要欄の `0:00` から始まる行で、YouTube が自動で区切りにします(3つ以上、各10秒以上が条件)。
Chapters come from the description lines starting at `0:00` (YouTube needs at least 3, each at least 10 s long).

## ファイル名のルール / File naming

`YYYY-MM-DD-<mp4 の名前>.md`。日付は、その mp4 がリポジトリに最初に入った日です。並べると作った順になります。
`YYYY-MM-DD-<mp4 name>.md`, dated by the day the mp4 first landed in the repo, so the list sorts in creation order.

日付の調べ方 / To find the date:

```bash
git log --diff-filter=A --follow --format=%ad --date=short -- docs/videos/<name>.mp4 | tail -1
```

## 動画の一覧(作った順) / Videos in creation order

| 日付 / Date | 動画 / Video | 長さ | 言語 | 声 / Voice | 収益化 / Monetize | md |
|---|---|---|---|---|---|---|
| 2026-12-14 | `r1-r7-explainer-narrated.mp4` | 2:23 | JA | VOICEVOX:冥鳴ひまり + BGM | 条件つき(BGM 確認) | [md](2026-12-14-r1-r7-explainer-narrated.md) |
| 2026-12-14 | `r1-r7-explainer.mp4` | 1:30 | — | 音なし / silent | — | 載せない(下の理由) |
| 2026-12-15 | `r1-r7-detection-summary-cyber.mp4` | 1:16 | JA | Open JTalk + BGM | — | 載せない(下の理由) |
| 2026-12-15 | `sqli-explainer-voicevox.mp4` | 1:00 | JA | VOICEVOX:四国めたん + BGM | 条件つき(BGM 確認) | [md](2026-12-15-sqli-explainer-voicevox.md) |
| 2026-12-22 | `r1-r7-detection-summary-cyber-en.mp4` | 0:51 | EN | Piper lessac + BGM | しない | [md](2026-12-22-r1-r7-detection-summary-cyber-en.md) |
| 2026-12-22 | `sqli-explainer-en.mp4` | 0:58 | EN | Piper lessac + BGM | しない | [md](2026-12-22-sqli-explainer-en.md) |
| 2026-12-23 | `ai-sandbox-live-fire-testing.mp4` | 2:21 | JA | VOICEVOX:四国めたん | 可 | [md](2026-12-23-ai-sandbox-live-fire-testing.md) |
| 2026-12-24 | `ai-sandbox-live-fire-testing-en.mp4` | 1:56 | EN | Piper lessac | しない | [md](2026-12-24-ai-sandbox-live-fire-testing-en.md) |
| 2026-12-28 | `claude-agent-poc-explainer.mp4` | 1:52 | JA | Piper ja_JP-kokoro | 保留(声の条件を確認) | [md](2026-12-28-claude-agent-poc-explainer.md) |
| 2026-12-28 | `claude-agent-poc-explainer-en.mp4` | 1:25 | EN | Piper lessac | しない | [md](2026-12-28-claude-agent-poc-explainer-en.md) |

サンドボックスの2本(日英)は、12/27 に作り直しています。ファイル名の日付は最初に入った日のままです。
Both sandbox videos were rebuilt on 12/27; the file names keep the date they first landed.

### 載せない2本 / The two left out

- `r1-r7-explainer.mp4`:`r1-r7-explainer-narrated.mp4` の音なし版で、中身が同じため。/ Silent copy of the narrated video.
- `r1-r7-detection-summary-cyber.mp4`:同じ R1〜R7 の話を、ナレーションつきの `r1-r7-explainer-narrated.mp4`(VOICEVOX)がよりくわしく扱っているため。Open JTalk の声は機械的で、使った声データのクレジットも記録に残っていない。英語版の `-cyber-en.mp4` は、R1〜R7 の英語動画がほかにないので載せる。/ The narrated VOICEVOX video covers the same R1–R7 in more depth; the English cyber version is kept because it is the only English R1–R7 video.

## 声と収益化の注意 / Voices and monetization

- **Piper `en_US-lessac-medium` は商用利用できない声です。** 学習に使われたデータの利用条件が非商用に限られているため、この声の動画(英語版すべて)は収益化しないでください。収益化するなら、商用可の声でナレーションを作り直してから。/ **The Piper `en_US-lessac-medium` voice is non-commercial** (its training data is licensed for non-commercial use only). Do not monetize videos that use it unless they are re-voiced with a commercially usable voice.
- **VOICEVOX(四国めたん・冥鳴ひまり)** は、概要欄に「VOICEVOX:キャラクター名」と書けば商用でも使えます。各 md の概要欄にクレジットを入れてあります。/ **VOICEVOX** voices are usable commercially with the credit "VOICEVOX:<character>" in the description; each md already includes it.
- **Piper `ja_JP-kokoro-medium`**(PoC の日本語版)は、利用条件をまだ確かめていません。収益化は確認してから。/ The license of the Piper `ja_JP-kokoro-medium` voice has not been checked yet; confirm it before monetizing.
- **BGM**:R1〜R7 と SQLi の動画の BGM は、どこから来た音源かがリポジトリに記録されていません。収益化する前に確かめてください。/ The BGM in the R1–R7 and SQLi videos has no recorded source; check it before monetizing.

## 新しい動画を足すとき / Adding a new video

1. mp4 を `docs/videos/` に入れる。/ Add the mp4 to `docs/videos/`.
2. 既存の md をコピーして `YYYY-MM-DD-<mp4 の名前>.md` にし、中身を書きかえる。チャプターはスライドが切り替わる時刻で、各10秒以上にする。/ Copy an existing md, rename it, and edit it. Chapters follow slide changes, each at least 10 s.
3. 上の一覧表に1行足す。/ Add a row to the table above.
