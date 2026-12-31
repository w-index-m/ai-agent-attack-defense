# YouTube に上げる動画 / Videos for YouTube

動画1本につき1フォルダです。フォルダには mp4 と、YouTube に貼る文章(タイトル・概要欄・チャプター・タグ・固定コメント案)を書いた `README.md` が一緒に入っています。GitHub でフォルダを開くと、その文章がそのまま表示されます。
One folder per video. Each folder holds the mp4 and a `README.md` with the text to paste into YouTube (title, description with chapters, tags, pinned-comment draft). Opening the folder on GitHub shows that text.

```text
docs/videos/youtube/
├── README.md                                   ← このファイル(一覧と使い方)/ this file
├── 2026-12-14-r1-r7-explainer-narrated/
│   ├── r1-r7-explainer-narrated.mp4            ← 上げる動画 / the video
│   └── README.md                               ← YouTube に貼る文章 / YouTube text
├── 2026-12-15-sqli-explainer-voicevox/
│   └── …
└── …
```

## フォルダ名のルール / Folder naming

`YYYY-MM-DD-<mp4 の名前>/`。日付は、その mp4 がリポジトリに最初に入った日です。並べると作った順になります。中の mp4 は `<mp4 の名前>.mp4`、文章は `README.md` です。
`YYYY-MM-DD-<mp4 name>/`, dated by the day the mp4 first landed in the repo, so folders sort in creation order. Inside: `<mp4 name>.mp4` and `README.md`.

動画の元になったスライドなど、その動画だけで使うものも同じフォルダに入れます(例: `2026-12-22-sqli-explainer-en/sqli-explainer-en.pptx`)。作り方のスクリプトとナレーション素材は `docs/videos/` 直下に置いたままで、スクリプトはこのフォルダに書き出します。
Files used only by that video (e.g. its source pptx) go in the same folder. Build scripts and narration sources stay in `docs/videos/` and write their output into these folders.

## 使い方 / How to use

1. フォルダの mp4 を YouTube Studio でアップロードする。/ Upload the folder's mp4 in YouTube Studio.
2. 同じフォルダの `README.md` から、メイン言語の「タイトル」「概要欄」「タグ」をコピーして貼る。/ Paste the main-language Title, Description and Tags from the folder's `README.md`.
3. もう一方の言語のブロックは、YouTube Studio の「言語を追加」(タイトルと概要欄の翻訳)に貼る。/ Paste the other-language block into Studio → Languages → Add language.
4. 公開後、「固定コメント案」を自分でコメントし、固定する。/ After publishing, post the pinned-comment draft and pin it.

チャプターは概要欄の `0:00` から始まる行で、YouTube が自動で区切りにします(3つ以上、各10秒以上が条件)。
Chapters come from the description lines starting at `0:00` (YouTube needs at least 3, each at least 10 s long).

## 動画の一覧(作った順) / Videos in creation order

| フォルダ / Folder | 長さ | 言語 | 声 / Voice | 収益化 / Monetize |
|---|---|---|---|---|
| [2026-12-14-r1-r7-explainer-narrated](2026-12-14-r1-r7-explainer-narrated/) | 2:23 | JA | VOICEVOX:冥鳴ひまり + BGM | 条件つき(BGM 確認) |
| [2026-12-15-sqli-explainer-voicevox](2026-12-15-sqli-explainer-voicevox/) | 1:00 | JA | VOICEVOX:四国めたん + BGM | 条件つき(BGM 確認) |
| [2026-12-22-r1-r7-detection-summary-cyber-en](2026-12-22-r1-r7-detection-summary-cyber-en/) | 0:51 | EN | Piper lessac + BGM | しない |
| [2026-12-22-sqli-explainer-en](2026-12-22-sqli-explainer-en/) | 0:58 | EN | Piper lessac + BGM | しない |
| [2026-12-23-ai-sandbox-live-fire-testing](2026-12-23-ai-sandbox-live-fire-testing/) | 2:21 | JA | VOICEVOX:四国めたん | 可 |
| [2026-12-24-ai-sandbox-live-fire-testing-en](2026-12-24-ai-sandbox-live-fire-testing-en/) | 1:56 | EN | Piper lessac | しない |
| [2026-12-28-claude-agent-poc-explainer](2026-12-28-claude-agent-poc-explainer/) | 1:52 | JA | Piper ja_JP-kokoro | 保留(声の条件を確認) |
| [2026-12-28-claude-agent-poc-explainer-en](2026-12-28-claude-agent-poc-explainer-en/) | 1:25 | EN | Piper lessac | しない |
| [2026-12-31-ai-sandbox-howto](2026-12-31-ai-sandbox-howto/) | 音声を作ってから | JA | VOICEVOX:冥鳴ひまり | 可(mp4 は自分の PC で作る) |
| [2026-12-31-ai-sandbox-howto-en](2026-12-31-ai-sandbox-howto-en/) | 5:30 | EN | eSpeak NG | 可 |

サンドボックスの2本(日英)は、12/27 に作り直しています。フォルダ名の日付は最初に入った日のままです。
Both sandbox videos were rebuilt on 12/27; the folder names keep the date they first landed.

### 載せない2本 / The two left out

この2本は `docs/videos/` 直下に残しています。/ These two stay in `docs/videos/`.

- `r1-r7-explainer.mp4`:`r1-r7-explainer-narrated.mp4` の音なし版で、中身が同じため。/ Silent copy of the narrated video.
- `r1-r7-detection-summary-cyber.mp4`:同じ R1〜R7 の話を、ナレーションつきの `r1-r7-explainer-narrated.mp4`(VOICEVOX)がよりくわしく扱っているため。Open JTalk の声は機械的で、使った声データのクレジットも記録に残っていない。英語版の `-cyber-en.mp4` は、R1〜R7 の英語動画がほかにないので載せる。/ The narrated VOICEVOX video covers the same R1–R7 in more depth; the English cyber version is kept because it is the only English R1–R7 video.

## 声と収益化の注意 / Voices and monetization

- **Piper `en_US-lessac-medium` は商用利用できない声です。** 学習に使われたデータの利用条件が非商用に限られているため、この声の動画(英語版すべて)は収益化しないでください。収益化するなら、商用可の声でナレーションを作り直してから。/ **The Piper `en_US-lessac-medium` voice is non-commercial** (its training data is licensed for non-commercial use only). Do not monetize videos that use it unless they are re-voiced with a commercially usable voice.
- **VOICEVOX(四国めたん・冥鳴ひまり)** は、概要欄に「VOICEVOX:キャラクター名」と書けば商用でも使えます。各 README の概要欄にクレジットを入れてあります。/ **VOICEVOX** voices are usable commercially with the credit "VOICEVOX:<character>" in the description; each README already includes it.
- **eSpeak NG**(サンドボックスの使い方の英語版)は、読み上げた音声に利用制限がありません(ソフト自体は GPL-3)。合成音声らしい声です。/ **eSpeak NG** output (English sandbox how-to) has no usage restriction (the software itself is GPL-3); it sounds clearly synthetic.
- **Piper `ja_JP-kokoro-medium`**(PoC の日本語版)は、利用条件をまだ確かめていません。収益化は確認してから。/ The license of the Piper `ja_JP-kokoro-medium` voice has not been checked yet; confirm it before monetizing.
- **BGM**:R1〜R7 と SQLi の動画の BGM は、どこから来た音源かがリポジトリに記録されていません。収益化する前に確かめてください。/ The BGM in the R1–R7 and SQLi videos has no recorded source; check it before monetizing.

## 新しい動画を足すとき / Adding a new video

1. `docs/videos/youtube/YYYY-MM-DD-<動画名>/` を作り、`<動画名>.mp4` を入れる。日付はリポジトリに入れる日。/ Create `docs/videos/youtube/YYYY-MM-DD-<video>/` and put `<video>.mp4` in it, dated the day it lands.
2. 既存フォルダの `README.md` をコピーして中身を書きかえる。チャプターはスライドが切り替わる時刻で、各10秒以上にする。/ Copy an existing folder's `README.md` and edit it. Chapters follow slide changes, each at least 10 s.
3. 作り方のスクリプトがあれば `docs/videos/` に置き、出力先をこのフォルダにする。/ Keep any build script in `docs/videos/` and point its output at this folder.
4. 上の一覧表に1行足す。/ Add a row to the table above.
