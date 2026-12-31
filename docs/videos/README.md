# docs/videos

公開用の動画は [youtube/](youtube/README.md) に、1本につき1フォルダ(`YYYY-MM-DD-<動画名>/`)で置いています。フォルダには mp4 と、YouTube に貼るタイトル・概要欄・チャプター・タグを書いた `README.md` が一緒に入っています。
Published videos live in [youtube/](youtube/README.md), one dated folder per video (`YYYY-MM-DD-<video>/`) holding the mp4 and a `README.md` with its YouTube title, description, chapters and tags.

このフォルダの直下に残っているのは、作り方のスクリプト(`build_*.py`)、ナレーション素材(`src/`)、YouTube に載せない2本(`r1-r7-explainer.mp4` 音なし版、`r1-r7-detection-summary-cyber.mp4`)です。
Left at this level: build scripts (`build_*.py`), narration sources (`src/`), and the two videos not published on YouTube.

## ai-sandbox-howto(.mp4 / -en.mp4)

置き場所 / location: `youtube/2026-12-31-ai-sandbox-howto/`(日本語)、`youtube/2026-12-31-ai-sandbox-howto-en/`(英語)。読み上げ文(`narration/`)もそれぞれのフォルダにある。
Each folder also holds its narration (`narration/`).

「AI のサンドボックスの使い方(実践編)」。前の ai-sandbox-live-fire-testing の続きで、できること・できないこと、頼み方、5つのステップ、発火すると何が起きるか、安全な範囲と止め方、守ること、よくある壁を9枚で説明する。
A practical how-to that follows ai-sandbox-live-fire-testing (9 slides).

- 作り方 / build: `python3 docs/videos/build_ai_sandbox_howto_video.py --lang en`(英語の音声を作り直すときは `--tts-en`)。見た目は前の動画と同じ(描画の部品を `build_ai_sandbox_live_fire_video.py` から読み込む)。
- 日本語版 / Japanese: VOICEVOX をクラウドの作業環境に入れられないため、自分の PC で `python docs/videos/youtube/2026-12-31-ai-sandbox-howto/make_ja_voicevox.py` を実行する(VOICEVOX を起動しておく)。冥鳴ひまりの音声を作り、続けて mp4 まで作る。
- 声 / voices: 日本語 VOICEVOX:冥鳴ひまり、英語 eSpeak NG(en-us、-s150 -p45)。どちらも収益化できる。
- 「発火すると何が起きるか」の数字は、`security-scan/oss-pentest-agent-*-investigation.ja.md` の検証記録から(AntiFox・VulnClaw のエラー件数、許可リストでのブロック、各ツールの安全装置)。Cairn の約1,200サイトの件は二次情報(`security-scan/cairn-lab/cairn-authorized-lab-runbook.md`)。

## ai-sandbox-live-fire-testing(.mp4 / -en.mp4)

置き場所 / location: `youtube/2026-12-23-ai-sandbox-live-fire-testing/`、`youtube/2026-12-24-ai-sandbox-live-fire-testing-en/`(スクリプトはここに書き出す / the script writes there)。

「生成AIは、自分のサンドボックス内で実際にセキュリティ検証を『発火』できる」の解説動画(日本語・英語、各7枚)。
Explainer video for "Generative AI can run real security tests inside its own sandbox" (Japanese and English, 7 slides each).

- 作り方 / build: `python3 docs/videos/build_ai_sandbox_live_fire_video.py`
  (Python 3 + Pillow, ffmpeg, Noto Sans CJK JP。Ubuntu なら `apt install fonts-noto-cjk`)
- スライドの間 / pauses between slides: `--gap`(フェード前、既定 0.6 秒)、`--fade`(0.5 秒)、`--lead`(フェード後、0.9 秒)。
  既定では、ナレーションとナレーションの間が約2秒あく。/ With the defaults, about 2 s of silence separates each slide's narration.
- 見た目 / look: `r1-r7-explainer-narrated.mp4` と同じ濃紺のカード型。スライドはスクリプトの中の文章から描く。
- ナレーション / narration: `src/ai-sandbox-live-fire-testing/{ja,en}/narration-NN.m4a`(1枚に1本)。
  3枚目(サンドボックスの説明)以外は、前の版の動画から切り出した音声をそのまま使っている。3枚目の読み上げ文は `narration-03.txt`。
  Slide 3 (the sandbox explainer) was newly narrated; the others reuse the audio of the previous version.
- 声 / voices: 日本語 VOICEVOX:四国めたん(ノーマル)、英語 Piper(en-us lessac medium)。

パワポ版は `docs/slides/ai-sandbox-live-fire-testing.pptx` / `_EN.pptx`(3枚目は `docs/slides/add_sandbox_slide.py` で追加)。
