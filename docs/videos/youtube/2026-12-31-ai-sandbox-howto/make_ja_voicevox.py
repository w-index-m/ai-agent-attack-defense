#!/usr/bin/env python3
"""日本語版「AI サンドボックスの使い方」の音声を VOICEVOX:冥鳴ひまり で作り、動画まで仕上げるスクリプト。

自分の PC で実行します(クラウドの作業環境には VOICEVOX を入れられないため)。

手順:
  1. VOICEVOX(エディタ)を起動しておく。エディタを起動すると、音声合成エンジンが
     http://127.0.0.1:50021 で動きます(エンジンだけを起動してもよい)。
  2. リポジトリの一番上のフォルダで、次を実行する:
       python docs/videos/youtube/2026-12-31-ai-sandbox-howto/make_ja_voicevox.py
     → 同じフォルダの narration/narration-01.wav 〜 09.wav ができ、
       続けて同じフォルダに ai-sandbox-howto.mp4 が作られます。

オプション:
  --speed 1.1    話す速さ(既定 1.0)
  --no-build     音声だけ作り、動画は作らない
  --host URL     エンジンの場所(既定 http://127.0.0.1:50021)
  --speaker NAME / --style NAME   声を変える(既定 冥鳴ひまり / ノーマル)

動画を作るには、ほかに Python の Pillow(pip install pillow)、ffmpeg(PATH に通す)、
Noto Sans JP(Google Fonts の static/NotoSansJP-Regular.ttf と -Bold.ttf をインストール)が要ります。

クレジット: 動画の概要欄に「VOICEVOX:冥鳴ひまり」と書く(YouTube 用 md に入れてあります)。
Python 標準ライブラリだけで動きます。
"""
import argparse
import glob
import json
import os
import subprocess
import sys
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
JA = os.path.join(HERE, "narration")
BUILD = os.path.join(HERE, "..", "..", "build_ai_sandbox_howto_video.py")


def call(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def speaker_id(host, name, style):
    try:
        speakers = json.loads(call(f"{host}/speakers"))
    except OSError as e:
        raise SystemExit(f"VOICEVOX のエンジンにつながりません({host})。VOICEVOX を起動してから実行してください。\n{e}")
    for sp in speakers:
        if sp.get("name") == name:
            for st in sp.get("styles", []):
                if st.get("name") == style:
                    return st["id"]
    raise SystemExit(f"声が見つかりません: {name}({style})。VOICEVOX でその声が使えるか確かめてください。")


def synth(host, sid, text, speed, out):
    q = urllib.parse.urlencode({"text": text, "speaker": sid})
    query = json.loads(call(f"{host}/audio_query?{q}", data=b""))
    query["speedScale"] = speed
    query["prePhonemeLength"] = 0.1
    query["postPhonemeLength"] = 0.1
    wav = call(f"{host}/synthesis?speaker={sid}", data=json.dumps(query).encode("utf-8"),
               headers={"Content-Type": "application/json"})
    with open(out, "wb") as f:
        f.write(wav)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="http://127.0.0.1:50021")
    ap.add_argument("--speaker", default="冥鳴ひまり")
    ap.add_argument("--style", default="ノーマル")
    ap.add_argument("--speed", type=float, default=1.0)
    ap.add_argument("--no-build", action="store_true")
    a = ap.parse_args()
    sid = speaker_id(a.host.rstrip("/"), a.speaker, a.style)
    texts = sorted(glob.glob(os.path.join(JA, "narration-*.txt")))
    if not texts:
        raise SystemExit(f"読み上げ文がありません: {JA}")
    for t in texts:
        with open(t, encoding="utf-8") as f:
            text = f.read().strip()
        out = t[:-4] + ".wav"
        synth(a.host.rstrip("/"), sid, text, a.speed, out)
        print("作成:", os.path.relpath(out))
    if a.no_build:
        return
    subprocess.run([sys.executable, os.path.abspath(BUILD), "--lang", "ja"], check=True)


if __name__ == "__main__":
    main()
