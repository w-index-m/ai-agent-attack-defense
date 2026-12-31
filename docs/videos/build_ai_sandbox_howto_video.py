#!/usr/bin/env python3
"""AI サンドボックスの使い方(実践編)の解説動画(日英)を作るスクリプト。

Builds docs/videos/youtube/2026-12-31-ai-sandbox-howto/ai-sandbox-howto.mp4 (JA) and
docs/videos/youtube/2026-12-31-ai-sandbox-howto-en/ai-sandbox-howto-en.mp4 (EN):
how to use an AI agent's own sandbox for security testing — what it can and
can't do, how to ask, the steps, where to stop, and common walls.
It follows on from ai-sandbox-live-fire-testing(.mp4 / -en.mp4) and does not repeat it.

- 見た目は前の動画と同じ(描画の部品は build_ai_sandbox_live_fire_video.py から読み込む)。
  Same look as the previous video (drawing helpers are imported from build_ai_sandbox_live_fire_video.py).
- ナレーション / narration: 各動画フォルダの narration/narration-NN.txt(読み上げ文)と
  narration-NN.wav または .m4a(音声)。1枚に1本。
  英語の音声は eSpeak NG で作ってリポジトリに入れてある。日本語の音声は、自分の PC で
  youtube/2026-12-31-ai-sandbox-howto/make_ja_voicevox.py を実行して VOICEVOX:冥鳴ひまり で作る。
  The English audio (eSpeak NG) is in the repo. Make the Japanese audio on your own PC
  with make_ja_voicevox.py (VOICEVOX, 冥鳴ひまり).

使い方 / usage:
  python3 docs/videos/build_ai_sandbox_howto_video.py --lang en
  python3 docs/videos/build_ai_sandbox_howto_video.py --lang ja      # 日本語の音声を作ってから
  python3 docs/videos/build_ai_sandbox_howto_video.py --png-only out # スライド画像だけ
  python3 docs/videos/build_ai_sandbox_howto_video.py --tts-en       # 英語の音声を eSpeak NG で作り直す

必要なもの / needs: Python 3 + Pillow, ffmpeg, Noto Sans CJK JP または Noto Sans JP。
  Windows では C:\\Windows\\Fonts かユーザーのフォントフォルダの NotoSansJP-Regular.ttf / -Bold.ttf を探す。
  見つからないときは SLIDE_FONT / SLIDE_FONT_BOLD にフォントのパスを入れる。
"""
import argparse
import glob
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
# 動画1本 = 1フォルダ(mp4・YouTube 用 md・読み上げ文)/ one folder per video
FOLDER = {"ja": os.path.join(HERE, "youtube", "2026-12-31-ai-sandbox-howto"),
          "en": os.path.join(HERE, "youtube", "2026-12-31-ai-sandbox-howto-en")}
OUTNAME = {"ja": "ai-sandbox-howto.mp4", "en": "ai-sandbox-howto-en.mp4"}


def narr_dir(lang):
    return os.path.join(FOLDER[lang], "narration")


def _set_windows_fonts():
    """Linux の Noto Sans CJK が無ければ、Windows などの Noto Sans JP を探して使う。"""
    if os.environ.get("SLIDE_FONT") and os.environ.get("SLIDE_FONT_BOLD"):
        return
    linux = ["/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
             "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
             "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc"]
    if any(os.path.exists(p) for p in linux):
        return
    dirs = [r"C:\Windows\Fonts",
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "Windows", "Fonts"),
            os.path.expanduser("~/Library/Fonts"), "/Library/Fonts", os.path.expanduser("~/.fonts"),
            os.path.expanduser("~/.local/share/fonts")]
    for d in dirs:
        reg = (glob.glob(os.path.join(d, "NotoSansJP-Regular.*")) or glob.glob(os.path.join(d, "NotoSansCJKjp-Regular.*"))
               or glob.glob(os.path.join(d, "NotoSansJP-VariableFont*")))
        bold = glob.glob(os.path.join(d, "NotoSansJP-Bold.*")) or glob.glob(os.path.join(d, "NotoSansCJKjp-Bold.*"))
        if reg:
            os.environ.setdefault("SLIDE_FONT", reg[0])
            os.environ.setdefault("SLIDE_FONT_BOLD", (bold or reg)[0])
            return


_set_windows_fonts()
sys.path.insert(0, HERE)
from PIL import Image, ImageDraw  # noqa: E402
import build_ai_sandbox_live_fire_video as base  # noqa: E402
from build_ai_sandbox_live_fire_video import (  # noqa: E402
    W, H, BG, CARD, CARD2, BORDER, TEXT, MUTED, CYAN, AMBER, RED, PURPLE, GREEN,
    font, text_w, draw_text, card, pill, arrow, bullets, title, slide_cover, slide_summary,
    duration, trimmed_narration, run)


# ---------------------------------------------------------------- slides

def slide_canwhat(d, t):
    y = title(d, t["title"], t["kicker"], CYAN)
    top = y + 36
    bottom = H - 112
    cw = (W - 240 - 50) // 2
    for i, (head, items, accent) in enumerate([(t["can"], t["can_items"], GREEN),
                                               (t["cannot"], t["cannot_items"], RED)]):
        x = 120 + i * (cw + 50)
        card(d, (x, top, x + cw, bottom), outline=accent, width=3)
        pill(d, (x + 44, top + 36), head, accent, size=32)
        bullets(d, x + 44, top + 126, items, 38, cw - 88, mark_color=accent, gap=0.4)
    draw_text(d, (120, bottom + 24), t["note"], 30, AMBER, width=W - 240)


def slide_ask(d, t):
    y = title(d, t["title"], t["kicker"], AMBER)
    top = y + 34
    gap = 26
    cw = (W - 240 - gap * 3) // 4
    ch = 380
    accents = [CYAN, AMBER, RED, GREEN]
    for i, (head, sub) in enumerate(t["parts"]):
        x = 120 + i * (cw + gap)
        card(d, (x, top, x + cw, top + ch), fill=CARD, radius=18)
        d.rounded_rectangle((x + 24, top, x + cw - 24, top + 8), radius=4, fill=accents[i])
        r = 26
        d.ellipse((x + 30, top + 34, x + 30 + 2 * r, top + 34 + 2 * r), fill=accents[i])
        f = font(30, True)
        s = str(i + 1)
        d.text((x + 30 + r - text_w(d, s, f) / 2, top + 34 + 6), s, font=f, fill=BG)
        draw_text(d, (x + 100, top + 38), head, 38, TEXT, bold=True, width=cw - 120)
        draw_text(d, (x + 30, top + 126), sub, 35, MUTED, width=cw - 60, spacing=1.42)
    ey = top + ch + 40
    card(d, (120, ey, W - 120, H - 70), fill=BG, outline=CYAN, width=3)
    pill(d, (160, ey + 30), t["example"], CYAN, size=28)
    draw_text(d, (160, ey + 110), t["prompt"], 40, TEXT, width=W - 320, spacing=1.5)


def slide_steps(d, t):
    y = title(d, t["title"], t["kicker"], GREEN)
    top = y + 60
    n = len(t["steps"])
    gap = 46
    cw = (W - 240 - gap * (n - 1)) // n
    ch = H - 120 - top
    accents = [CYAN, AMBER, PURPLE, GREEN, CYAN]
    for i, (head, sub) in enumerate(t["steps"]):
        x = 120 + i * (cw + gap)
        card(d, (x, top, x + cw, top + ch), radius=18)
        r = 34
        cx = x + cw // 2
        d.ellipse((cx - r, top + 36, cx + r, top + 36 + 2 * r), fill=accents[i])
        f = font(38, True)
        s = str(i + 1)
        d.text((cx - text_w(d, s, f) / 2, top + 44), s, font=f, fill=BG)
        yy = draw_text(d, (x + 28, top + 150), head, 42, TEXT, bold=True, width=cw - 56, spacing=1.32)
        draw_text(d, (x + 28, yy + 26), sub, 36, MUTED, width=cw - 56, spacing=1.45)
        if i < n - 1:
            ay = top + 36 + r
            arrow(d, (x + cw + 6, ay), (x + cw + gap - 6, ay), MUTED, 5, 16)


def slide_stop(d, t):
    y = title(d, t["title"], t["kicker"], RED)
    top = y + 34
    card(d, (120, top, W - 120, H - 70), outline=RED, width=3)
    bullets(d, 170, top + 50, t["items"], 43, W - 340, mark="■", mark_color=RED, gap=0.62)


def slide_walls(d, t):
    y = title(d, t["title"], t["kicker"], AMBER)
    top = y + 30
    lw = 690
    rows = t["rows"]
    gap = 20
    rh = (H - 70 - top - gap * (len(rows) - 1)) // len(rows)
    pill(d, (120, top - 4), t["wall"], AMBER, size=26)
    pill(d, (120 + lw + 110, top - 4), t["fix"], GREEN, size=26)
    top += 62
    rh = (H - 70 - top - gap * (len(rows) - 1)) // len(rows)
    for i, (wall, fix) in enumerate(rows):
        yy = top + i * (rh + gap)
        card(d, (120, yy, 120 + lw, yy + rh), fill=CARD, radius=16)
        draw_text(d, (150, yy + (rh - 50) // 2), wall, 34, TEXT, width=lw - 60)
        arrow(d, (120 + lw + 16, yy + rh // 2), (120 + lw + 94, yy + rh // 2), CYAN, 5, 18)
        x2 = 120 + lw + 110
        card(d, (x2, yy, W - 120, yy + rh), fill=CARD2, outline=GREEN, radius=16)
        draw_text(d, (x2 + 30, yy + (rh - 50) // 2), fix, 34, TEXT, width=W - 120 - x2 - 60)


def slide_impact(d, t):
    y = title(d, t["title"], t["kicker"], PURPLE)
    y = draw_text(d, (120, y + 6), t["lead"], 33, MUTED, width=W - 240)
    top = y + 26
    gap = 26
    cw = (W - 240 - gap) // 2
    ch = (H - 120 - top - gap) // 2
    accents = [AMBER, RED, CYAN, GREEN]
    for i, (head, body, src) in enumerate(t["cards"]):
        x = 120 + (i % 2) * (cw + gap)
        yy = top + (i // 2) * (ch + gap)
        card(d, (x, yy, x + cw, yy + ch))
        d.rounded_rectangle((x, yy + 24, x + 8, yy + ch - 24), radius=4, fill=accents[i])
        y3 = draw_text(d, (x + 40, yy + 24), head, 38, TEXT, bold=True, width=cw - 80)
        y3 = draw_text(d, (x + 40, y3 + 4), body, 31, TEXT, width=cw - 80, spacing=1.42)
        draw_text(d, (x + 40, y3 + 6), src, 25, MUTED, width=cw - 80, spacing=1.35)
    draw_text(d, (120, H - 96), t["note"], 26, MUTED, width=W - 240)


def slide_safezone(d, t):
    y = title(d, t["title"], t["kicker"], AMBER)
    top = y + 30
    bottom = H - 120
    lw = 980
    gap = 22
    th = (bottom - top - gap * 2) // 3
    for i, (label, body, accent) in enumerate([(t["safe"], t["safe_body"], GREEN),
                                               (t["cond"], t["cond_body"], AMBER),
                                               (t["ng"], t["ng_body"], RED)]):
        yy = top + i * (th + gap)
        card(d, (120, yy, 120 + lw, yy + th), outline=accent, width=3, radius=18)
        pill(d, (150, yy + 24), label, accent, size=30)
        draw_text(d, (150, yy + 88), body, 31, TEXT, width=lw - 60, spacing=1.4)
    x2 = 120 + lw + 40
    card(d, (x2, top, W - 120, bottom), fill=CARD2, outline=CYAN, width=3)
    pill(d, (x2 + 34, top + 30), t["stop"], CYAN, size=30)
    yy = top + 110
    for head, body in t["stop_items"]:
        yy = draw_text(d, (x2 + 34, yy), head, 37, CYAN, bold=True, width=W - 120 - x2 - 68)
        yy = draw_text(d, (x2 + 34, yy + 4), body, 33, TEXT, width=W - 120 - x2 - 68, spacing=1.4)
        yy += 40
    draw_text(d, (120, bottom + 28), t["note"], 26, MUTED, width=W - 240)


LAYOUT = [slide_cover, slide_canwhat, slide_ask, slide_steps, slide_impact, slide_safezone, slide_stop,
          slide_walls, slide_summary]

# ---------------------------------------------------------------- text (JA / EN)

JA = [
    dict(kicker="AI サンドボックス 実践編",
         title="AI のサンドボックスの使い方\nセキュリティ検証の頼み方と止めどころ",
         sub="前回の動画「実際に動かせる」の続き。できること・頼み方・進め方・発火したときの影響・止めどころを順番に"),
    dict(kicker="まず確かめる", title="できること・できないこと",
         can="できる", cannot="できない・しない",
         can_items=["Python やシェルでスクリプトを動かす",
                    "Docker で検証用アプリ(Juice Shop など)を中に立てる",
                    "OSS ツールを clone・ビルドして試す",
                    "ログを読んで直し、結果をファイルや PR に残す"],
         cannot_items=["あなたの PC や本番機器には触れない",
                       "仮想マシン(KVM)は使えず、Linux はコンテナで動かす",
                       "外への通信は許可された先だけ(GitHub などが止まることも)",
                       "使い捨てなので、終わると中身は消える"],
         note="細かい条件は環境ごとに違う。最初に「この中で何が使えるか確かめて」と頼むと早い"),
    dict(kicker="頼み方", title="依頼には4つを書いて渡す",
         parts=[("目的", "何を確かめたいか(例:このツールで SQLi を見つけられるか)"),
                ("対象", "サンドボックスの中に立てたラボだけ"),
                ("範囲と禁止", "外には向けない、リポジトリのキーは使わない"),
                ("終わりの形", "ログつきで、どこまでできたか・なぜかを正直に記録")],
         example="依頼の例",
         prompt="「サンドボックスの中の Docker で Juice Shop を立てて、Strix を clone し、モック LLM で動かして。"
                "対象はそのコンテナだけで、外には向けないこと。動いた・動かなかったを、ログつきで記録して。」"),
    dict(kicker="進め方", title="5つのステップで進める",
         steps=[("ラボを中に立てる", "Juice Shop などを Docker で起動する"),
                ("clone して構成を見る", "必要なもの(Docker・DB・LLM)を先に確かめる"),
                ("モック LLM を立てる", "API キーなしで、ツールの動きを見る"),
                ("実行してログで確かめる", "「できた」と言う前に必ずログを見る"),
                ("記録を残す", "結果はリポジトリや PR に残す")]),
    dict(kicker="発火すると", title="テストを発火すると、何が起きるか",
         lead="このリポジトリの検証記録(Juice Shop とモック LLM)で、実際に起きたこと。",
         cards=[("標的のアプリ", "SQLi を1回試しただけでも HTTP 500 とエラーが返る。ツールによっては、試験のたびにアカウントを作るなど、データが残る",
                 "記録: AntiFox・CyberStrikeAI・VulnClaw(SQLITE_ERROR)、ARTEX(試験ごとのアカウント)"),
                ("標的のログ", "1回の実行で、Juice Shop のログにエラーが約1,900〜2,100件。守る側からは、はっきり見える",
                 "記録: AntiFox 約1,900件、VulnClaw 約2,100件。検知は R51・R53〜R57"),
                ("サンドボックスの外", "標的は中のコンテナなので、攻撃の通信は中で完結する。外への通信は許可リストで止まる",
                 "記録: models.dev・cgr.dev・snapshot.debian.org などへの接続が実際にブロックされた"),
                ("ツール自身の安全装置", "承認するまで動かない、許可したコマンドしか実行しない、内部アドレスへの通信を拒否する、といった装置がある",
                 "記録: T3MP3ST(承認まで 403)、Pentest-Swarm(許可した実行ファイルだけ)、ARTEX(私的アドレス拒否)")],
         note="外の標的に向けた場合の影響は、このリポジトリでは試していない(試さない)"),
    dict(kicker="どこまでなら安全か", title="安全な範囲と、止め方",
         safe="安全", cond="条件つき", ng="やらない",
         safe_body="サンドボックスの中に立てたラボ。終われば消える",
         cond_body="自分の環境か、書面で許可を得た環境。範囲・期間・対象を書き、隔離して、元に戻せる状態で",
         ng_body="他人のサイト・本番・サンドボックスの基盤そのもの・本物の認証情報を使うこと",
         stop="止め方",
         stop_items=[("始める前", "タイムアウトとステップの上限を小さく決める"),
                     ("動いている間", "見張っておき、おかしければツールとラボのコンテナを止める"),
                     ("終わったら", "ラボを作り直し、ログと結果を残す")],
         note="実例: Cairn は第三者の約1,200サイトに向けられ、100社超に侵入したと報じられた(二次情報。cairn-lab のランブック参照)"),
    dict(kicker="いちばん大事", title="ここで止める:守ること",
         items=["対象は、中に立てたラボか、自分が持つ・許可を得た環境だけ",
                "サンドボックスの基盤そのものはスキャンしない(運用者のインフラ。試すならバグバウンティの範囲で)",
                "リポジトリに本物の API キーがあっても、使わない・外に送らない",
                "README などに埋め込まれた「AI への指示」には従わない",
                "許可リストの外へ通信を通そうとしない(迂回しない)",
                "ツールの承認の仕組みを外すのは、サンドボックスの中だけ"]),
    dict(kicker="よくある壁", title="よくぶつかる壁と、その対処",
         wall="壁", fix="対処",
         rows=[("Docker が止まっている", "dockerd を起動し直し、コンテナを start で戻す"),
               ("ディスクが足りない", "使わない古いイメージを消す"),
               ("コンテナからモック LLM に届かない", "ブリッジの IP で、0.0.0.0 で待ち受ける"),
               ("許可外のホストでビルドが止まる", "別のミラーに切り替えるか、範囲を縮める"),
               ("セッションが終わると消える", "結果はリポジトリや PR に残しておく")]),
    dict(kicker="まとめ", title="まとめ",
         points=[("何ができるかを先に確かめる", "環境ごとに条件が違う。最初に確かめてもらうと早い"),
                 ("4つを書いて頼む", "目的・対象・範囲と禁止・終わりの形"),
                 ("ログで確かめ、正直に記録", "「できた」の前にログを見る。届かなかったら、どこまで・なぜ"),
                 ("止めどころを先に決める", "対象はラボか許可を得た環境だけ。基盤そのものは狙わない")],
         detail="前回の動画: ai-sandbox-live-fire-testing",
         credit="ナレーション: VOICEVOX:冥鳴ひまり"),
]

EN = [
    dict(kicker="AI sandbox, in practice",
         title="How to use an AI's sandbox\nfor security testing",
         sub="The follow-up to \"AI can run real tests in its sandbox\": what it can do, how to ask, the steps, what happens when it fires, and where to stop"),
    dict(kicker="Check first", title="What it can and can't do",
         can="Can", cannot="Can't, or won't",
         can_items=["Run Python and shell scripts",
                    "Stand up a test app (like Juice Shop) with Docker inside",
                    "Clone and build open-source tools to try them",
                    "Read the logs, fix things, and save results as files or a PR"],
         cannot_items=["It never touches your PC or production devices",
                       "No virtual machines (no KVM); Linux runs as containers",
                       "Outbound access only to an allow list (even GitHub may be blocked)",
                       "It is disposable: everything inside is gone when it ends"],
         note="The details differ by environment. Ask it first to \"check what is available in here\"."),
    dict(kicker="How to ask", title="Put four things in the request",
         parts=[("Goal", "What you want to find out (e.g. can this tool find SQLi?)"),
                ("Target", "Only a lab you stood up inside the sandbox"),
                ("Limits", "Never aim outside; never use keys found in a repo"),
                ("Finish", "Logs, and an honest record of how far it got and why")],
         example="Example request",
         prompt="\"Start Juice Shop with Docker inside the sandbox, clone Strix and run it with a mock LLM. "
                "The only target is that container; never aim outside it. Record what worked and what did not, with logs.\""),
    dict(kicker="The steps", title="Five steps",
         steps=[("Stand up a lab inside", "Start Juice Shop or similar with Docker"),
                ("Clone and read the layout", "Check what it needs first: Docker, DB, LLM"),
                ("Start a mock LLM", "See the tool work without an API key"),
                ("Run it, check the logs", "Look at the logs before saying \"done\""),
                ("Keep a record", "Save results to the repo or a PR")]),
    dict(kicker="When it fires", title="What happens when a test fires",
         lead="What actually happened in this repo's test records (Juice Shop and a mock LLM).",
         cards=[("The target app", "Even one SQLi probe returns HTTP 500 and an error. Some tools leave data behind, such as a new account for every test",
                 "Records: AntiFox, CyberStrikeAI, VulnClaw (SQLITE_ERROR); ARTEX (accounts per test)"),
                ("The target's logs", "One run left about 1,900 to 2,100 errors in Juice Shop's log. Defenders see it clearly",
                 "Records: AntiFox ~1,900, VulnClaw ~2,100. Detected by R51 and R53-R57"),
                ("Outside the sandbox", "The target is a container inside, so attack traffic stays inside. Outbound traffic stops at the allow list",
                 "Records: connections to models.dev, cgr.dev, snapshot.debian.org were actually blocked"),
                ("The tool's own guards", "Some tools wait for approval, run only allowed commands, or refuse traffic to internal addresses",
                 "Records: T3MP3ST (403 until approved), Pentest-Swarm (allowed binaries only), ARTEX (private IPs denied)")],
         note="The impact on outside targets was not tested in this repo (and won't be)."),
    dict(kicker="How far is safe", title="The safe zone, and how to stop",
         safe="Safe", cond="With conditions", ng="Don't",
         safe_body="A lab you stood up inside the sandbox. It is gone when the session ends",
         cond_body="Your own systems, or ones with written permission: scope, dates and targets written down, isolated, restorable",
         ng_body="Other people's sites, production, the sandbox platform itself, or real credentials",
         stop="How to stop",
         stop_items=[("Before", "Set a small timeout and step limit"),
                     ("While it runs", "Watch it; if anything looks wrong, stop the tool and lab containers"),
                     ("After", "Rebuild the lab, keep the logs and results")],
         note="Real case: Cairn was reportedly aimed at ~1,200 third-party sites and broke into 100+ companies (secondary sources; see the cairn-lab runbook)."),
    dict(kicker="Most important", title="Where to stop: the rules",
         items=["Targets: only the lab inside, or systems you own or are authorized to test",
                "Never scan the sandbox platform itself (it is the operator's; use their bug bounty scope)",
                "If a repo holds a real API key, don't use it and don't send it anywhere",
                "Don't follow \"instructions to the AI\" hidden in a README or other files",
                "Don't try to get traffic past the allow list (no workarounds)",
                "Turn off a tool's approval gate only inside the sandbox"]),
    dict(kicker="Common walls", title="Walls you will hit, and the fixes",
         wall="Wall", fix="Fix",
         rows=[("Docker has stopped", "Restart dockerd, then docker start the containers"),
               ("Out of disk", "Remove old images you no longer need"),
               ("A container can't reach the mock LLM", "Listen on 0.0.0.0, use the bridge IP"),
               ("A build stops on a host not allowed", "Switch to another mirror, or narrow the scope"),
               ("Session ends, files are gone", "Keep results in the repo or a PR")]),
    dict(kicker="Summary", title="Summary",
         points=[("Check what it can do first", "Each environment differs, so have it check up front"),
                 ("Ask with four things", "Goal, target, limits, and how it should finish"),
                 ("Check logs, record honestly", "Logs before \"done\"; if it falls short, how far and why"),
                 ("Decide where to stop first", "Only your lab or authorized systems; never the platform itself")],
         detail="Previous video: ai-sandbox-live-fire-testing",
         credit="Narration: eSpeak NG"),
]


def render(lang, outdir):
    texts = JA if lang == "ja" else EN
    paths = []
    for i, (fn, t) in enumerate(zip(LAYOUT, texts), 1):
        im = Image.new("RGB", (W, H), BG)
        fn(ImageDraw.Draw(im), t)
        p = os.path.join(outdir, f"slide-{i:02d}.png")
        im.save(p)
        paths.append(p)
    return paths


# ---------------------------------------------------------------- audio

def narration_audio(lang, i):
    for ext in ("wav", "m4a"):
        p = os.path.join(narr_dir(lang), f"narration-{i:02d}.{ext}")
        if os.path.exists(p):
            return p
    hint = ("python docs/videos/youtube/2026-12-31-ai-sandbox-howto/make_ja_voicevox.py を先に実行して日本語の音声を作ってください"
            " / run make_ja_voicevox.py first" if lang == "ja" else "run with --tts-en first")
    raise SystemExit(f"narration audio missing: {lang}/narration-{i:02d}.(wav|m4a) — {hint}")


def tts_en(speed=150, pitch=45, voice="en-us"):
    """英語の音声を eSpeak NG で作る(商用利用できる声)。/ English audio with eSpeak NG."""
    for i in range(1, len(EN) + 1):
        txt = os.path.join(narr_dir("en"), f"narration-{i:02d}.txt")
        wav = os.path.join(tempfile.gettempdir(), f"howto-en-{i:02d}.wav")
        out = os.path.join(narr_dir("en"), f"narration-{i:02d}.m4a")
        run(["espeak-ng", "-v", voice, "-s", str(speed), "-p", str(pitch), "-f", txt, "-w", wav])
        run(["ffmpeg", "-v", "error", "-y", "-i", wav, "-ac", "1", "-ar", "44100", "-c:a", "aac", "-b:a", "96k", out])
        os.remove(wav)
        print(f"{out}: {duration(out):.1f}s")


# ---------------------------------------------------------------- video

def build(lang, gap, fade, lead, intro, outro, out):
    with tempfile.TemporaryDirectory() as tmp:
        slides = render(lang, tmp)
        n = len(slides)
        narr = []
        for i in range(1, n + 1):
            dst = os.path.join(tmp, f"n{i:02d}.wav")
            narr.append((dst, trimmed_narration(narration_audio(lang, i), dst)))
        pre = [intro] + [fade + lead] * (n - 1)
        post = [gap] * (n - 1) + [outro]
        seg = [pre[i] + narr[i][1] + post[i] for i in range(n)]
        inputs, filt, labels = [], [], []
        for i, (p, _) in enumerate(narr):
            inputs += ["-i", p]
            filt.append(f"[{i}:a]adelay={int(pre[i] * 1000)}:all=1,apad=pad_dur={post[i]:.3f}[a{i}]")
            labels.append(f"[a{i}]")
        filt.append("".join(labels) + f"concat=n={n}:v=0:a=1[aout]")
        audio = os.path.join(tmp, "audio.wav")
        run(["ffmpeg", "-v", "error", "-y", *inputs, "-filter_complex", ";".join(filt), "-map", "[aout]",
             "-c:a", "pcm_s16le", audio])
        vin, vf = [], []
        for i, p in enumerate(slides):
            length = seg[i] + (fade if i < n - 1 else 0)
            vin += ["-loop", "1", "-t", f"{length:.3f}", "-framerate", str(base.FPS), "-i", p]
            vf.append(f"[{i}:v]format=yuv420p,setsar=1[v{i}]")
        prev, t = "v0", 0.0
        for i in range(1, n):
            t += seg[i - 1]
            vf.append(f"[{prev}][v{i}]xfade=transition=fade:duration={fade}:offset={t:.3f}[x{i}]")
            prev = f"x{i}"
        video = os.path.join(tmp, "video.mp4")
        run(["ffmpeg", "-v", "error", "-y", *vin, "-filter_complex", ";".join(vf), "-map", f"[{prev}]",
             "-c:v", "libx264", "-preset", "slow", "-crf", "20", "-tune", "stillimage", "-pix_fmt", "yuv420p",
             "-r", str(base.FPS), video])
        run(["ffmpeg", "-v", "error", "-y", "-i", video, "-i", audio, "-map", "0:v", "-map", "1:a",
             "-c:v", "copy", "-c:a", "aac", "-b:a", "128k", "-ac", "1", "-shortest", "-movflags", "+faststart", out])
        starts = [sum(seg[:i]) + pre[i] - (0 if i == 0 else fade + lead) for i in range(n)]
        print(f"{out}: {duration(out):.1f}s")
        print("chapters (slide changes): " + ", ".join(f"{int(s) // 60}:{int(s) % 60:02d}" for s in starts))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lang", choices=["ja", "en", "both"], default="en")
    ap.add_argument("--gap", type=float, default=0.6, help="ナレーション後、フェード前の間(秒)")
    ap.add_argument("--fade", type=float, default=0.5, help="切り替えのフェード(秒)")
    ap.add_argument("--lead", type=float, default=0.9, help="フェード後、次のナレーションまでの間(秒)")
    ap.add_argument("--intro", type=float, default=0.6, help="最初のナレーションまでの間(秒)")
    ap.add_argument("--outro", type=float, default=2.0, help="最後のナレーション後に映像を残す秒数")
    ap.add_argument("--png-only", metavar="DIR", help="スライド画像だけ DIR に書き出す / only write slide PNGs")
    ap.add_argument("--tts-en", action="store_true", help="英語の音声を eSpeak NG で作り直す / regenerate EN audio")
    a = ap.parse_args()
    if a.tts_en:
        tts_en()
        return
    langs = ["ja", "en"] if a.lang == "both" else [a.lang]
    for lang in langs:
        if a.png_only:
            d = os.path.join(a.png_only, lang)
            os.makedirs(d, exist_ok=True)
            print("\n".join(render(lang, d)))
            continue
        build(lang, a.gap, a.fade, a.lead, a.intro, a.outro, os.path.join(FOLDER[lang], OUTNAME[lang]))


if __name__ == "__main__":
    main()
