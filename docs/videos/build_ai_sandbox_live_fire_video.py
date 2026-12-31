#!/usr/bin/env python3
"""ai-sandbox-live-fire-testing の解説動画(日英)を作り直すスクリプト。

Rebuilds docs/videos/youtube/2026-12-23-ai-sandbox-live-fire-testing/ai-sandbox-live-fire-testing.mp4 (JA) and
docs/videos/youtube/2026-12-24-ai-sandbox-live-fire-testing-en/ai-sandbox-live-fire-testing-en.mp4 (EN).

- スライドの見た目は r1-r7-explainer-narrated.mp4 にそろえる(濃紺の地、角丸のカード、Noto Sans CJK JP)。
  The slides follow the look of r1-r7-explainer-narrated.mp4 (dark navy, rounded cards, Noto Sans CJK JP).
- ナレーションは src/ai-sandbox-live-fire-testing/{ja,en}/narration-NN.m4a(スライド1枚につき1本)。
  1〜2, 4〜7枚目は前の版の動画から切り出した音声(声はそのまま)。3枚目(サンドボックスの説明)は新しく読み上げたもの。
  One narration file per slide. Slides 1-2 and 4-7 reuse the audio cut from the previous video;
  slide 3 (the sandbox explainer) was newly synthesized.
- スライドの切り替わりには間を入れる。切り替え前の間(--gap)、切り替えのフェード(--fade)、
  フェード後に次のナレーションが始まるまでの間(--lead)で調整する。
  Each transition gets a pause: --gap (silence before the fade), --fade, and --lead (silence after the fade).

使い方 / usage:
  python3 docs/videos/build_ai_sandbox_live_fire_video.py            # 日英とも / both
  python3 docs/videos/build_ai_sandbox_live_fire_video.py --lang ja --gap 0.8
  python3 docs/videos/build_ai_sandbox_live_fire_video.py --png-only # スライド画像だけ / slide PNGs only

必要なもの / needs: Python 3 + Pillow, ffmpeg, Noto Sans CJK JP (Ubuntu: apt install fonts-noto-cjk).
"""
import argparse
import os
import subprocess
import tempfile

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src", "ai-sandbox-live-fire-testing")
W, H = 1920, 1080
FPS = 24

# r1-r7-explainer-narrated.mp4 から取った色 / colors sampled from the r1-r7 explainer
BG = (10, 18, 32)
CARD = (18, 29, 52)
CARD2 = (22, 36, 64)
BORDER = (40, 54, 84)
TEXT = (235, 239, 245)
MUTED = (150, 163, 186)
CYAN = (79, 206, 232)
AMBER = (243, 179, 67)
RED = (255, 107, 107)
PURPLE = (184, 164, 240)
GREEN = (95, 211, 154)

FONT_DIRS = ["/usr/share/fonts/opentype/noto", "/usr/share/fonts/noto-cjk", "/usr/share/fonts/truetype/noto"]


def _find_font(bold):
    name = "NotoSansCJK-Bold.ttc" if bold else "NotoSansCJK-Regular.ttc"
    env = os.environ.get("SLIDE_FONT_BOLD" if bold else "SLIDE_FONT")
    if env:
        return env
    for d in FONT_DIRS:
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    raise SystemExit(f"font not found: {name} (apt install fonts-noto-cjk, or set SLIDE_FONT / SLIDE_FONT_BOLD)")


_FONTS = {}


def font(size, bold=False):
    key = (size, bold)
    if key not in _FONTS:
        _FONTS[key] = ImageFont.truetype(_find_font(bold), size, index=0)  # index 0 = JP
    return _FONTS[key]


# ---------------------------------------------------------------- drawing helpers

def text_w(d, s, f):
    return d.textlength(s, font=f)


def _tokens(para):
    """折り返せる単位に分ける。英数字の語はまとめ、日本語は1文字ずつ。"""
    import re
    toks = re.findall(r"[A-Za-z0-9_./:*+\-~%'\"#&]+|\s+|.", para)
    out = []
    for t in toks:
        # 閉じ括弧・句読点は前に、開き括弧は後ろにくっつける(行頭・行末の禁則)
        if out and (t[0] in CLOSE or out[-1][-1] in OPEN):
            out[-1] += t
        else:
            out.append(t)
    return out


CLOSE = "、。」』）)・,.!?:;"
OPEN = "「『（("


def wrap(d, s, f, width):
    """英語は単語、日本語は文字の単位で折り返す。'\n' は強制改行。"""
    out = []
    for para in s.split("\n"):
        line = ""
        for t in _tokens(para):
            cand = line + t
            if text_w(d, cand.rstrip(), f) <= width or not line.strip():
                line = cand
            else:
                out.append(line.rstrip())
                line = t.lstrip()
        out.append(line.rstrip())
    return out


def draw_text(d, xy, s, size, color=TEXT, bold=False, width=None, spacing=1.45, segments=None):
    """文字を書いて、書き終わった y を返す。segments=[(text,color),...] は1行の色分け。"""
    f = font(size, bold)
    x, y = xy
    if segments:
        for t, c in segments:
            d.text((x, y), t, font=f, fill=c)
            x += text_w(d, t, f)
        return y + int(size * spacing)
    lines = wrap(d, s, f, width) if width else s.split("\n")
    for ln in lines:
        d.text((x, y), ln, font=f, fill=color)
        y += int(size * spacing)
    return y


def card(d, box, fill=CARD, outline=BORDER, radius=22, width=2):
    d.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def pill(d, xy, s, bg, fg=(10, 18, 32), size=30):
    f = font(size, True)
    x, y = xy
    w = text_w(d, s, f) + size * 1.1
    h = size * 1.6
    d.rounded_rectangle((x, y, x + w, y + h), radius=h / 2, fill=bg)
    d.text((x + size * 0.55, y + size * 0.22), s, font=f, fill=fg)
    return x + w


def arrow(d, a, b, color=MUTED, width=5, head=20):
    import math
    d.line([a, b], fill=color, width=width)
    ang = math.atan2(b[1] - a[1], b[0] - a[0])
    p1 = (b[0] - head * math.cos(ang - 0.45), b[1] - head * math.sin(ang - 0.45))
    p2 = (b[0] - head * math.cos(ang + 0.45), b[1] - head * math.sin(ang + 0.45))
    d.polygon([b, p1, p2], fill=color)


def bullets(d, x, y, items, size, width, color=TEXT, mark="・", mark_color=CYAN, gap=0.5):
    f = font(size)
    mw = text_w(d, mark, f) + (0 if mark == "・" else size * 0.3)
    for it in items:
        d.text((x, y), mark, font=f, fill=mark_color)
        y = draw_text(d, (x + mw, y), it, size, color, width=width - mw)
        y += int(size * gap)
    return y


def numbered(d, x, y, items, size, width, accent):
    for i, it in enumerate(items, 1):
        r = size * 0.62
        cx, cy = x + r, y + size * 0.72
        d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=accent)
        f = font(int(size * 0.7), True)
        t = str(i)
        d.text((cx - text_w(d, t, f) / 2, cy - size * 0.45), t, font=f, fill=BG)
        y = draw_text(d, (x + r * 2 + size * 0.45, y), it, size, TEXT, width=width - r * 2 - size * 0.45)
        y += int(size * 0.42)
    return y


def title(d, s, kicker=None, kicker_color=AMBER):
    y = 92
    if kicker:
        pill(d, (120, y), kicker, kicker_color, size=28)
        y += 72
    return draw_text(d, (120, y), s, 66, TEXT, bold=True, width=W - 240, spacing=1.3)


# ---------------------------------------------------------------- slides

def slide_cover(d, t):
    draw_text(d, (120, 250), t["kicker"], 34, MUTED)
    y = draw_text(d, (120, 320), t["title"], 84, TEXT, bold=True, width=W - 200, spacing=1.3)
    y = draw_text(d, (120, y + 40), t["sub"], 42, TEXT, width=W - 300, spacing=1.5)
    # r1-r7 の表紙と同じ、色が移る短い線 / the same short gradient bar as the r1-r7 cover
    x0, y0 = 120, y + 50
    stops = [AMBER, RED, CYAN, PURPLE]
    n = 270
    for i in range(n):
        p = i / (n - 1) * (len(stops) - 1)
        k = min(int(p), len(stops) - 2)
        f = p - k
        c = tuple(int(stops[k][j] * (1 - f) + stops[k + 1][j] * f) for j in range(3))
        d.line([(x0 + i, y0), (x0 + i, y0 + 7)], fill=c)


def slide_intro(d, t):
    y = title(d, t["title"], t["kicker"])
    y = draw_text(d, (120, y + 10), t["lead"], 36, MUTED, width=W - 240)
    top = y + 40
    cw = (W - 240 - 60) // 2
    for i, (head, items, accent) in enumerate([(t["before"], t["before_items"], MUTED),
                                               (t["now"], t["now_items"], CYAN)]):
        x = 120 + i * (cw + 60)
        card(d, (x, top, x + cw, H - 90), fill=CARD, outline=accent if i else BORDER)
        pill(d, (x + 44, top + 40), head, accent, size=32)
        bullets(d, x + 44, top + 130, items, 38, cw - 88, mark_color=accent)
    arrow(d, (120 + cw + 8, (top + H - 90) // 2), (120 + cw + 54, (top + H - 90) // 2), CYAN, 6, 22)


def slide_sandbox(d, t):
    y = title(d, t["title"], t["kicker"], CYAN)
    y = draw_text(d, (120, y + 10), t["lead"], 36, MUTED, width=W - 240)
    top = y + 40
    bottom = H - 130
    # 左: 頭(LLM) / left: the brain (LLM)
    lx0, lx1 = 120, 560
    card(d, (lx0, top, lx1, top + 230))
    yy = draw_text(d, (lx0 + 36, top + 30), t["brain"], 40, TEXT, bold=True, width=lx1 - lx0 - 72)
    draw_text(d, (lx0 + 36, yy + 6), t["brain_sub"], 32, MUTED, width=lx1 - lx0 - 72)
    # 左下: あなたの PC は触らない / bottom-left: your PC is not touched
    py0 = top + 290
    card(d, (lx0, py0, lx1, bottom), fill=BG, outline=RED, width=3)
    yy = draw_text(d, (lx0 + 36, py0 + 30), t["pc"], 34, TEXT, bold=True, width=lx1 - lx0 - 72)
    draw_text(d, (lx0 + 36, yy + 6), t["pc_sub"], 32, RED, width=lx1 - lx0 - 72)
    # 右: サンドボックス / right: the sandbox
    sx0, sx1 = 660, W - 120
    card(d, (sx0, top, sx1, bottom), fill=CARD, outline=CYAN, width=3, radius=26)
    pill(d, (sx0 + 40, top + 34), t["box"], CYAN, size=32)
    arrow(d, (lx1 + 10, top + 115), (sx0 - 10, top + 115), CYAN, 6, 24)
    gx, gy = sx0 + 40, top + 130
    gw = (sx1 - sx0 - 80 - 30) // 2
    gh = (bottom - gy - 40 - 30) // 2
    accents = [AMBER, CYAN, GREEN, PURPLE]
    for i, (head, sub) in enumerate(t["chips"]):
        cx = gx + (i % 2) * (gw + 30)
        cy = gy + (i // 2) * (gh + 30)
        card(d, (cx, cy, cx + gw, cy + gh), fill=CARD2, outline=BORDER, radius=18)
        d.rounded_rectangle((cx, cy + 22, cx + 8, cy + gh - 22), radius=4, fill=accents[i])
        yy = draw_text(d, (cx + 36, cy + 26), head, 38, TEXT, bold=True, width=gw - 64)
        draw_text(d, (cx + 36, yy + 4), sub, 31, MUTED, width=gw - 64, spacing=1.4)
    draw_text(d, (120, bottom + 30), t["note"], 30, MUTED, width=W - 240)


def slide_tools(d, t):
    y = title(d, t["title"], t["kicker"])
    y = draw_text(d, (120, y + 10), t["lead"], 34, MUTED, width=W - 240)
    top = y + 34
    cols, gap = 3, 28
    cw = (W - 240 - gap * (cols - 1)) // cols
    ch = (H - 60 - top - gap * 2) // 3
    for i, (name, kind, result, ok) in enumerate(t["tools"]):
        x = 120 + (i % cols) * (cw + gap)
        yy = top + (i // cols) * (ch + gap)
        card(d, (x, yy, x + cw, yy + ch), radius=18)
        color = {"ok": GREEN, "part": AMBER}[ok]
        d.ellipse((x + 30, yy + 36, x + 52, yy + 58), fill=color)
        draw_text(d, (x + 66, yy + 20), name, 36, TEXT, bold=True)
        y2 = draw_text(d, (x + 30, yy + 76), kind, 28, CYAN, width=cw - 60, spacing=1.3)
        draw_text(d, (x + 30, y2 + 6), result, 29, TEXT, width=cw - 60, spacing=1.32)
    draw_text(d, (W - 120 - 620, 108), "", 26, MUTED, segments=[("● ", GREEN), (t["legend_ok"] + "    ", MUTED),
                                                               ("● ", AMBER), (t["legend_part"], MUTED)])


def slide_repair(d, t):
    y = title(d, t["title"], t["kicker"])
    y = draw_text(d, (120, y + 10), t["lead"], 36, MUTED, width=W - 240)
    top = y + 36
    cw = (W - 240 - 50) // 2
    for i, (head, items, accent, tail) in enumerate([(t["a"], t["a_items"], AMBER, None),
                                                     (t["b"], t["b_items"], GREEN, t["b_tail"])]):
        x = 120 + i * (cw + 50)
        card(d, (x, top, x + cw, H - 70))
        pill(d, (x + 40, top + 34), head, accent, size=32)
        yy = numbered(d, x + 40, top + 120, items, 33, cw - 80, accent)
        if tail:
            draw_text(d, (x + 40, yy + 14), tail, 33, accent, bold=True, width=cw - 80)


def slide_shift(d, t):
    y = title(d, t["title"], t["kicker"])
    top = y + 30
    bw = 700
    card(d, (120, top, 120 + bw, top + 250), fill=BG, outline=BORDER)
    draw_text(d, (160, top + 34), t["old"], 40, MUTED, bold=True, width=bw - 80)
    draw_text(d, (160, top + 104), t["old_sub"], 32, MUTED, width=bw - 80)
    x2 = W - 120 - bw
    card(d, (x2, top, W - 120, top + 250), outline=CYAN, width=3)
    draw_text(d, (x2 + 40, top + 34), t["new"], 40, CYAN, bold=True, width=bw - 80)
    draw_text(d, (x2 + 40, top + 104), t["new_sub"], 32, TEXT, width=bw - 80)
    arrow(d, (120 + bw + 30, top + 125), (x2 - 30, top + 125), CYAN, 7, 28)
    y2 = top + 300
    card(d, (120, y2, W - 120, H - 70))
    draw_text(d, (160, y2 + 34), t["principle"], 38, AMBER, bold=True)
    bullets(d, 160, y2 + 110, t["principle_items"], 40, W - 320, mark_color=AMBER, gap=0.6)


def slide_summary(d, t):
    y = title(d, t["title"], t["kicker"], GREEN)
    top = y + 30
    gap = 28
    cw = (W - 240 - gap) // 2
    ch = (H - 170 - top - gap) // 2
    accents = [CYAN, AMBER, GREEN, PURPLE]
    for i, (head, body) in enumerate(t["points"]):
        x = 120 + (i % 2) * (cw + gap)
        yy = top + (i // 2) * (ch + gap)
        card(d, (x, yy, x + cw, yy + ch))
        d.rounded_rectangle((x, yy + 26, x + 8, yy + ch - 26), radius=4, fill=accents[i])
        y3 = draw_text(d, (x + 40, yy + 30), head, 40, TEXT, bold=True, width=cw - 80)
        draw_text(d, (x + 40, y3 + 8), body, 33, MUTED, width=cw - 80)
    draw_text(d, (120, H - 120), t["detail"], 28, MUTED)
    if t.get("credit"):
        f = font(28)
        draw_text(d, (W - 120 - text_w(d, t["credit"], f), H - 120), t["credit"], 28, MUTED)


LAYOUT = [slide_cover, slide_intro, slide_sandbox, slide_tools, slide_repair, slide_shift, slide_summary]

# ---------------------------------------------------------------- text (JA / EN)

JA = [
    dict(kicker="AI エージェントの実機検証",
         title="生成AIは、自分のサンドボックス内で\n実際にセキュリティ検証を「発火」できる",
         sub="Claude Code による OSS ペンテスト AI エージェント 9種の実機検証から見えた、AI エージェントの新しい働き方"),
    dict(kicker="はじめに", title="何が変わったのか",
         lead="従来の AI は「どこかで読んだ情報」を語るだけだった。今回のセッションは、それが根本的に変わった実例になった。",
         before="これまで", now="今回",
         before_items=["AI は学習データや Web 検索の内容を「もっともらしく」語るだけ",
                       "実際に動かしていないので、報告の信頼性に限界があった",
                       "環境(VM・Docker イメージ)も、実行する場所も人間が用意していた"],
         now_items=["AI 自身が「このツールを試したい」と判断し、自分のサンドボックスで Docker を起動",
                    "OSS ツールを clone・ビルドし、本物の脆弱なアプリ(Juice Shop)に対して実行",
                    "壁にぶつかったらログを読んで原因を特定し、自分で直して再試行"]),
    dict(kicker="なぜ動かせるのか", title="生成AIは「自分専用の仮想サーバ」を持っている",
         lead="今回の Claude Code は、クラウドの隔離された Linux マシンの中で、実際に手を動かしている。",
         brain="頭 = LLM", brain_sub="次の一手を考える",
         pc="あなたの PC・本番機器", pc_sub="サンドボックスの外なので触れない",
         box="クラウドのサンドボックス(仮想サーバ・Linux)",
         chips=[("Python・シェルを実行", "書いたスクリプトをその場で動かす"),
                ("Docker でコンテナを起動", "Juice Shop など検証用のアプリを立てる"),
                ("Linux イメージを起動", "Kali Linux などをコンテナとして動かす"),
                ("ツールを clone・ビルド", "OSS をその場で取ってきて試す")],
         note="仮想マシン(KVM)は使えないため、Linux はコンテナとして起動する ・ 外への通信は許可された先だけ"),
    dict(kicker="検証した9つのツール", title="今回のセッションで実際に動かした9つ",
         lead="すべて Claude Code 自身が clone・ビルド・実行・デバッグまで行った、動かした記録。",
         legend_ok="完走", legend_part="途中まで",
         tools=[("Strix", "多数ツール連続起動型", "Docker 不要、SQLi まで完走", "ok"),
                ("Cairn", "同上(軽量 CLI)", "WSL2 でも動作確認", "ok"),
                ("PentestGPT", "対話相棒型", "人間同席型の設計を実機で確認", "ok"),
                ("METATRON", "ローカル LLM 偵察型", "Ollama 直結で完走", "ok"),
                ("HalberdStrike", "3モジュール協調型", "PoC 自動生成まで完走", "ok"),
                ("Shannon", "Temporal+本格 agentic", "解析は完走、レポート化は未解決", "part"),
                ("PentAGI", "Kali Linux サンドボックス", "実サンドボックス起動まで到達", "part"),
                ("Decepticon", "13サービスのフルスタック", "インフラの壁で途中まで", "part"),
                ("CAI・hackingBuddyGPT", "単体フレームワーク系", "SQLi 実機検証を完走", "ok")]),
    dict(kicker="実例", title="壁にぶつかっても、自分でログを読んで直す",
         lead="Shannon・PentAGI の検証で実際に起きた、典型的な「自己修復」のサイクル。",
         a="Shannon(5つの壁)",
         a_items=["root 実行拒否 → 非 root ユーザーを作成",
                  "ビルドが許可外のホストで止まる → npx/pull に切替",
                  "モック LLM の形式違い → ログから SSE と判明して修正",
                  "Docker ブリッジ網から届かない → bind アドレスを修正",
                  "自動入力生成を実装し、解析5エージェントが完走"],
         b="PentAGI(3つの壁)",
         b_items=["ディスク不足(Kali イメージ 24.3GB) → 古いイメージを整理し約49GB確保",
                  "DB 接続エラー → ログから環境変数の不足を特定",
                  "独自の自動検出プローブにログで気づき、モックを対応"],
         b_tail="→ 本物の Kali Linux サンドボックスコンテナが起動"),
    dict(kicker="変化", title="「語るAI」から「検証して報告するAI」へ",
         old="語る AI", old_sub="学習データや Web 検索の結果を要約し、「もっともらしく」答える",
         new="検証して報告する AI", new_sub="Docker を起動してツールを動かし、ログで成否を確かめてから報告する",
         principle="このセッションを貫く方針",
         principle_items=["「できた」と言う前に、コマンドを実行してログを確認する",
                          "失敗したら原因をログから特定し、正直に記録する(誇張しない)",
                          "届かなかったときも「どこまで・なぜ」を正確に書き残す"]),
    dict(kicker="まとめ", title="まとめ",
         points=[("サンドボックスで実際に検証できる", "生成AI エージェントは、自分のクラウドサンドボックスで Docker を起動し、本物のツールを動かせる段階に来た"),
                 ("9種をすべて実機で動かした", "OSS ペンテスト AI エージェントの、できたこと・できなかったことを正直に記録した"),
                 ("自己修復する働き方", "エラーログを読んで原因を推測し、自分でコードを直して再試行する。人間のペンテスターに近い"),
                 ("防御側にも同じ構造で使える", "AI エージェントによる攻撃(R1〜R7 の脅威)だけでなく、防御側の検証・教育にも使える")],
         detail="詳細: security-scan/oss-pentest-agent-*-investigation.ja.md",
         credit="ナレーション: VOICEVOX:四国めたん"),
]

EN = [
    dict(kicker="Hands-on tests of AI agents",
         title="Generative AI can run real\nsecurity tests inside its own sandbox",
         sub="What the hands-on verification of 9 open-source pentest AI agents by Claude Code revealed about a new way AI agents work"),
    dict(kicker="Introduction", title="What has changed",
         lead="Until now, AI could only talk plausibly about things it had read. This session shows that has fundamentally changed.",
         before="Before", now="Now",
         before_items=["AI only narrated training data or web-search results, plausibly",
                       "It had not actually run anything, so its reports had limits",
                       "A human had to prepare the environment and the place to run things"],
         now_items=["The AI agent decides to try a tool and starts Docker in its own sandbox",
                    "It clones and builds OSS tools and runs them against a real vulnerable app (Juice Shop)",
                    "When it hits a wall, it reads the logs, finds the cause and fixes it itself"]),
    dict(kicker="Why it can run things", title="Generative AI has its own virtual server",
         lead="The Claude Code used here works inside an isolated Linux machine in the cloud.",
         brain="Brain = LLM", brain_sub="Decides what to try next",
         pc="Your PC and production devices", pc_sub="Outside the sandbox, never touched",
         box="Cloud sandbox (virtual server, Linux)",
         chips=[("Run Python and shell", "Run a script on the spot"),
                ("Start Docker containers", "Stand up a test app like Juice Shop"),
                ("Boot Linux images", "Run Kali Linux as a container"),
                ("Clone and build tools", "Fetch open-source tools, try them")],
         note="No virtual machines (no KVM), so Linux runs as containers. Outbound network access is limited to an allow list."),
    dict(kicker="The 9 tools", title="The 9 tools actually run in this session",
         lead="Claude Code itself cloned, built, ran and debugged every one of them.",
         legend_ok="Completed", legend_part="Partial",
         tools=[("Strix", "Many tools in sequence", "No Docker; SQLi test done", "ok"),
                ("Cairn", "Same (lightweight CLI)", "Confirmed on WSL2 too", "ok"),
                ("PentestGPT", "Conversational partner", "Human-in-the-loop design confirmed", "ok"),
                ("METATRON", "Local-LLM recon", "Completed via Ollama", "ok"),
                ("HalberdStrike", "3-module cooperation", "PoC auto-generation done", "ok"),
                ("Shannon", "Temporal + full agentic", "Analysis done; report unresolved", "part"),
                ("PentAGI", "Kali Linux sandbox", "Real sandbox launched", "part"),
                ("Decepticon", "13-service full stack", "Blocked at infrastructure, partial", "part"),
                ("CAI, hackingBuddyGPT", "Single frameworks", "SQLi live test completed", "ok")]),
    dict(kicker="Example", title="Hit a wall, read the logs, fix it yourself",
         lead="The typical self-repair cycle that actually happened in the Shannon and PentAGI verifications.",
         a="Shannon (5 walls)",
         a_items=["Root execution refused: created a non-root user",
                  "Build blocked on a disallowed host: switched to npx/pull",
                  "Mock LLM format wrong: logs showed SSE, fixed it",
                  "Unreachable over the Docker bridge: fixed the bind address",
                  "Added input generation; all 5 analysis agents completed"],
         b="PentAGI (3 walls)",
         b_items=["Out of disk (Kali image 24.3GB): cleaned old images, freed ~49GB",
                  "DB connection error: logs showed missing env-var config",
                  "Spotted a custom detection probe in the logs, adapted the mock"],
         b_tail="A real Kali Linux sandbox container launched"),
    dict(kicker="The shift", title="From an AI that talks to one that verifies",
         old="An AI that talks", old_sub="Summarizes training data or web results into a plausible answer",
         new="An AI that verifies and reports", new_sub="Starts Docker, runs the tools, checks the logs, and only then reports",
         principle="The principle running through this session",
         principle_items=["Before saying \"done\", run the command and check the logs",
                          "If it fails, find the cause in the logs and record it honestly",
                          "If it falls short, write down exactly how far, and why"]),
    dict(kicker="Summary", title="Summary",
         points=[("Real tests inside a sandbox", "AI agents can now start Docker in their own cloud sandbox and run real security tools"),
                 ("All 9 run hands-on", "What worked and what did not was recorded honestly for each OSS pentest AI agent"),
                 ("A self-repairing way of working", "It reads error logs, infers the cause, fixes its own code and retries, like a human pentester"),
                 ("Useful for defenders too", "The same structure serves defenders' verification and education, not only AI-agent attacks (R1-R7)")],
         detail="Details: security-scan/oss-pentest-agent-*-investigation.ja.md",
         credit=None),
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


# ---------------------------------------------------------------- video

def run(cmd):
    subprocess.run(cmd, check=True)


def duration(path):
    out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", path],
                         check=True, capture_output=True, text=True).stdout
    return float(out.strip())


def trimmed_narration(src, dst):
    """前後の無音を落とす(間はこのスクリプトで足す)/ strip leading and trailing silence."""
    sil = "silenceremove=start_periods=1:start_threshold=-45dB:start_silence=0.05"
    run(["ffmpeg", "-v", "error", "-y", "-i", src, "-af",
         f"{sil},areverse,{sil},areverse,aresample=44100", "-ac", "1", "-c:a", "pcm_s16le", dst])
    return duration(dst)


def build(lang, gap, fade, lead, intro, outro, out):
    with tempfile.TemporaryDirectory() as tmp:
        slides = render(lang, tmp)
        n = len(slides)
        narr = []
        for i in range(1, n + 1):
            src = os.path.join(SRC, lang, f"narration-{i:02d}.m4a")
            dst = os.path.join(tmp, f"n{i:02d}.wav")
            narr.append((dst, trimmed_narration(src, dst)))
        # 各スライドの長さ = 前の余白 + ナレーション + 後ろの余白
        pre = [intro] + [fade + lead] * (n - 1)
        post = [gap] * (n - 1) + [outro]
        seg = [pre[i] + narr[i][1] + post[i] for i in range(n)]
        # 音声: 余白とナレーションを順に並べる(重ねない)/ audio: pads and narration in sequence
        inputs, filt, labels = [], [], []
        for i, (p, _) in enumerate(narr):
            inputs += ["-i", p]
            filt.append(f"[{i}:a]adelay={int(pre[i] * 1000)}:all=1,apad=pad_dur={post[i]:.3f}[a{i}]")
            labels.append(f"[a{i}]")
        filt.append("".join(labels) + f"concat=n={n}:v=0:a=1[aout]")
        audio = os.path.join(tmp, "audio.wav")
        run(["ffmpeg", "-v", "error", "-y", *inputs, "-filter_complex", ";".join(filt), "-map", "[aout]",
             "-c:a", "pcm_s16le", audio])
        # 映像: 静止画をフェードでつなぐ。フェードは前の余白(gap)の後に始まり、次のナレーションの前(lead)に終わる。
        # video: stills joined by a fade that starts after `gap` and ends `lead` before the next narration.
        vin, vf = [], []
        for i, p in enumerate(slides):
            length = seg[i] + (fade if i < n - 1 else 0)
            vin += ["-loop", "1", "-t", f"{length:.3f}", "-framerate", str(FPS), "-i", p]
            vf.append(f"[{i}:v]format=yuv420p,setsar=1[v{i}]")
        prev, t = "v0", 0.0
        for i in range(1, n):
            t += seg[i - 1]
            vf.append(f"[{prev}][v{i}]xfade=transition=fade:duration={fade}:offset={t:.3f}[x{i}]")
            prev = f"x{i}"
        video = os.path.join(tmp, "video.mp4")
        run(["ffmpeg", "-v", "error", "-y", *vin, "-filter_complex", ";".join(vf), "-map", f"[{prev}]",
             "-c:v", "libx264", "-preset", "slow", "-crf", "20", "-tune", "stillimage", "-pix_fmt", "yuv420p",
             "-r", str(FPS), video])
        run(["ffmpeg", "-v", "error", "-y", "-i", video, "-i", audio, "-map", "0:v", "-map", "1:a",
             "-c:v", "copy", "-c:a", "aac", "-b:a", "128k", "-ac", "1", "-shortest", "-movflags", "+faststart", out])
        starts = [sum(seg[:i]) + pre[i] for i in range(n)]
        print(f"{out}: {duration(out):.1f}s, narration starts at " + ", ".join(f"{s:.1f}" for s in starts))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lang", choices=["ja", "en", "both"], default="both")
    ap.add_argument("--gap", type=float, default=0.6, help="ナレーション後、フェード前の間(秒)/ pause before the fade")
    ap.add_argument("--fade", type=float, default=0.5, help="切り替えのフェード(秒)/ fade length")
    ap.add_argument("--lead", type=float, default=0.9, help="フェード後、次のナレーションまでの間(秒)/ pause after the fade")
    ap.add_argument("--intro", type=float, default=0.6, help="最初のナレーションまでの間(秒)")
    ap.add_argument("--outro", type=float, default=2.0, help="最後のナレーション後に映像を残す秒数")
    ap.add_argument("--png-only", metavar="DIR", help="スライド画像だけ DIR に書き出す / only write slide PNGs")
    a = ap.parse_args()
    langs = ["ja", "en"] if a.lang == "both" else [a.lang]
    for lang in langs:
        if a.png_only:
            d = os.path.join(a.png_only, lang)
            os.makedirs(d, exist_ok=True)
            print("\n".join(render(lang, d)))
            continue
        # 動画は youtube/ の日付つきフォルダに、説明 md と一緒に置く / output goes to the dated folder next to its md
        name = "ai-sandbox-live-fire-testing.mp4" if lang == "ja" else "ai-sandbox-live-fire-testing-en.mp4"
        folder = "2026-12-23-ai-sandbox-live-fire-testing" if lang == "ja" else "2026-12-24-ai-sandbox-live-fire-testing-en"
        build(lang, a.gap, a.fade, a.lead, a.intro, a.outro, os.path.join(HERE, "youtube", folder, name))


if __name__ == "__main__":
    main()
