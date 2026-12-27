#!/usr/bin/env python3
"""ai-sandbox-live-fire-testing(.pptx / _EN.pptx)の2枚目の後に「生成AIは自分専用の仮想サーバを持っている」を足す。

Inserts the "Generative AI has its own virtual server" slide after slide 2 of
ai-sandbox-live-fire-testing.pptx and _EN.pptx, in the deck's standard look (deck_style.py),
and renumbers the page numbers. Running it again changes nothing (the slide is found by its name).

usage: python3 docs/slides/add_sandbox_slide.py
"""
import copy
import os
import sys

from pptx import Presentation

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deck_style as ds  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
MARK = "sandbox-slide-title"

TEXT = {
    "ai-sandbox-live-fire-testing.pptx": dict(
        face=ds.FONT_JA,
        title="なぜ動かせるのか: 生成AIは「自分専用の仮想サーバ」を持っている",
        lead="今回の Claude Code は、クラウド上に隔離された Linux マシン(サンドボックス)の中で、実際に手を動かしている。",
        brain=("頭 = LLM", "次に何を試すかを考える"),
        pc=("あなたの PC・本番機器", "サンドボックスの外なので触れない"),
        box="クラウドのサンドボックス(仮想サーバ・Linux)",
        chips=[("Python・シェルを実行", "書いたスクリプトをその場で動かす"),
               ("Docker でコンテナを起動", "Juice Shop など検証用のアプリを立てる"),
               ("Linux イメージを起動", "Kali Linux・Rocky Linux をコンテナとして動かす"),
               ("ツールを clone・ビルド", "OSS をその場で取ってきて試す")],
        note="仮想マシン(KVM)は使えないため、Linux はコンテナとして起動する。外への通信は許可された先だけ"
             "(Docker を使っても迂回できないことを確認済み)。"),
    "ai-sandbox-live-fire-testing_EN.pptx": dict(
        face=ds.FONT_EN,
        title="Why it can run things: generative AI has its own virtual server",
        lead="The Claude Code used here works inside an isolated Linux machine in the cloud: its sandbox.",
        brain=("Brain = LLM", "Decides what to try next"),
        pc=("Your PC and production devices", "Outside the sandbox, never touched"),
        box="Cloud sandbox (virtual server, Linux)",
        chips=[("Run Python and shell", "Write a script and run it on the spot"),
               ("Start Docker containers", "Stand up a test app such as Juice Shop"),
               ("Boot Linux images", "Run Kali Linux or Rocky Linux as containers"),
               ("Clone and build tools", "Fetch open-source tools and try them")],
        note="No virtual machines (no KVM), so Linux runs as containers. Outbound access is limited to an "
             "allow list (confirmed that Docker does not get around it)."),
}


def add_slide(prs, t, footer_label):
    s = prs.slides.add_slide(prs.slide_layouts[6] if len(prs.slide_layouts) > 6 else prs.slide_layouts[-1])
    for ph in list(s.placeholders):
        ph._element.getparent().remove(ph._element)
    f = t["face"]
    ds.header_bar(s)
    ds.txt(s, t["title"], *ds.TITLE_BOX, size=28, color="deep", bold=True, face=f, name=MARK)
    ds.txt(s, t["lead"], 0.6, 1.2, 12.1, 0.5, size=16, color="sub", face=f)
    # 左: 頭(LLM)と、触れない PC / left: the LLM and the untouched PC
    ds.card(s, 0.6, 2.0, 3.3, 1.55, t["brain"][0], t["brain"][1], color="amber", hs=18, bs=15, face=f)
    ds.box(s, 0.6, 3.95, 3.3, 2.45, "rose", "red")
    ds.txt(s, t["pc"][0], 0.78, 4.12, 2.95, 0.8, size=17, bold=True, face=f)
    ds.txt(s, t["pc"][1], 0.78, 4.95, 2.95, 1.2, size=15, color="wine", face=f)
    ds.arrow(s, 3.95, 2.78, 4.55, 2.78, color="teal", width=3)
    # 右: サンドボックス / right: the sandbox
    ds.box(s, 4.6, 2.0, 8.13, 4.4, "mint", "teal")
    ds.txt(s, t["box"], 4.85, 2.12, 7.6, 0.45, size=17, color="deep", bold=True, face=f)
    cw, ch = 3.8, 1.65
    for i, (head, body) in enumerate(t["chips"]):
        x = 4.85 + (i % 2) * (cw + 0.13)
        y = 2.68 + (i // 2) * (ch + 0.12)
        ds.card(s, x, y, cw, ch, head, body, color=["amber", "teal", "green", "blue"][i], hs=16, bs=14, face=f)
    ds.txt(s, t["note"], 0.6, 6.5, 12.1, 0.5, size=12.5, color="gray", face=f)
    ds.footer(s, footer_label, 3, face=f)
    return s


def move_slide(prs, old, new):
    lst = prs.slides._sldIdLst
    el = list(lst)[old]
    lst.remove(el)
    lst.insert(new, el)


def renumber(prs):
    for i, s in enumerate(prs.slides, 1):
        for sh in s.shapes:
            if sh.name == "ds-page" and sh.has_text_frame:
                p = sh.text_frame.paragraphs[0]
                if p.runs:
                    p.runs[0].text = str(i)
                    for r in p.runs[1:]:
                        r.text = ""


def main():
    for name, t in TEXT.items():
        path = os.path.join(HERE, name)
        prs = Presentation(path)
        if any(sh.name == MARK for s in prs.slides for sh in s.shapes):
            print(f"{name}: already has the sandbox slide")
            continue
        label = next(sh.text_frame.text for sh in prs.slides[1].shapes if sh.name == "ds-foot")
        add_slide(prs, t, label)
        move_slide(prs, len(prs.slides) - 1, 2)
        renumber(prs)
        prs.save(path)
        print(f"{name}: inserted as slide 3 of {len(prs.slides)}")


if __name__ == "__main__":
    main()
