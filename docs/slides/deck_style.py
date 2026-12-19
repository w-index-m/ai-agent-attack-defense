"""スライドの共通の見た目(基準: syslog-analyzer の docs/slides/build_usage_guide_deck.js)。

色・書体・見出し帯・フッター・カード・番号丸・矢印を、python-pptx から使える形でまとめたもの。
restyle_deck.py(既存のパワポの見た目をそろえる)と、今後 python-pptx で作るスライドの両方で使う。

基準の作法:
  - 16:9(13.333 x 7.5 in)、白地。表紙・区切りは濃い青緑(deep)。
  - 上端に 0.12 in の琥珀色(amber)の帯。題名は左上 (0.6, 0.32) に 28pt 太字・deep。
  - 下端に小さなフッター(左: 資料名、右: ページ番号)。
  - カードは角丸(半径 0.12 in)の白地+薄い枠(line)、上に色の細い帯。番号は琥珀色の丸。
  - 矢印は琥珀色・太さ 3pt・三角の先。上向き・左向きは反転(flip)で表し、幅・高さを負にしない。
  - 書体はメイリオ(英語版は欧文 Calibri・和文メイリオ)。
"""
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE, MSO_CONNECTOR
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.oxml.ns import qn

C = dict(
    ink="16202A", deep="0E3B43", deep2="12505A", paper="FFFFFF", mist="EEF4F4",
    amber="F2A541", teal="1F8A7E", red="C8433F", blue="2F6690", gray="5F6B7A",
    line="CFDCDC", mint="D9F0EC", sand="FCEBD2", rose="F6DEDD", sky="DBE8F3",
    brown="8A5A12", slate="3D5560", wine="7A3330", sub="4D5B66", pale="C9DCDC", green="3ECF8E",
    foot_dark="8FB3B6", code="7FC9BD", term="0F1F23",
)
FONT_JA = "メイリオ"
FONT_EN = "Calibri"
FONT_MONO = "Consolas"
W_IN, H_IN = 13.333, 7.5
BAR_H = 0.12
TITLE_BOX = (0.6, 0.32, W_IN - 1.2, 0.75)
LEAD_Y = 1.05
FOOT_Y = 7.05
RADIUS_IN = 0.12

# 色の役割ごとの候補(既存の色はいちばん近い候補に置き換える)
FILL_COLORS = ["paper", "mist", "mint", "sand", "rose", "sky", "line", "pale", "amber", "teal", "red",
               "blue", "brown", "slate", "wine", "gray", "deep", "deep2", "ink", "green", "term"]
LINE_COLORS = ["line", "pale", "amber", "teal", "red", "blue", "gray", "deep", "deep2", "slate", "ink",
               "brown", "wine", "paper", "green"]
TEXT_ON_LIGHT = ["ink", "sub", "gray", "deep", "deep2", "teal", "red", "blue", "brown", "wine", "slate"]
TEXT_ON_DARK = ["paper", "pale", "amber", "green", "mint", "sand", "rose", "sky", "code", "foot_dark"]


def rgb(name_or_hex):
    h = C.get(name_or_hex, name_or_hex)
    return RGBColor.from_string(h)


def _font(run_font, face, size=None, bold=None, color=None):
    run_font.name = face
    rpr = run_font._rPr
    for tag in ("a:ea", "a:cs"):
        el = rpr.find(qn(tag))
        if el is None:
            el = rpr.makeelement(qn(tag), {})
            latin = rpr.find(qn("a:latin"))
            latin.addnext(el) if tag == "a:ea" else rpr.find(qn("a:ea")).addnext(el)
        el.set("typeface", FONT_JA)
    if size is not None:
        run_font.size = Pt(size)
    if bold is not None:
        run_font.bold = bold
    if color is not None:
        run_font.color.rgb = rgb(color)


def txt(slide, text, x, y, w, h, size=14, color="ink", bold=False, align="left", valign="top",
        face=FONT_JA, margin=0.06, name=None):
    """基準の txt() と同じ既定値(14pt・ink・上寄せ・余白 0.06in)の文字枠。"""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        tb.name = name
    tf = tb.text_frame
    tf.word_wrap = True
    for side in ("left", "right", "top", "bottom"):
        setattr(tf, f"margin_{side}", Inches(margin))
    tf.vertical_anchor = {"top": MSO_ANCHOR.TOP, "middle": MSO_ANCHOR.MIDDLE, "bottom": MSO_ANCHOR.BOTTOM}[valign]
    for i, line in enumerate(str(text).split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = {"left": PP_ALIGN.LEFT, "center": PP_ALIGN.CENTER, "right": PP_ALIGN.RIGHT}[align]
        r = p.add_run()
        r.text = line
        _font(r.font, face, size, bold, color)
    return tb


def box(slide, x, y, w, h, fill, line=None, name=None):
    """角丸(半径 0.12in)の箱。"""
    s = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    s.adjustments[0] = min(0.5, RADIUS_IN / max(0.01, min(w, h)))
    s.fill.solid()
    s.fill.fore_color.rgb = rgb(fill)
    s.line.color.rgb = rgb(line or fill)
    s.line.width = Pt(1)
    s.shadow.inherit = False
    if name:
        s.name = name
    return s


def rect(slide, x, y, w, h, fill, name=None):
    s = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid()
    s.fill.fore_color.rgb = rgb(fill)
    s.line.fill.background()
    s.shadow.inherit = False
    if name:
        s.name = name
    return s


def arrow(slide, x1, y1, x2, y2, color="amber", width=3):
    """幅・高さは常に正。上向き・左向きは反転で表す(負の大きさは PowerPoint が読めない)。"""
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(min(x1, x2)), Inches(min(y1, y2)),
                                   Inches(min(x1, x2) + abs(x2 - x1)), Inches(min(y1, y2) + abs(y2 - y1)))
    xfrm = c._element.spPr.find(qn("a:xfrm"))
    if x2 < x1:
        xfrm.set("flipH", "1")
    if y2 < y1:
        xfrm.set("flipV", "1")
    c.line.color.rgb = rgb(color)
    c.line.width = Pt(width)
    ln = c.line._get_or_add_ln()
    tail = ln.makeelement(qn("a:tailEnd"), {"type": "triangle"})
    ln.append(tail)
    return c


def card(slide, x, y, w, h, head, body, color=None, fill="paper", line="line", hs=16, bs=12.5, face=FONT_JA):
    box(slide, x, y, w, h, fill, line)
    if color:
        rect(slide, x + 0.02, y + 0.02, w - 0.04, 0.1, color)
    txt(slide, head, x + 0.15, y + 0.2, w - 0.3, 0.45, size=hs, bold=True, face=face)
    txt(slide, body, x + 0.15, y + 0.62, w - 0.3, h - 0.72, size=bs, color="sub", face=face)


def circle_num(slide, n, x, y, face=FONT_JA):
    s = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(x), Inches(y), Inches(0.42), Inches(0.42))
    s.fill.solid()
    s.fill.fore_color.rgb = rgb("amber")
    s.line.color.rgb = rgb("amber")
    txt(slide, str(n), x, y, 0.42, 0.42, size=15, bold=True, align="center", valign="middle", margin=0, face=face)


def header_bar(slide, name="ds-bar"):
    return rect(slide, 0, 0, W_IN, BAR_H, "amber", name=name)


def footer(slide, label, page, dark=False, face=FONT_JA):
    col = "foot_dark" if dark else "gray"
    txt(slide, label, 0.6, FOOT_Y, 9.5, 0.3, size=10, color=col, margin=0, face=face, name="ds-foot")
    txt(slide, str(page), W_IN - 1.1, FOOT_Y, 0.5, 0.3, size=10, color=col, align="right", margin=0,
        face=face, name="ds-page")


def set_background(slide, color):
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = rgb(color)
