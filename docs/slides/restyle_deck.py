"""既存のパワポの見た目を、基準(deck_style.py)にそろえる。内容(文字・数字・表・画像・ノート・枚数)は変えない。

  python3 docs/slides/restyle_deck.py 入力.pptx [出力.pptx]     # 出力を省くと上書き

やること:
  - 16:9 の 10x5.625 in の資料は 13.333x7.5 in に拡大(位置・大きさ・文字の大きさを同じ比率で)。
  - 色を基準の色に置き換える(塗り・線・文字。役割ごとにいちばん近い色)。グラデーション・影はやめる。
  - 書体をメイリオに(英語版 *_EN.pptx / *.en.pptx は欧文 Calibri・和文メイリオ。等幅はそのまま Consolas)。
  - 題名を左上の決まった位置へ(28pt 太字)。上端に琥珀色の帯、下端にフッター(資料名・ページ番号)。
  - 題名まわりの飾り(細い線・左端の縦帯・見出し上の小さなラベル・右上の資料名)は外し、ラベルはフッターへ。
  - 四角は角丸に。本文が題名やフッターにかかるときだけ、上下に詰める。
  - 1枚目は表紙として濃い青緑の背景にする。

もう一度かけても同じ結果になる(自分で足した図形は名前 ds-* で見分けて作り直す)。
生成スクリプトのある資料(build_*.js)は、そのスクリプトで作ったあとにこれをかける(README 参照)。
"""
import colorsys
import copy
import math
import os
import re
import sys
import zipfile

from lxml import etree
from pptx import Presentation
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deck_style as S  # noqa: E402

E = 914400
W = 12192000  # 13.333 in
H = 6858000  # 7.5 in
NS = {"a": "http://schemas.openxmlformats.org/drawingml/2006/main",
      "p": "http://schemas.openxmlformats.org/presentationml/2006/main",
      "c": "http://schemas.openxmlformats.org/drawingml/2006/chart"}
FILL_TAGS = [qn("a:" + t) for t in ("noFill", "solidFill", "gradFill", "blipFill", "pattFill", "grpFill")]
REPO = "ai-agent-attack-defense"


# ---------- 色 ----------
def hex2rgb(h):
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))


def lum(h):  # WCAG の相対輝度
    def ch(c):
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = hex2rgb(h)
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def lab(h):
    def ch(c):
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (ch(c) for c in hex2rgb(h))
    x = (r * 0.4124 + g * 0.3576 + b * 0.1805) / 0.95047
    y = r * 0.2126 + g * 0.7152 + b * 0.0722
    z = (r * 0.0193 + g * 0.1192 + b * 0.9505) / 1.08883

    def f(t):
        return t ** (1 / 3) if t > 0.008856 else 7.787 * t + 16 / 116
    fx, fy, fz = f(x), f(y), f(z)
    return (116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz))


_LAB = {k: lab(v) for k, v in S.C.items()}


def nearest(h, names):
    l0 = lab(h)
    return S.C[min(names, key=lambda n: sum((a - b) ** 2 for a, b in zip(l0, _LAB[n])))]


def map_fill(h):
    return nearest(h, S.FILL_COLORS)


def map_line(h):
    return nearest(h, S.LINE_COLORS)


def map_text(h, bg):
    if lum(bg) < 0.3:  # 暗い地
        return S.C["paper"] if lum(h) < 0.3 else nearest(h, S.TEXT_ON_DARK)
    if lum(h) > 0.6:  # 明るい地に明るい文字は読めないので濃く
        return S.C["ink"]
    return nearest(h, S.TEXT_ON_LIGHT)


def apply_mods(h, el):
    """schemeClr / srgbClr の lumMod・lumOff・tint・shade をおおまかに反映。"""
    r, g, b = hex2rgb(h)
    hh, ll, ss = colorsys.rgb_to_hls(r, g, b)
    for m in el:
        tag = etree.QName(m).localname
        v = int(m.get("val", "100000")) / 100000
        if tag == "lumMod":
            ll *= v
        elif tag == "lumOff":
            ll += v
        elif tag == "tint":
            ll = ll + (1 - ll) * (1 - v)
        elif tag == "shade":
            ll *= v
    ll = max(0, min(1, ll))
    r, g, b = colorsys.hls_to_rgb(hh, ll, ss)
    return "%02X%02X%02X" % tuple(round(c * 255) for c in (r, g, b))


class Theme:
    def __init__(self, prs):
        master = prs.slide_masters[0]
        theme_part = [r.target_part for r in master.part.rels.values() if r.reltype.endswith("/theme")][0]
        self.part = theme_part
        self.xml = etree.fromstring(theme_part.blob)
        self.colors = {}
        cs = self.xml.find(".//a:clrScheme", NS)
        for el in cs:
            name = etree.QName(el).localname
            v = el.find("a:srgbClr", NS)
            if v is None:
                v = el.find("a:sysClr", NS)
                self.colors[name] = (v.get("lastClr") if v is not None else "000000")
            else:
                self.colors[name] = v.get("val")
        alias = {"tx1": "dk1", "bg1": "lt1", "tx2": "dk2", "bg2": "lt2", "phClr": "accent1"}
        for k, v in alias.items():
            self.colors[k] = self.colors.get(v, "000000")

    def resolve(self, clr_el):
        """色要素(srgbClr/schemeClr/sysClr/prstClr)の 16 進を返す。"""
        tag = etree.QName(clr_el).localname
        if tag == "srgbClr":
            h = clr_el.get("val")
        elif tag == "schemeClr":
            h = self.colors.get(clr_el.get("val"), "000000")
        elif tag == "sysClr":
            h = clr_el.get("lastClr", "000000")
        elif tag == "prstClr":
            h = {"black": "000000", "white": "FFFFFF"}.get(clr_el.get("val"), "808080")
        else:
            return None
        return apply_mods(h, clr_el)

    def restyle(self, en):
        """テーマの色と書体も基準に(継承で使われる分のため)。"""
        cs = self.xml.find(".//a:clrScheme", NS)
        want = {"dk1": S.C["ink"], "lt1": S.C["paper"], "dk2": S.C["deep"], "lt2": S.C["mist"],
                "accent1": S.C["teal"], "accent2": S.C["amber"], "accent3": S.C["blue"], "accent4": S.C["red"],
                "accent5": S.C["slate"], "accent6": S.C["brown"], "hlink": S.C["blue"], "folHlink": S.C["slate"]}
        for el in cs:
            name = etree.QName(el).localname
            if name in want:
                for ch in list(el):
                    el.remove(ch)
                etree.SubElement(el, qn("a:srgbClr"), val=want[name])
        for fnt in self.xml.findall(".//a:fontScheme/*", NS):
            for tag, face in (("a:latin", S.FONT_EN if en else S.FONT_JA), ("a:ea", S.FONT_JA)):
                el = fnt.find(tag, NS)
                if el is not None:
                    el.set("typeface", face)
        self.part._blob = etree.tostring(self.xml, xml_declaration=True, encoding="UTF-8", standalone=True)


def solid(color_hex):
    sf = etree.Element(qn("a:solidFill"))
    etree.SubElement(sf, qn("a:srgbClr"), val=color_hex)
    return sf


def first_color(el):
    for c in el.iter():
        if etree.QName(c).localname in ("srgbClr", "schemeClr", "sysClr", "prstClr"):
            return c
    return None


def set_fill(parent, color_hex, anchor_tags_before):
    """parent 内の塗り要素を solidFill(color) に置き換える(順序を守って入れる)。"""
    for t in FILL_TAGS:
        for el in parent.findall(t):
            parent.remove(el)
    sf = solid(color_hex)
    idx = 0
    for i, ch in enumerate(parent):
        if ch.tag in anchor_tags_before:
            idx = i + 1
    parent.insert(idx, sf)
    return sf


# ---------- 図形の位置 ----------
def xfrm_of(el):
    tag = etree.QName(el).localname
    if tag == "graphicFrame":
        return el.find("p:xfrm", NS)
    sppr = el.find("p:spPr", NS)
    return sppr.find("a:xfrm", NS) if sppr is not None else None


def box_of(el):
    x = xfrm_of(el)
    if x is None or x.find("a:off", NS) is None:
        return None
    o, e = x.find("a:off", NS), x.find("a:ext", NS)
    # 大きさがマイナスの図形(PowerPoint が読めない)は 0 として扱い、出力では 0 に直す
    return [int(float(o.get(k))) for k in ("x", "y")] + [max(0, int(float(e.get(k)))) for k in ("cx", "cy")]


def set_box(el, b):
    x = xfrm_of(el)
    o, e = x.find("a:off", NS), x.find("a:ext", NS)
    o.set("x", str(int(b[0])))
    o.set("y", str(int(b[1])))
    e.set("cx", str(max(0, int(b[2]))))
    e.set("cy", str(max(0, int(b[3]))))


def text_of(el):
    return "".join(t.text or "" for t in el.iter(qn("a:t"))).strip()


def max_sz(el):
    s = [int(r.get("sz")) for r in el.iter() if etree.QName(r).localname in ("rPr", "defRPr", "endParaRPr") and r.get("sz")]
    return max(s) / 100 if s else None


def has_fill(el):
    sppr = el.find("p:spPr", NS)
    if sppr is None:
        return False
    sf = sppr.find("a:solidFill", NS)
    return sf is not None


def fill_hex(el, theme):
    sppr = el.find("p:spPr", NS)
    if sppr is None:
        return None
    sf = sppr.find("a:solidFill", NS)
    if sf is None:
        return None
    c = first_color(sf)
    return theme.resolve(c) if c is not None else None


def ph_type(el):
    ph = el.find(".//p:nvPr/p:ph", NS)
    if ph is None:
        return None
    return ph.get("type", "body")


# ---------- 拡大(10x5.625 → 13.333x7.5) ----------
def scale_tree(root, f):
    for x in root.iter(qn("a:off"), qn("a:ext"), qn("a:chOff"), qn("a:chExt")):
        for k in ("x", "y", "cx", "cy"):
            if x.get(k) is not None:
                x.set(k, str(round(int(float(x.get(k))) * f)))
    for el in root.iter(qn("a:rPr"), qn("a:defRPr"), qn("a:endParaRPr")):
        if el.get("sz"):
            el.set("sz", str(round(int(el.get("sz")) * f)))
    for el in root.iter(qn("a:gridCol")):
        el.set("w", str(round(int(el.get("w")) * f)))
    for el in root.iter(qn("a:tr")):
        el.set("h", str(round(int(el.get("h")) * f)))
    for el in root.iter(qn("a:ln")):
        if el.get("w"):
            el.set("w", str(round(int(el.get("w")) * f)))
    for el in root.iter(qn("a:bodyPr")):
        for k in ("lIns", "rIns", "tIns", "bIns"):
            if el.get(k):
                el.set(k, str(round(int(el.get(k)) * f)))
    for el in root.iter(qn("a:spcPts")):
        el.set("val", str(round(int(el.get("val")) * f)))
    for el in root.iter(qn("a:tcPr")):
        for k in ("marL", "marR", "marT", "marB"):
            if el.get(k):
                el.set(k, str(round(int(el.get(k)) * f)))


def materialize_placeholders(slide):
    for shp in slide.shapes:
        if not shp.is_placeholder:
            continue
        el = shp._element
        if box_of(el) is None and etree.QName(el).localname == "sp":
            try:
                l, t, w, h = shp.left, shp.top, shp.width, shp.height
            except Exception:
                continue
            if None in (l, t, w, h):
                continue
            sppr = el.find("p:spPr", NS)
            xf = etree.Element(qn("a:xfrm"))
            etree.SubElement(xf, qn("a:off"), x=str(l), y=str(t))
            etree.SubElement(xf, qn("a:ext"), cx=str(w), cy=str(h))
            sppr.insert(0, xf)


# ---------- 文字 ----------
RPR_BEFORE_FONT = {qn("a:" + t) for t in ("ln", "noFill", "solidFill", "gradFill", "blipFill", "pattFill", "grpFill",
                                          "effectLst", "effectDag", "highlight", "uLnTx", "uLn", "uFillTx", "uFill")}


def restyle_rpr(rpr, theme, bg, en, face_override=None, size=None, bold=None, color=None, scale=1.0):
    # 色
    if color is None:
        c = None
        for t in FILL_TAGS:
            f = rpr.find(t)
            if f is not None:
                c = first_color(f)
        orig = theme.resolve(c) if c is not None else S.C["ink"]
        color = map_text(orig, bg)
    for t in FILL_TAGS:
        for f in rpr.findall(t):
            rpr.remove(f)
    ln = rpr.find(qn("a:ln"))
    sf = solid(color)
    if ln is not None:
        ln.addnext(sf)
    else:
        rpr.insert(0, sf)
    for t in ("a:effectLst", "a:highlight"):
        for e in rpr.findall(qn(t)):
            rpr.remove(e)
    # 書体
    lat = rpr.find(qn("a:latin"))
    mono = lat is not None and re.search(r"consol|courier|mono|menlo|code", lat.get("typeface", ""), re.I)
    face = face_override or (S.FONT_MONO if mono else (S.FONT_EN if en else S.FONT_JA))
    for t in ("a:latin", "a:ea", "a:cs"):
        for e in rpr.findall(qn(t)):
            rpr.remove(e)
    idx = 0
    for i, ch in enumerate(rpr):
        if ch.tag in RPR_BEFORE_FONT:
            idx = i + 1
    for j, (t, fc) in enumerate((("a:latin", face), ("a:ea", S.FONT_JA), ("a:cs", face))):
        rpr.insert(idx + j, etree.Element(qn(t), typeface=fc))
    if size is not None:
        rpr.set("sz", str(int(size * 100)))
    elif scale != 1.0 and rpr.get("sz"):
        rpr.set("sz", str(max(800, round(int(rpr.get("sz")) * scale))))
    if bold is not None:
        rpr.set("b", "1" if bold else "0")


def ensure_rpr(r):
    rpr = r.find(qn("a:rPr"))
    if rpr is None:
        rpr = etree.Element(qn("a:rPr"))
        r.insert(0, rpr)
    return rpr


def restyle_text(txbody, theme, bg, en, **kw):
    if txbody is None:
        return
    # 自動縮小の比率を文字の大きさに焼き込む(LibreOffice と PowerPoint で同じに見えるように)
    bp = txbody.find(qn("a:bodyPr"))
    fs = 1.0
    if bp is not None:
        na = bp.find(qn("a:normAutofit"))
        if na is not None and na.get("fontScale"):
            fs = int(na.get("fontScale")) / 100000
            na.attrib.pop("fontScale", None)
            na.attrib.pop("lnSpcReduction", None)
    scale = kw.pop("scale", 1.0) * fs
    for r in txbody.iter(qn("a:r"), qn("a:fld")):
        restyle_rpr(ensure_rpr(r), theme, bg, en, scale=scale, **kw)
    for t in ("a:endParaRPr", "a:defRPr"):
        for rpr in txbody.iter(qn(t)):
            restyle_rpr(rpr, theme, bg, en, scale=scale, **kw)


# ---------- 1 枚 ----------
def is_dark(h):
    return h is not None and lum(h) < 0.3


def overlaps(a, b):
    return a[0] < b[0] + b[2] and b[0] < a[0] + a[2] and a[1] < b[1] + b[3] and b[1] < a[1] + a[3]


def contains_center(outer, inner):
    cx, cy = inner[0] + inner[2] / 2, inner[1] + inner[3] / 2
    return outer[0] <= cx <= outer[0] + outer[2] and outer[1] <= cy <= outer[1] + outer[3]


def slide_bg_hex(slide, theme):
    bg = slide._element.find("p:cSld/p:bg", NS)
    if bg is None:
        return None
    c = first_color(bg)
    return theme.resolve(c) if c is not None else None


def style_fill_ref(el, theme):
    """spPr に塗り・線が無く p:style で決まっている図形は、色を明示する。"""
    st = el.find("p:style", NS)
    sppr = el.find("p:spPr", NS)
    if st is None or sppr is None:
        return
    if not any(sppr.find(t) is not None for t in FILL_TAGS):
        fr = st.find("a:fillRef", NS)
        if fr is not None and fr.get("idx", "0") != "0":
            c = first_color(fr)
            if c is not None:
                set_fill(sppr, theme.resolve(c), {qn("a:xfrm"), qn("a:prstGeom"), qn("a:custGeom")})
    if sppr.find("a:ln", NS) is None:
        lr = st.find("a:lnRef", NS)
        if lr is not None and lr.get("idx", "0") != "0":
            c = first_color(lr)
            if c is not None:
                ln = etree.SubElement(sppr, qn("a:ln"), w="12700")
                ln.append(solid(theme.resolve(c)))
                # a:ln は effectLst より前
                eff = sppr.find("a:effectLst", NS)
                if eff is not None:
                    eff.addprevious(ln)
    for ref in ("effectRef",):
        r = st.find("a:" + ref, NS)
        if r is not None:
            r.set("idx", "0")


def recolor_sppr(sppr, theme):
    if sppr is None:
        return None
    out = None
    g = sppr.find("a:gradFill", NS)
    if g is not None:
        c = first_color(g)
        h = theme.resolve(c) if c is not None else "FFFFFF"
        idx = list(sppr).index(g)
        sppr.remove(g)
        sppr.insert(idx, solid(map_fill(h)))
    sf = sppr.find("a:solidFill", NS)
    if sf is not None:
        c = first_color(sf)
        if c is not None:
            out = map_fill(theme.resolve(c))
            sf.clear()
            etree.SubElement(sf, qn("a:srgbClr"), val=out)
    ln = sppr.find("a:ln", NS)
    if ln is not None:
        lsf = ln.find("a:solidFill", NS)
        if lsf is not None:
            c = first_color(lsf)
            if c is not None:
                lh = map_line(theme.resolve(c))
                lsf.clear()
                etree.SubElement(lsf, qn("a:srgbClr"), val=lh)
        lg = ln.find("a:gradFill", NS)
        if lg is not None:
            c = first_color(lg)
            idx = list(ln).index(lg)
            ln.remove(lg)
            ln.insert(idx, solid(map_line(theme.resolve(c) if c is not None else "CFDCDC")))
    for e in sppr.findall("a:effectLst", NS):
        e.clear()
    for e in sppr.findall("a:scene3d", NS) + sppr.findall("a:sp3d", NS):
        sppr.remove(e)
    return out


def round_corners(el):
    sppr = el.find("p:spPr", NS)
    if sppr is None:
        return
    pg = sppr.find("a:prstGeom", NS)
    b = box_of(el)
    if pg is None or b is None:
        return
    w_in, h_in = b[2] / E, b[3] / E
    if pg.get("prst") == "rect":
        if min(w_in, h_in) < 0.35 or w_in > S.W_IN * 0.95 or not (has_fill(el) or sppr.find("a:ln", NS) is not None):
            return
        pg.set("prst", "roundRect")
    if pg.get("prst") == "roundRect":
        av = pg.find("a:avLst", NS)
        if av is None:
            av = etree.SubElement(pg, qn("a:avLst"))
        av.clear()
        adj = int(min(50000, S.RADIUS_IN / max(0.01, min(w_in, h_in)) * 100000))
        etree.SubElement(av, qn("a:gd"), name="adj", fmla=f"val {adj}")


def restyle_table(gf, theme, bg, en, scale):
    tbl = gf.find(".//a:tbl", NS)
    if tbl is None:
        return
    tpr = tbl.find("a:tblPr", NS)
    if tpr is not None:
        for t in FILL_TAGS + [qn("a:effectLst")]:
            for e in tpr.findall(t):
                tpr.remove(e)
    rows = tbl.findall("a:tr", NS)
    for ri, tr in enumerate(rows):
        for tc in tr.findall("a:tc", NS):
            tcpr = tc.find("a:tcPr", NS)
            if tcpr is None:
                tcpr = etree.SubElement(tc, qn("a:tcPr"))
            cell = None
            sf = tcpr.find("a:solidFill", NS)
            if sf is not None:
                c = first_color(sf)
                cell = map_fill(theme.resolve(c)) if c is not None else None
            if ri == 0 and len(rows) > 1 and cell is not None and cell != S.C["paper"]:
                cell = S.C["deep"]  # 見出し行は基準どおり deep
            if cell is None:
                cell = S.C["paper"] if not is_dark(bg) else S.C["deep2"]
            # 枠線(lnL..lnB)を基準の line 色に
            for t in ("a:lnL", "a:lnR", "a:lnT", "a:lnB"):
                ln = tcpr.find(t, NS)
                if ln is None:
                    continue
                lsf = ln.find("a:solidFill", NS)
                if lsf is not None:
                    lsf.clear()
                    etree.SubElement(lsf, qn("a:srgbClr"), val=S.C["line"])
            set_fill(tcpr, cell, {qn("a:lnL"), qn("a:lnR"), qn("a:lnT"), qn("a:lnB"), qn("a:lnTlToBr"), qn("a:lnBlToTr"),
                                  qn("a:cell3D")})
            txb = tc.find("a:txBody", NS)
            if ri == 0 and cell == S.C["deep"]:
                restyle_text(txb, theme, cell, en, color=S.C["paper"], bold=True, scale=scale)
            else:
                restyle_text(txb, theme, cell, en, scale=scale)


def restyle_chart(gf, slide, theme):
    gd = gf.find(".//c:chart", NS)
    if gd is None:
        return
    rid = gd.get(qn("r:id"))
    xml = slide.part.related_part(rid)._element  # 部品の XML をその場で書き換える
    for c in list(xml.iter(qn("a:srgbClr"))):
        anc = [etree.QName(a).localname for a in c.iterancestors()]
        if "ln" in anc:
            c.set("val", map_line(c.get("val")))
        elif "rPr" in anc or "defRPr" in anc:
            c.set("val", map_text(c.get("val"), S.C["paper"]))
        else:
            c.set("val", map_fill(c.get("val")))
    for e in xml.iter(qn("a:ea")):
        e.set("typeface", S.FONT_JA)


def title_fit_size(text, en, width_in=S.TITLE_BOX[2]):
    """28pt で 1 行に入らないときだけ小さくする(最小 20pt)。"""
    units = sum(0.55 if ord(ch) < 0x2E80 else 1.0 for ch in text)
    for sz in (28, 26, 24, 22, 20):
        if units * sz / 72 <= width_in * 0.97:
            return sz
    return 20


def restyle_slide(slide, idx, theme, en, deck_label, state):
    tree = slide.shapes._spTree
    # 前回足した図形を外す(フッターに入れた見出しラベルは引き継ぐ)
    eyebrow = None
    for el in tree.iter(qn("p:sp")):
        nm = el.find(".//p:cNvPr", NS)
        if nm is not None and nm.get("name") == "ds-foot":
            ft = text_of(el)
            if ft.startswith(deck_label + " ・ "):
                eyebrow = ft[len(deck_label) + 3:]
    for el in list(tree):
        nm = el.find(".//p:cNvPr", NS)
        if nm is not None and (nm.get("name") or "").startswith("ds-"):
            tree.remove(el)
    # 元の資料のフッター・ページ番号(基準のフッターに置き換える)
    if idx > 0:
        for el, t in list(bottom_small_texts(slide)):
            if t in state.get("running_footer", ()) or t.isdigit():
                tree.remove(el)
    # 背景
    bg = slide_bg_hex(slide, theme)
    shapes = [el for el in tree if etree.QName(el).localname in ("sp", "pic", "graphicFrame", "cxnSp", "grpSp")]
    for el in list(shapes):
        b = box_of(el)
        pt = ph_type(el)
        if pt in ("sldNum", "ftr", "dt"):
            tree.remove(el)
            shapes.remove(el)
            continue
        if b and etree.QName(el).localname == "sp" and not text_of(el) and b[2] * b[3] >= 0.9 * W * H:
            h = fill_hex(el, theme)
            if h:
                bg = h
            tree.remove(el)
            shapes.remove(el)
    cover = idx == 0
    dark = cover or is_dark(bg)
    bg_final = S.C["deep"] if dark else S.C["paper"]

    title = None
    if not cover:
        cands = []
        for el in shapes:
            b = box_of(el)
            if not b or etree.QName(el).localname != "sp":
                continue
            t = text_of(el)
            if not t or len(t) > 90:
                continue
            ms = max_sz(el) or 0
            pt = ph_type(el)
            top_ph = pt is not None and not ms and b[1] < 1.0 * E and b[2] >= 0.5 * W  # 大きさを継承する上端のプレースホルダー
            if pt in ("title", "ctrTitle") or top_ph or (b[1] < 1.7 * E and b[2] >= 0.35 * W and ms >= 19.5):
                cands.append((0 if pt in ("title", "ctrTitle") or top_ph else 1, -ms, b[1], el))
        if cands:
            cands.sort(key=lambda c: c[:3])
            title = cands[0][3]
    # 題名まわりの飾り・ラベル・右上の資料名
    if title is not None:
        tb = box_of(title)
        for el in list(shapes):
            if el is title:
                continue
            b = box_of(el)
            if not b or etree.QName(el).localname not in ("sp", "cxnSp"):
                continue
            t = text_of(el)
            ms = max_sz(el) or 12
            if t:
                if (b[1] < tb[1] and b[1] + b[3] <= tb[1] + 0.12 * E and ms <= 14.5 and len(t) <= 40 and "\n" not in t
                        and abs(b[0] - tb[0]) < 0.5 * E):
                    eyebrow = eyebrow or t
                    tree.remove(el)
                    shapes.remove(el)
                elif b[1] < 0.85 * E and b[0] >= 0.45 * W and ms <= 12.5 and len(t) <= 60 and b[1] + b[3] <= tb[1] + 0.1 * E:
                    tree.remove(el)  # 右上の資料名(フッターと重なるので外す)
                    shapes.remove(el)
                continue
            thin = b[2] <= 0.1 * E or b[3] <= 0.1 * E
            left_bar = b[0] < 0.2 * E and b[3] > 0.6 * H and b[2] <= 0.2 * E
            near_title = tb[1] - 0.45 * E <= b[1] <= tb[1] + tb[3] + 0.55 * E
            header_band = b[1] < 0.15 * E and b[2] > 0.8 * W and b[3] < 1.3 * E
            if left_bar or header_band or (thin and near_title and b[2] < 2.5 * E):
                tree.remove(el)
                shapes.remove(el)

    # 色・書体・角丸。文字の地は「自分の塗り → 下にある塗り → 背景」
    filled = []  # (box, mapped hex)
    for el in shapes:
        tag = etree.QName(el).localname
        b = box_of(el)
        if tag in ("sp", "cxnSp"):
            style_fill_ref(el, theme)
            mh = recolor_sppr(el.find("p:spPr", NS), theme)
            if mh and b:
                filled.append((b, mh))
            if tag == "sp":
                under = mh
                if under is None and b:
                    for fb, fh in reversed(filled[:-1] if mh else filled):
                        if contains_center(fb, b):
                            under = fh
                            break
                under = under or bg_final
                # 琥珀色の地に白文字は読みにくいので ink に
                kw = {}
                if under == S.C["amber"]:
                    kw["color"] = None
                restyle_text(el.find("p:txBody", NS), theme, under, en)
                if under == S.C["amber"]:
                    for rpr in el.iter(qn("a:rPr")):
                        sf = rpr.find("a:solidFill/a:srgbClr", NS)
                        if sf is not None and lum(sf.get("val")) > 0.6:
                            sf.set("val", S.C["ink"])
        elif tag == "graphicFrame":
            under = bg_final
            if b:
                for fb, fh in reversed(filled):
                    if contains_center(fb, b):
                        under = fh
                        break
            restyle_table(el, theme, under, en, 1.0)
            restyle_chart(el, slide, theme)
        elif tag == "grpSp":
            for sub in el.iter(qn("p:sp")):
                recolor_sppr(sub.find("p:spPr", NS), theme)
                restyle_text(sub.find("p:txBody", NS), theme, bg_final, en)

    # 題名を決まった位置へ
    old_title_bottom = None
    if title is not None:
        tb = box_of(title)
        old_title_bottom = tb[1] + tb[3]
        x, y, w, h = S.TITLE_BOX
        set_box(title, [Inches(x), Inches(y), Inches(w), Inches(h)])
        sppr = title.find("p:spPr", NS)
        for t in FILL_TAGS:
            for e in sppr.findall(t):
                sppr.remove(e)
        anchor = sppr.find("a:prstGeom", NS)
        if anchor is None:
            anchor = sppr.find("a:xfrm", NS)
        anchor.addnext(etree.Element(qn("a:noFill")))
        ln = sppr.find("a:ln", NS)
        if ln is not None:
            sppr.remove(ln)
        pg = sppr.find("a:prstGeom", NS)
        if pg is not None:
            pg.set("prst", "rect")
            av = pg.find("a:avLst", NS)
            if av is not None:
                av.clear()
        txb = title.find("p:txBody", NS)
        bp = txb.find("a:bodyPr", NS)
        for k in list(bp.attrib):
            if k in ("lIns", "rIns", "tIns", "bIns", "anchor"):
                del bp.attrib[k]
        bp.set("lIns", "0")
        bp.set("rIns", "0")
        bp.set("tIns", "0")
        bp.set("bIns", "0")
        bp.set("anchor", "ctr")
        bp.set("wrap", "square")
        for ch in list(bp):
            bp.remove(ch)
        for p in txb.findall("a:p", NS):
            ppr = p.find("a:pPr", NS)
            if ppr is None:
                ppr = etree.Element(qn("a:pPr"))
                p.insert(0, ppr)
            ppr.set("algn", "l")
            ppr.attrib.pop("indent", None)
            ppr.attrib.pop("marL", None)
        sz = title_fit_size(text_of(title).replace("\n", " "), en)
        restyle_text(txb, theme, bg_final, en, size=sz, bold=True,
                     color=S.C["paper"] if dark else S.C["deep"])

    # 本文の上下の位置(題名・フッターにかからないように)
    content = [el for el in shapes if el is not title and box_of(el)]
    if content:
        top0 = (1.3 if title is not None else 0.32) * E
        bot0 = 6.95 * E
        if cover:
            top0 = 0.25 * E
        ytop = min(box_of(el)[1] for el in content)
        ybot = max(box_of(el)[1] + box_of(el)[3] for el in content)
        new_top = ytop
        if ytop < top0:
            new_top = top0
        elif title is not None and old_title_bottom is not None:
            up = old_title_bottom - Inches(S.TITLE_BOX[1] + S.TITLE_BOX[3])
            if up > 0:
                new_top = max(top0, ytop - up)
        span = ybot - ytop
        k = 1.0
        if new_top + span > bot0:
            k = (bot0 - new_top) / span if span else 1.0
        if abs(new_top - ytop) > 1000 or k < 0.999:
            for el in content:
                b = box_of(el)
                ny = new_top + (b[1] - ytop) * k
                tag = etree.QName(el).localname
                if tag == "pic":
                    nw, nh = b[2] * k, b[3] * k
                    set_box(el, [b[0] + (b[2] - nw) / 2, ny, nw, nh])
                else:
                    set_box(el, [b[0], ny, b[2], b[3] * k])
                if k < 0.97:
                    for txb in el.iter(qn("p:txBody"), qn("a:txBody")):
                        for rpr in txb.iter(qn("a:rPr"), qn("a:endParaRPr")):
                            if rpr.get("sz"):
                                rpr.set("sz", str(max(800, round(int(rpr.get("sz")) * k))))
                    for tr in el.iter(qn("a:tr")):
                        tr.set("h", str(round(int(tr.get("h")) * k)))

    # 角丸は位置を決めたあとに(高さが変わると半径の比率も変わるため)
    for el in shapes:
        if etree.QName(el).localname == "sp" and el is not title:
            round_corners(el)

    # 背景・帯・フッター
    S.set_background(slide, bg_final)
    face = S.FONT_EN if en else S.FONT_JA
    if not cover:
        bar = S.header_bar(slide)
        tree.remove(bar._element)
        tree.insert(2, bar._element)
    label = deck_label + (f" ・ {eyebrow}" if eyebrow else "")
    S.footer(slide, label, idx + 1, dark=dark, face=face)
    for el in tree.iter(qn("p:cNvPr")):
        if el.get("name") == "ds-foot":
            el.set("descr", deck_label)
    # マスターの飾りは使わない
    slide._element.set("showMasterSp", "0")


def fix_zip(path):
    """[Content_Types].xml を先頭に、フォルダの項目なし・deflate で詰め直す(PowerPoint が確実に読めるように)。"""
    with zipfile.ZipFile(path) as z:
        items = [(i.filename, z.read(i.filename)) for i in z.infolist() if not i.filename.endswith("/")]
    items.sort(key=lambda t: 0 if t[0] == "[Content_Types].xml" else 1)
    tmp = path + ".tmp"
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for n, d in items:
            z.writestr(n, d)
    os.replace(tmp, path)


def check(path):
    """図形の大きさにマイナスが無いこと・zip の形を確かめる。問題があれば一覧を返す。"""
    errs = []
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        if infos[0].filename != "[Content_Types].xml":
            errs.append("[Content_Types].xml が先頭にない")
        for i in infos:
            if i.filename.endswith("/"):
                errs.append("フォルダの項目: " + i.filename)
            if i.compress_type != zipfile.ZIP_DEFLATED:
                errs.append("deflate でない: " + i.filename)
            if i.filename.startswith("ppt/slides/slide") and i.filename.endswith(".xml"):
                x = z.read(i.filename).decode("utf-8")
                for m in re.finditer(r'<a:ext cx="(-?\d+)" cy="(-?\d+)"', x):
                    if int(m.group(1)) < 0 or int(m.group(2)) < 0:
                        errs.append(f"負の大きさ: {i.filename}")
                for m in re.finditer(r'<a:off x="(-?\d+)" y="(-?\d+)"', x):
                    if int(m.group(2)) < 0:
                        errs.append(f"上にはみ出し: {i.filename}")
    return errs


def bottom_small_texts(slide):
    H0 = slide.part.package.presentation_part.presentation.slide_height
    for el in slide.shapes._spTree:
        if etree.QName(el).localname != "sp":
            continue
        b = box_of(el)
        t = text_of(el)
        if b and t and b[1] >= 0.88 * H0 and (max_sz(el) or 12) <= 11.5 and not (el.find(".//p:cNvPr", NS).get("name") or "").startswith("ds-"):
            yield el, t


def previous_label(prs):
    for sl in prs.slides:
        for el in sl.shapes._spTree.iter(qn("p:cNvPr")):
            if el.get("name") == "ds-foot" and el.get("descr"):
                return el.get("descr")
    return None


def running_footers(prs):
    """多くのページの下端に同じ文字で出ている小さな文字(元の資料のフッター)。基準のフッターと重なるので外す。"""
    from collections import Counter
    cnt = Counter()
    for sl in prs.slides:
        cnt.update({t for _, t in bottom_small_texts(sl)})
    n = len(prs.slides)
    return {t for t, c in cnt.items() if c >= max(3, 0.4 * n)}


def deck_name_of(prs, state):
    s0 = prs.slides[0]
    best = None
    for shp in s0.shapes:
        if shp.has_text_frame and shp.text_frame.text.strip():
            ms = max_sz(shp._element) or (40 if shp.is_placeholder else 0)
            if best is None or ms > best[0]:
                best = (ms, shp.text_frame.text.strip().replace("\n", " ").replace("\v", " "))
    name = best[1] if best else ""
    return name[:48] + ("…" if len(name) > 48 else "")


def restyle(src, dst=None):
    dst = dst or src
    en = bool(re.search(r"(_EN|\.en)\.pptx$", src))
    prs = Presentation(src)
    theme = Theme(prs)
    if prs.slide_width != W:
        f = W / prs.slide_width
        for sl in prs.slides:
            materialize_placeholders(sl)
        for part in [sl._element for sl in prs.slides] + [l._element for l in prs.slide_layouts] + \
                    [m._element for m in prs.slide_masters]:
            scale_tree(part, f)
        prs.slide_width, prs.slide_height = W, H
    else:
        for sl in prs.slides:
            materialize_placeholders(sl)
    state = {"running_footer": running_footers(prs)}
    # フッターの資料名: 前回つけた名前 → 元の資料のフッター → 表紙の題名
    label = previous_label(prs)
    if not label:
        rf = sorted(state["running_footer"], key=lambda t: (t.isdigit(), len(t)))
        name = rf[0] if rf and not rf[0].isdigit() else deck_name_of(prs, state)
        label = f"{REPO} ・ {name}"
    for i, sl in enumerate(prs.slides):
        restyle_slide(sl, i, theme, en, label, state)
    theme.restyle(en)
    prs.save(dst)
    fix_zip(dst)
    errs = check(dst)
    print(("NG " if errs else "OK ") + dst, *errs[:5])
    return errs


if __name__ == "__main__":
    restyle(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
