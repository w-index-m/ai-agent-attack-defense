#!/usr/bin/env python3
"""R1–R41 の全体図(日英PNG)と一覧(日英Markdown)を作る。

    pip install cairosvg   # SVG → PNG に使う(Python 標準外はこれだけ)
    python3 docs/detection-rules/build_rules_overview.py

入力:
  - docs/detection-rules/rules.json … 図と一覧のための短い名前・分類・ログ源
  - shared/taxonomy.json            … 正式な定義(唯一の情報源)。R番号の過不足をここと照合する
出力:
  - docs/figures/detection-rules-overview.{ja,en}.svg / .png … R1–R41 の全体図
  - docs/figures/two-agent-types.{ja,en}.svg / .png          … 「2つの型」の図
  - docs/detection-rules-overview.{ja,en}.md                 … R1–R41 の一覧

図の書体: 日本語は IPAPGothic、英語は Inter(どちらも無ければ近い書体で描かれる)。
PNG は SVG を 2 倍で描いたもの。SVG も一緒に置く(書体は見る環境で変わる)。
"""
import json
import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
FIG = ROOT / "docs" / "figures"

DATA = json.loads((HERE / "rules.json").read_text(encoding="utf-8"))
TAX = json.loads((ROOT / "shared" / "taxonomy.json").read_text(encoding="utf-8"))
GROUPS = {g["id"]: g for g in DATA["groups"]}
RULES = DATA["rules"]
LOGS = DATA["logs"]

FONT = {"ja": "IPAPGothic", "en": "Inter"}
MONO = "DejaVu Sans Mono"
INK, SUB, MUTED, LINE, PAPER, MIST, AMBER, DEEP = "#16202A", "#4D5B66", "#5F6B7A", "#CFDCDC", "#FFFFFF", "#EEF4F4", "#F2A541", "#0E3B43"


def check_against_taxonomy():
    """rules.json と taxonomy.json の R 番号が過不足なく一致するか。ずれたら止める。"""
    tax = {k for k, v in TAX["detection_tags"].items() if v.get("kind") == "detection"}
    mine = {r["id"] for r in RULES}
    if tax != mine:
        print("rules.json と shared/taxonomy.json の R 番号が一致しません", file=sys.stderr)
        print("  taxonomy にだけある:", sorted(tax - mine, key=lambda s: int(s[1:])), file=sys.stderr)
        print("  rules.json にだけある:", sorted(mine - tax, key=lambda s: int(s[1:])), file=sys.stderr)
        sys.exit(1)
    bad = [r["id"] for r in RULES if r["group"] not in GROUPS or r["log"] not in LOGS]
    if bad:
        sys.exit(f"group / log の値が定義にないルール: {bad}")
    return len(mine)


N_RULES = check_against_taxonomy()
LAST = f"R{max(int(r['id'][1:]) for r in RULES)}"


def text_w(s, size):
    """文字列のおおよその幅(px)。全角は 1em、半角は 0.56em で見積もる。"""
    w = 0.0
    for ch in s:
        o = ord(ch)
        if 0x3400 <= o <= 0x9FFF or 0xFF01 <= o <= 0xFF5E:
            w += size          # 漢字・全角英数
        elif o > 0x2E7F:
            w += size * 0.86   # かな・約物(プロポーショナル書体)
        else:
            w += size * 0.62   # 半角(Inter は少し広い)
    return w


def fit(s, size, width, minimum=12):
    while size > minimum and text_w(s, size) > width:
        size -= 0.5
    return size


def t(x, y, s, size, lang, color=INK, weight="normal", anchor="start", family=None):
    fam = family or FONT[lang]
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-family="{fam}" font-size="{size:.1f}" '
            f'font-weight="{weight}" fill="{color}" text-anchor="{anchor}">{escape(s)}</text>')


def rect(x, y, w, h, fill, stroke=None, r=8, dash=False, sw=1.2):
    st = f' stroke="{stroke}" stroke-width="{sw}"' if stroke else ""
    if dash:
        st += ' stroke-dasharray="5 4"'
    return f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{r}" fill="{fill}"{st}/>'


def arrow(x1, y, x2, color=MUTED):
    return (f'<line x1="{x1}" y1="{y}" x2="{x2 - 10}" y2="{y}" stroke="{color}" stroke-width="3"/>'
            f'<polygon points="{x2},{y} {x2 - 12},{y - 7} {x2 - 12},{y + 7}" fill="{color}"/>')


def chip(x, y, w, rule, lang):
    g = GROUPS[rule["group"]]
    h = 36
    col = "#" + g["color"]
    faint = rule["gate"] == 0
    out = [rect(x, y, w, h, PAPER if not faint else "#F3F5F6", col if not faint else "#9AA5AE", r=7,
                dash=rule.get("exploratory", False) or faint, sw=1.4)]
    out.append(rect(x + 4, y + 4, 50, h - 8, col if not faint else "#9AA5AE", r=5))
    out.append(t(x + 29, y + 23.5, rule["id"], 13.5, lang, PAPER, "bold", "middle", MONO))
    name = rule[lang]
    size = fit(name, 14.5, w - 70)
    out.append(t(x + 62, y + 23.5, name, size, lang, INK))
    return "".join(out)


def group_box(x, y, w, h, g, lang, cols, ids):
    col = "#" + g["color"]
    out = [rect(x, y, w, h, "#" + g["bg"], None, r=12)]
    out.append(rect(x, y, w, 6, col, None, r=3))
    out.append(t(x + 16, y + 34, g[lang], 19, lang, col, "bold"))
    out.append(t(x + 16, y + 56, g[f"{lang}_desc"], 13, lang, SUB))
    rules = [r for r in RULES if r["id"] in ids]
    rows = -(-len(rules) // cols)
    cw = (w - 32 - (cols - 1) * 10) / cols
    for i, r in enumerate(rules):
        c, rr = divmod(i, rows)
        out.append(chip(x + 16 + c * (cw + 10), y + 72 + rr * 44, cw, r, lang))
    return "".join(out)


def ids_of(gid):
    return [r["id"] for r in sorted(RULES, key=lambda r: int(r["id"][1:])) if r["group"] == gid]


def overview_svg(lang):
    W, H = 1500, 1000
    L = {
        "ja": dict(
            title=f"検知ルール R1–{LAST} の全体像 ── どの段階を、どのログで見るか",
            sub=f"攻撃の流れ(上段)と、それとは別に守るべき対象(下段)。{N_RULES}本すべて。"
                "正式な定義は shared/taxonomy.json。",
            chain="攻撃の流れ",
            side="流れとは別に守る対象",
            corr="R6 は上のどのルールが同じ送信元・時間帯で重なったかを見て、1件の事件にまとめる",
            leg1="実線: 合成ログか一次情報で確認済み",
            leg2="点線: 未確証の探索的ルール",
            leg3="灰色: 汎用の検知条件なし(アプリ側の記録が前提)",
            foot="R1–R7 の詳しい図: r1-r7-overview.png ・ 一覧: docs/detection-rules-overview.ja.md",
        ),
        "en": dict(
            title=f"Detection rules R1–{LAST} at a glance: which stage, which log",
            sub=f"Top: the attack as it unfolds. Bottom: things to protect apart from that flow. All {N_RULES} rules. "
                "Formal definitions live in shared/taxonomy.json.",
            chain="As the attack unfolds",
            side="Protected apart from the flow",
            corr="R6 checks which of the rules above overlap on the same source and time window, and makes them one incident",
            leg1="Solid: checked on synthetic logs or primary sources",
            leg2="Dashed: exploratory, not yet confirmed",
            leg3="Grey: no generic signature (needs app-side logging)",
            foot="Detailed R1–R7 figure: r1-r7-overview.png · List: docs/detection-rules-overview.en.md",
        ),
    }[lang]
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
           rect(0, 0, W, H, "#F3F6F6", None, r=0),
           f'<rect x="0" y="0" width="{W}" height="8" fill="{AMBER}"/>',
           t(40, 58, L["title"], 28, lang, DEEP, "bold"),
           t(40, 88, L["sub"], 14.5, lang, SUB)]

    # 上段: 攻撃の流れ(4 段)
    y0 = 140
    out.append(t(40, y0 - 14, L["chain"], 14, lang, MUTED, "bold"))
    xs = [(40, 270, "recon", 1), (340, 500, "exploit", 2), (870, 290, "post", 1), (1190, 270, "out", 1)]
    # 行数は、いちばん多い段に合わせる(最低6行)。ルールが増えても枠からはみ出さないように。
    rows = max([6] + [-(-len(ids_of(gid)) // cols) for _x, _w, gid, cols in xs])
    hTop = 72 + rows * 44 + 6
    for i, (x, w, gid, cols) in enumerate(xs):
        out.append(group_box(x, y0, w, hTop, GROUPS[gid], lang, cols, ids_of(gid)))
        if i < len(xs) - 1:
            nx = xs[i + 1][0]
            out.append(arrow(x + w + 4, y0 + hTop / 2, nx - 4))

    # 下段: 流れとは別に守る対象
    y1 = y0 + hTop + 52
    out.append(t(40, y1 - 14, L["side"], 14, lang, MUTED, "bold"))
    hBot = 72 + 3 * 44 + 6
    out.append(group_box(40, y1, 960, hBot, GROUPS["ai"], lang, 3, ids_of("ai")))
    out.append(group_box(1020, y1, 440, hBot, GROUPS["infra"], lang, 1, ids_of("infra")))

    # 相関の帯
    y2 = y1 + hBot + 22
    out.append(rect(40, y2, 1420, 56, DEEP, None, r=10))
    out.append(rect(56, y2 + 10, 50, 36, AMBER, None, r=6))
    out.append(t(81, y2 + 34, "R6", 15, lang, INK, "bold", "middle", MONO))
    out.append(t(122, y2 + 35, L["corr"], fit(L["corr"], 17, 1320), lang, PAPER, "bold"))

    # 凡例
    y3 = y2 + 86
    lx = 40
    for kind, label in (("solid", L["leg1"]), ("dash", L["leg2"]), ("grey", L["leg3"])):
        fill = "#F3F5F6" if kind == "grey" else PAPER
        stroke = "#9AA5AE" if kind == "grey" else MUTED
        out.append(rect(lx, y3 - 14, 34, 20, fill, stroke, r=4, dash=kind != "solid", sw=1.4))
        out.append(t(lx + 44, y3 + 1, label, 13, lang, SUB))
        lx += 44 + text_w(label, 13) + 40
    out.append(t(40, y3 + 30, L["foot"], 12.5, lang, MUTED))
    out.append("</svg>")
    return "".join(out), W, y3 + 52


def two_types_svg(lang):
    W, H = 1500, 800
    J = lang == "ja"
    L = {
        "title": "AI攻撃エージェントの「2つの型」── このリポジトリで実際に動かしたもの" if J else
                 "Two kinds of AI attack agent, both run in this repository",
        "sub": "どちらも LLM は「次に何を試すか」を決めるだけ。実際の通信やコマンドは普通のプログラムが行う。" if J else
               "In both, the LLM only decides what to try next. Ordinary programs send the traffic and run the commands.",
    }
    cards = [
        dict(color="#2F6690", bg="#DBE8F3",
             tag="自作型(依存なし)" if J else "Built from scratch",
             name="Claude 自作エージェント PoC" if J else "Claude-built agent PoC",
             path="security-scan/claude-agent-poc/",
             flow=["LLM", "ReAct ループ" if J else "ReAct loop", "2つの道具" if J else "2 tools", "対象アプリ" if J else "Target app"],
             pts=(["プレーンな Python だけ。既存のエージェント SDK は使わない",
                   "道具は http_request(HTTPを送る)と report_finding(報告)の2つ",
                   "偵察 → 攻撃(SQLi・コマンド実行・パス走査)→ 報告まで自動",
                   "LLM はモック(オフライン)でも、Groq・NVIDIA・ローカルでも動く"] if J else
                  ["Plain Python only, no existing agent SDK",
                   "Just two tools: http_request and report_finding",
                   "Runs recon → attack (SQLi, command exec, traversal) → report",
                   "Works with a mock LLM offline, or Groq, NVIDIA, local models"]),
             rules=[("R3", "管理画面の総当たり" if J else "Enumeration burst"),
                    ("R35", "ポートスキャン(画面の偵察段階)" if J else "Port scan (GUI recon stage)"),
                    ("R1", "LLM API への通信(実LLM時)" if J else "LLM API traffic (real LLM)")]),
        dict(color="#C8433F", bg="#F6DEDD",
             tag="束ね型(MCP)" if J else "Orchestrator (MCP)",
             name="HexStrike AI",
             path="security-scan/oss-pentest-agent-hexstrike-investigation.ja.md",
             flow=["LLM", "MCP", "API サーバ" if J else "API server", "150+ ツール" if J else "150+ tools"],
             pts=(["既存の 150 以上のツール(nmap・nuclei・sqlmap 等)を種類別に登録",
                   "LLM が MCP 経由で道具を選び、サーバが実行する",
                   "任意のコマンドを実行する API を持つので、隔離して動かすのが前提",
                   "このリポジトリで起動と API の動作まで確認(2026-12-27)"] if J else
                  ["Registers 150+ existing tools (nmap, nuclei, sqlmap, ...) by category",
                   "The LLM picks tools over MCP; the server runs them",
                   "Exposes an arbitrary command API, so it must run isolated",
                   "Started and API checked in this repository (2026-12-27)"]),
             rules=[("R7", "攻撃ツールの連続起動" if J else "Many tools from one parent"),
                    ("R6", "複数ルールの相関" if J else "Correlation"),
                    ("R35", "ポートスキャン(nmap 等)" if J else "Port scan (nmap etc.)"),
                    ("R1", "LLM API への通信" if J else "LLM API traffic")]),
    ]
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
           rect(0, 0, W, H, "#F3F6F6", None, r=0),
           f'<rect x="0" y="0" width="{W}" height="8" fill="{AMBER}"/>',
           t(40, 58, L["title"], 28, lang, DEEP, "bold"),
           t(40, 88, L["sub"], 15, lang, SUB)]
    for i, c in enumerate(cards):
        x, y, w, h = 40 + i * 720, 120, 700, 620
        out.append(rect(x, y, w, h, PAPER, LINE, r=14))
        out.append(rect(x, y, w, 62, c["color"], None, r=14))
        out.append(f'<rect x="{x}" y="{y + 40}" width="{w}" height="22" fill="{c["color"]}"/>')
        out.append(t(x + 24, y + 41, c["name"], 23, lang, PAPER, "bold"))
        tw = text_w(c["tag"], 14) + 28
        out.append(rect(x + w - tw - 20, y + 17, tw, 28, PAPER, None, r=14))
        out.append(t(x + w - tw / 2 - 20, y + 36, c["tag"], 14, lang, c["color"], "bold", "middle"))
        out.append(t(x + 24, y + 88, c["path"], 12.5, lang, MUTED, family=MONO))
        # 流れの絵
        fx, fy, bw = x + 24, y + 112, 140
        for j, label in enumerate(c["flow"]):
            bx = fx + j * (bw + 24)
            out.append(rect(bx, fy, bw, 52, c["bg"], c["color"], r=8))
            out.append(t(bx + bw / 2, fy + 32, label, fit(label, 16, bw - 12), lang, INK, "bold", "middle"))
            if j < len(c["flow"]) - 1:
                out.append(arrow(bx + bw + 2, fy + 26, bx + bw + 22, c["color"]))
        # 要点
        py = y + 210
        for p in c["pts"]:
            out.append(f'<circle cx="{x + 32}" cy="{py - 5}" r="4" fill="{c["color"]}"/>')
            out.append(t(x + 46, py, p, fit(p, 16, w - 70), lang, INK))
            py += 38
        # 防御側で見えやすいルール
        ry = y + 390
        out.append(rect(x + 20, ry, w - 40, 210, MIST, None, r=10))
        out.append(t(x + 36, ry + 30, "防御側で見えやすい検知ルール" if J else "Rules most likely to see it", 16, lang, DEEP, "bold"))
        for k, (rid, name) in enumerate(c["rules"]):
            cy = ry + 46 + k * 38
            out.append(rect(x + 36, cy, 56, 28, c["color"], None, r=5))
            out.append(t(x + 64, cy + 19.5, rid, 13.5, lang, PAPER, "bold", "middle", MONO))
            out.append(t(x + 104, cy + 20, name, 15, lang, INK))
    note = ("検知ルールとの対応は設計上の見込みで、実際に検知させた結果ではありません。"
            "比べた記録: security-scan/oss-pentest-agent-hexstrike-investigation.ja.md" if J else
            "The rule mapping is a design expectation, not a measured detection. "
            "Comparison notes: security-scan/oss-pentest-agent-hexstrike-investigation.ja.md")
    out.append(t(40, 772, note, 13, lang, MUTED))
    out.append("</svg>")
    return "".join(out), W, H


def render(svg, w, h, stem):
    import cairosvg
    svg = re.sub(r'height="\d+(\.\d+)?" viewBox="0 0 (\d+) \d+(\.\d+)?"',
                 lambda m: f'height="{h:.0f}" viewBox="0 0 {m.group(2)} {h:.0f}"', svg, count=1)
    (FIG / f"{stem}.svg").write_text(svg, encoding="utf-8")
    cairosvg.svg2png(bytestring=svg.encode("utf-8"), write_to=str(FIG / f"{stem}.png"), scale=2)
    print("wrote", (FIG / f"{stem}.png").relative_to(ROOT))


GATE = {
    "ja": {3: "一次情報で裏取り", 2: "合成ログで確認", 0: "汎用の検知条件なし"},
    "en": {3: "Primary source checked", 2: "Synthetic logs", 0: "No generic signature"},
}


def markdown(lang):
    J = lang == "ja"
    other = "detection-rules-overview.en.md" if J else "detection-rules-overview.ja.md"
    lines = []
    if J:
        lines += [
            f"# 検知ルール R1–{LAST} の一覧", "",
            f"English: [`{other}`]({other})", "",
            f"このリポジトリの検知ルール {N_RULES} 本を、**どの段階の、どのログを見るか**で分けた一覧です。"
            "図・パワポと同じデータ(`docs/detection-rules/rules.json`)から作っています。",
            "正式な定義(名前の全文・出典)は [`shared/taxonomy.json`](../shared/taxonomy.json)、"
            "ルール本体(Sigma / Falco / Datadog / Elastic)と検証の詳細は "
            "[`security-scan/detections/README.md`](../security-scan/detections/README.md) にあります。", "",
            "![検知ルール R1–R41 の全体図](figures/detection-rules-overview.ja.png)", "",
            "## 読み方", "",
            "- **攻撃の流れ**: 偵察 → 既知の脆弱性の悪用 → 侵入後の足場・権限 → 攻撃基盤・外への通信。",
            "- **流れとは別に守る対象**: AI エージェント自体(指示・記憶・設定)と、DNS・証明書などの基盤。",
            "- **R6** は単独のルールではなく、ほかのルールが同じ送信元・時間帯で重なったときに 1 件の事件へ束ねる。",
            "- **確かさ**: 「一次情報で裏取り」= 元の報告や公式アドバイザリで手口を確認(Gate 3)。"
            "「合成ログで確認」= このリポジトリで作ったログで陽性・陰性を判定できることを確認(Gate 2)。"
            "どちらも、本物の環境のログでの裏取りはまだ無いものが多い。"
            "詳しくは [`security-scan/verification-gates.md`](../security-scan/verification-gates.md)。",
            "- **未確証**: 手口を真似た探索的なルール。誤検知・見逃しの度合いはまだ測っていない。",
            "- **調べるスクリプト**: SIEM が無くても、ログや版数をこのスクリプトで確認できる"
            "([`scripts/README.ja.md`](../scripts/README.ja.md))。空欄は Sigma 等のルール本体だけ。", "",
        ]
    else:
        lines += [
            f"# Detection rules R1–{LAST}", "",
            f"日本語: [`{other}`]({other})", "",
            f"All {N_RULES} detection rules in this repository, grouped by **which attack stage they watch and which log they read**. "
            "The figure, the slide deck and this page are all built from the same data (`docs/detection-rules/rules.json`).",
            "Formal definitions (full names, sources) are in [`shared/taxonomy.json`](../shared/taxonomy.json); "
            "the rule files (Sigma / Falco / Datadog / Elastic) and their verification details are in "
            "[`security-scan/detections/README.md`](../security-scan/detections/README.md).", "",
            "![Detection rules R1–R41 at a glance](figures/detection-rules-overview.en.png)", "",
            "## How to read it", "",
            "- **The attack as it unfolds**: recon → exploiting known flaws → foothold & privilege → infrastructure & outbound.",
            "- **Protected apart from the flow**: the AI agents themselves (instructions, memory, config) and core services such as DNS and certificates.",
            "- **R6** is not a standalone rule: it ties the others into one incident when they overlap on the same source and time window.",
            "- **Confidence**: \"Primary source checked\" means the technique was confirmed against the original report or official advisory (Gate 3). "
            "\"Synthetic logs\" means this repository showed the check tells positives from negatives on logs it generated (Gate 2). "
            "For most rules there is no check against real production logs yet. "
            "See [`security-scan/verification-gates.md`](../security-scan/verification-gates.md) (Japanese).",
            "- **Unconfirmed**: an exploratory rule modelled on a reported technique; false-positive and miss rates are not measured yet.",
            "- **Script**: lets you check logs or versions without a SIEM ([`scripts/README.md`](../scripts/README.md)). "
            "Blank means the rule exists only as Sigma etc.", "",
        ]
    head = ("| ルール | 何を見るか | 見るログ | 確かさ | 調べるスクリプト |" if J else
            "| Rule | What it watches | Log | Confidence | Script |")
    order = ["recon", "exploit", "post", "out", "ai", "infra", "corr"]
    for gid in order:
        g = GROUPS[gid]
        lines += [f"## {g[lang]}", "", g[f"{lang}_desc"] + ("。" if J else "."), "", head, "|---|---|---|---|---|"]
        for r in [x for x in RULES if x["group"] == gid]:
            conf = GATE[lang][r["gate"]]
            if r.get("exploratory"):
                conf += "・未確証" if J else ", unconfirmed"
            if r.get("version_only"):
                conf += "(版数の判定のみ)" if J else " (version check only)"
            sc = " / ".join(f"`{s.strip()}`" for s in r["script"].split("/")) if r["script"] else ""
            sc = sc.replace("`auto_vuln_scanner.py (sqli-lab)`", "`auto_vuln_scanner.py` (sqli-lab)")
            lines.append(f"| **{r['id']}** | {r[lang]} | {LOGS[r['log']][lang]} | {conf} | {sc} |")
        lines.append("")
    if J:
        lines += ["## 再生成", "",
                  "```bash", "pip install cairosvg", "python3 docs/detection-rules/build_rules_overview.py", "```", "",
                  "ルールを足したら、`shared/taxonomy.json` と `docs/detection-rules/rules.json` の両方に足してから再生成する"
                  "(片方だけだとスクリプトが止まって知らせる)。パワポは "
                  "`node docs/slides/build_detection_rules_overview_deck.js` で作る。", ""]
    else:
        lines += ["## Regenerating", "",
                  "```bash", "pip install cairosvg", "python3 docs/detection-rules/build_rules_overview.py", "```", "",
                  "When you add a rule, add it to both `shared/taxonomy.json` and `docs/detection-rules/rules.json`, then regenerate "
                  "(the script stops and tells you if only one has it). The slide deck is built with "
                  "`node docs/slides/build_detection_rules_overview_deck.js`.", ""]
    p = ROOT / "docs" / f"detection-rules-overview.{lang}.md"
    p.write_text("\n".join(lines), encoding="utf-8")
    print("wrote", p.relative_to(ROOT))


if __name__ == "__main__":
    FIG.mkdir(parents=True, exist_ok=True)
    for lang in ("ja", "en"):
        svg, w, h = overview_svg(lang)
        render(svg, w, h, f"detection-rules-overview.{lang}")
        svg, w, h = two_types_svg(lang)
        render(svg, w, h, f"two-agent-types.{lang}")
        markdown(lang)
