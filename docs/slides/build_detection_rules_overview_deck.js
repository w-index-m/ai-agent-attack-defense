// 検知ルール R1–R52 の全体像スライド(日本語・英語)を作る。
//   npm i pptxgenjs
//   node docs/slides/build_detection_rules_overview_deck.js ja docs/slides/detection-rules-overview.pptx
//   node docs/slides/build_detection_rules_overview_deck.js en docs/slides/detection-rules-overview_EN.pptx
// 見た目は syslog-analyzer の使い方スライド(docs/slides/usage-guide.ja.pptx・build_usage_guide_deck.js)が基準。
// 内容は docs/detection-rules/rules.json(図・一覧と同じデータ)と shared/taxonomy.json から。
const fs = require("fs");
const path = require("path");
const pptxgen = require("pptxgenjs");

const LANG = (process.argv[2] || "ja").toLowerCase() === "en" ? "en" : "ja";
const J = LANG === "ja";
const OUT = process.argv[3] || (J ? "detection-rules-overview.pptx" : "detection-rules-overview_EN.pptx");
const ROOT = path.resolve(__dirname, "..", "..");
const DATA = JSON.parse(fs.readFileSync(path.join(ROOT, "docs/detection-rules/rules.json"), "utf8"));
const TAX = JSON.parse(fs.readFileSync(path.join(ROOT, "shared/taxonomy.json"), "utf8"));
const GROUPS = Object.fromEntries(DATA.groups.map((g) => [g.id, g]));
const RULES = DATA.rules.slice().sort((a, b) => +a.id.slice(1) - +b.id.slice(1));
const LOGS = DATA.logs;

// taxonomy.json と過不足なく一致しているか(build_rules_overview.py と同じ検査)
{
  const tax = Object.entries(TAX.detection_tags).filter(([, v]) => v.kind === "detection").map(([k]) => k).sort();
  const mine = RULES.map((r) => r.id).sort();
  if (JSON.stringify(tax) !== JSON.stringify(mine)) {
    console.error("rules.json と shared/taxonomy.json の R 番号が一致しません");
    process.exit(1);
  }
}
const N = RULES.length;
const LAST = RULES[RULES.length - 1].id;

const C = {
  ink: "16202A", deep: "0E3B43", deep2: "12505A", paper: "FFFFFF", mist: "EEF4F4",
  amber: "F2A541", teal: "1F8A7E", red: "C8433F", blue: "2F6690", gray: "5F6B7A",
  line: "CFDCDC", sub: "4D5B66", pale: "C9DCDC", grey2: "9AA5AE",
};
const F = J ? "メイリオ" : "Calibri";
const MONO = "Consolas";
const pptx = new pptxgen();
pptx.layout = "LAYOUT_WIDE"; // 13.33 x 7.5 in
pptx.title = J ? `検知ルール R1–${LAST} の全体像` : `Detection rules R1–${LAST} at a glance`;
pptx.theme = { headFontFace: F, bodyFontFace: F };
const W = 13.333;
const FOOT = J ? `ai-agent-attack-defense ・ 検知ルール R1–${LAST} の全体像` : `ai-agent-attack-defense · Detection rules R1–${LAST}`;
let page = 0;

function base(title, opt = {}) {
  const s = pptx.addSlide();
  page++;
  s.background = { color: opt.dark ? C.deep : C.paper };
  if (title) {
    s.addShape(pptx.ShapeType.rect, { x: 0, y: 0, w: W, h: 0.12, fill: { color: C.amber }, line: { color: C.amber } });
    s.addText(title, { x: 0.6, y: 0.32, w: W - 1.2, h: 0.75, fontFace: F, fontSize: 28, bold: true, color: opt.dark ? C.paper : C.deep, margin: 0 });
  }
  if (opt.lead) s.addText(opt.lead, { x: 0.6, y: 1.05, w: W - 1.2, h: 0.5, fontFace: F, fontSize: 15, color: opt.dark ? C.pale : C.sub, margin: 0 });
  s.addText(FOOT, { x: 0.6, y: 7.05, w: 8, h: 0.3, fontFace: F, fontSize: 10, color: opt.dark ? "8FB3B6" : C.gray, margin: 0 });
  s.addText(String(page), { x: W - 1.1, y: 7.05, w: 0.5, h: 0.3, fontFace: F, fontSize: 10, color: opt.dark ? "8FB3B6" : C.gray, align: "right", margin: 0 });
  return s;
}
function box(s, x, y, w, h, fill, line, o = {}) {
  s.addShape(pptx.ShapeType.roundRect, { x, y, w, h, rectRadius: 0.12, fill: { color: fill }, line: Object.assign({ color: line || fill, width: 1 }, o.dash ? { dashType: "dash" } : {}) });
}
function txt(s, t, x, y, w, h, o = {}) {
  s.addText(t, Object.assign({ x, y, w, h, fontFace: F, fontSize: 14, color: C.ink, margin: 0.06, valign: "top" }, o));
}
function arrow(s, x1, y1, x2, y2, color) {
  // 幅・高さが負の図形は PowerPoint が読み込めないので、上向き・左向きは反転で表す
  s.addShape(pptx.ShapeType.line, {
    x: Math.min(x1, x2), y: Math.min(y1, y2), w: Math.abs(x2 - x1), h: Math.abs(y2 - y1),
    flipH: x2 < x1, flipV: y2 < y1,
    line: { color: color || C.amber, width: 3, endArrowType: "triangle" },
  });
}
function card(s, x, y, w, h, head, body, color, o = {}) {
  box(s, x, y, w, h, o.fill || C.paper, o.line || C.line);
  if (color) s.addShape(pptx.ShapeType.rect, { x: x + 0.02, y: y + 0.02, w: w - 0.04, h: 0.1, fill: { color }, line: { color } });
  txt(s, head, x + 0.15, y + 0.2, w - 0.3, 0.45, { fontSize: o.hs || 16, bold: true, color: o.hc || C.ink });
  txt(s, body, x + 0.15, y + 0.62, w - 0.3, h - 0.72, { fontSize: o.bs || 12.5, color: o.bc || C.sub });
}
function tag(s, id, x, y, color, w = 0.62, h = 0.32, fs = 12) {
  s.addShape(pptx.ShapeType.roundRect, { x, y, w, h, rectRadius: 0.06, fill: { color }, line: { color } });
  txt(s, id, x, y, w, h, { fontFace: MONO, fontSize: fs, bold: true, color: C.paper, align: "center", valign: "middle", margin: 0 });
}
// ルール1件の小さな札(全体図用)
function chip(s, r, x, y, w, h = 0.4) {
  const g = GROUPS[r.group];
  const faint = r.gate === 0;
  const col = faint ? C.grey2 : g.color;
  box(s, x, y, w, h, faint ? "F3F5F6" : C.paper, col, { dash: r.exploratory || faint });
  const th = Math.min(0.28, h - 0.08);
  tag(s, r.id, x + 0.04, y + (h - th) / 2, col, 0.46, th, 10);
  txt(s, r[LANG], x + 0.54, y + 0.01, w - 0.58, h - 0.02, { fontSize: J ? 9 : 9.5, valign: "middle", margin: 0.02 });
}
const byGroup = (gid) => RULES.filter((r) => r.group === gid);
const GATE = J ? { 3: "一次情報で裏取り", 2: "合成ログで確認", 0: "汎用の検知条件なし" }
  : { 3: "Primary source checked", 2: "Synthetic logs", 0: "No generic signature" };
function conf(r) {
  let c = GATE[r.gate];
  if (r.exploratory) c += J ? "・未確証" : ", unconfirmed";
  if (r.version_only) c += J ? "(版数のみ)" : " (version only)";
  return c;
}

// 1. 表紙
{
  const s = base(null, { dark: true });
  txt(s, J ? `検知ルール\nR1–${LAST} の全体像` : `Detection rules\nR1–${LAST} at a glance`, 0.7, 1.3, 6.6, 2.2, { fontSize: 44, bold: true, color: C.paper });
  txt(s, J ? "どの段階を、どのログで見るか。AI攻撃エージェントの「2つの型」と、ルールの確かさも"
    : "Which stage, which log. Plus the two kinds of AI attack agent, and how far each rule is verified",
    0.7, 3.6, 6.2, 0.9, { fontSize: 18, color: C.pale });
  txt(s, J ? `ai-agent-attack-defense ・ 2026年12月\n${N}本すべてを、絵を先にまとめました` : `ai-agent-attack-defense · December 2026\nAll ${N} rules, picture first`,
    0.7, 4.8, 6.4, 0.9, { fontSize: 13, color: "8FB3B6" });
  // 右の絵: 段階の箱と札の数
  const st = ["recon", "exploit", "post", "out"];
  st.forEach((gid, i) => {
    const g = GROUPS[gid], y = 1.2 + i * 1.15;
    box(s, 7.6, y, 3.4, 0.9, "D6E3E4", "D6E3E4");
    s.addShape(pptx.ShapeType.rect, { x: 7.6, y, w: 0.12, h: 0.9, fill: { color: g.color }, line: { color: g.color } });
    txt(s, g[LANG], 7.85, y + 0.08, 2.4, 0.4, { fontSize: 14, bold: true, color: C.deep });
    txt(s, byGroup(gid).map((r) => r.id).join(" "), 7.85, y + 0.45, 3.1, 0.4, { fontFace: MONO, fontSize: 10, color: C.sub, fit: "shrink" });
    if (i < st.length - 1) arrow(s, 9.3, y + 0.92, 9.3, y + 1.13);
  });
  box(s, 11.2, 1.2, 1.6, 2.2, "7A2E8A");
  txt(s, J ? "AI\nエージェント\n自体" : "AI\nagents\nthemselves", 11.2, 1.3, 1.6, 2.0, { fontSize: 13, bold: true, color: C.paper, align: "center", valign: "middle" });
  box(s, 11.2, 3.5, 1.6, 1.4, "3D5560");
  txt(s, J ? "DNS・\n証明書" : "DNS,\ncertificates", 11.2, 3.55, 1.6, 1.3, { fontSize: 13, bold: true, color: C.paper, align: "center", valign: "middle" });
  box(s, 7.6, 5.95, 5.2, 0.6, C.amber);
  txt(s, J ? "R6 が全部を1件の事件に束ねる" : "R6 ties them into one incident", 7.6, 5.95, 5.2, 0.6, { fontSize: 14, bold: true, align: "center", valign: "middle" });
}

// 2. このリポジトリは何か
{
  const s = base(J ? "このリポジトリは何か" : "What this repository is", {
    lead: J ? "出発点は Gambit Security のレポート(2026-09-22)。AI エージェントがオンライン小売に侵入した事件を、防御側から読み解いています。"
      : "It starts from the Gambit Security report (2026-09-22) on AI agents breaking into online retailers, read from the defender's side.",
  });
  const cols = [
    [C.blue, J ? `① 検知ルール ${N}本` : `1. ${N} detection rules`,
      J ? `R1–${LAST}。Sigma / Falco / Datadog / Elastic の形で、ログのどこに何が出るかを書いたもの。正式な定義は shared/taxonomy.json の1か所だけ。`
        : `R1–${LAST}, written as Sigma / Falco / Datadog / Elastic: what shows up where in which log. One formal definition, in shared/taxonomy.json.`],
    [C.teal, J ? "② 確認だけのスクリプト" : "2. Check-only scripts",
      J ? "SIEM が無くても、自分のログや版数を読んでルールに当たるかを確かめられる。攻撃や悪用の手順は入っていない。"
        : "Read your own logs or versions and see whether a rule matches, even without a SIEM. No attack or exploitation steps inside."],
    [C.red, J ? "③ 本物を動かした記録" : "3. Records of real runs",
      J ? "Strix・CAI・HexStrike など実在の AI 攻撃エージェントをサンドボックスで動かし、何が痕跡に残るかを見た記録。"
        : "Real AI attack agents (Strix, CAI, HexStrike and more) run in a sandbox, to see what traces they leave."],
  ];
  cols.forEach((c, i) => card(s, 0.6 + i * 4.1, 1.85, 3.9, 3.6, c[1], c[2], c[0], { hs: 19, bs: 14 }));
  box(s, 0.6, 5.75, 12.1, 0.9, C.mist, C.line);
  txt(s, J ? "使うのは自分が所有する、または許可を得た対象だけ。攻撃の手順や安全機構の回避方法は含みません。"
    : "Use it only on systems you own or are authorized to test. It contains no attack procedures and no ways around safety controls.",
    0.8, 5.8, 11.7, 0.8, { fontSize: 14, color: C.sub, valign: "middle" });
}

// 3. 2つの型
{
  const s = base(J ? "AI攻撃エージェントの「2つの型」" : "Two kinds of AI attack agent", {
    lead: J ? "どちらも LLM は「次に何を試すか」を決めるだけ。実際の通信やコマンドは普通のプログラムが行います。"
      : "In both, the LLM only decides what to try next. Ordinary programs send the traffic and run the commands.",
  });
  const cards = [
    [C.blue, "DBE8F3", J ? "Claude 自作エージェント PoC" : "Claude-built agent PoC", J ? "自作型(依存なし)" : "Built from scratch",
      ["LLM", J ? "ReAct ループ" : "ReAct loop", J ? "道具2つ" : "2 tools", J ? "対象アプリ" : "Target app"],
      J ? "プレーンな Python だけで作った最小のエージェント。道具は http_request(HTTP を送る)と report_finding(報告)の2つ。偵察 → 攻撃 → 報告まで自動。LLM はモックでも Groq・NVIDIA・ローカルでも動く。"
        : "A minimal agent in plain Python. Just two tools: http_request and report_finding. Runs recon → attack → report. Works with a mock LLM, or Groq, NVIDIA, local models.",
      [["R3", J ? "管理画面の総当たり" : "Enumeration burst"], ["R35", J ? "ポートスキャン" : "Port scan"], ["R1", J ? "LLM API への通信(実LLM)" : "LLM API (real LLM)"]]],
    [C.red, "F6DEDD", "HexStrike AI", J ? "束ね型(MCP)" : "Orchestrator (MCP)",
      ["LLM", "MCP", J ? "API サーバ" : "API server", J ? "150+ ツール" : "150+ tools"],
      J ? "既存の 150 以上のツール(nmap・nuclei・sqlmap 等)を登録したサーバを、LLM が MCP 経由で操る。任意コマンド実行の API を持つので隔離が前提。このリポジトリで起動と API の動作まで確認(2026-12-27)。"
        : "An LLM drives, over MCP, a server that registers 150+ existing tools (nmap, nuclei, sqlmap, ...). It has an arbitrary command API, so it must run isolated. Started and API checked here (2026-12-27).",
      [["R7", J ? "攻撃ツールの連続起動" : "Many tools from one parent"], ["R6", J ? "複数ルールの相関" : "Correlation"], ["R35", J ? "ポートスキャン(nmap 等)" : "Port scan (nmap etc.)"], ["R1", J ? "LLM API への通信" : "LLM API traffic"]]],
  ];
  cards.forEach((c, i) => {
    const x = 0.6 + i * 6.15, w = 5.95;
    box(s, x, 1.75, w, 4.92, C.paper, C.line);
    s.addShape(pptx.ShapeType.rect, { x, y: 1.75, w, h: 0.62, fill: { color: c[0] }, line: { color: c[0] } });
    txt(s, c[2], x + 0.2, 1.83, 3.7, 0.5, { fontSize: J ? 15 : 17, bold: true, color: C.paper, valign: "middle" });
    box(s, x + w - 1.95, 1.87, 1.8, 0.38, C.paper);
    txt(s, c[3], x + w - 1.95, 1.87, 1.8, 0.38, { fontSize: 11.5, bold: true, color: c[0], align: "center", valign: "middle", margin: 0 });
    c[4].forEach((f, j) => {
      const bx = x + 0.2 + j * 1.43;
      box(s, bx, 2.55, 1.2, 0.55, c[1], c[0]);
      txt(s, f, bx, 2.55, 1.2, 0.55, { fontSize: 12, bold: true, align: "center", valign: "middle", margin: 0, fit: "shrink" });
      if (j < 3) arrow(s, bx + 1.21, 2.82, bx + 1.42, 2.82, c[0]);
    });
    txt(s, c[5], x + 0.2, 3.25, w - 0.4, 1.6, { fontSize: 13, color: C.sub });
    box(s, x + 0.2, 4.85, w - 0.4, 1.75, C.mist);
    txt(s, J ? "防御側で見えやすいルール" : "Rules most likely to see it", x + 0.35, 4.9, w - 0.7, 0.35, { fontSize: 13, bold: true, color: C.deep });
    c[6].forEach((r, k) => {
      const col = k % 2, row = Math.floor(k / 2);
      tag(s, r[0], x + 0.35 + col * 2.75, 5.35 + row * 0.55, c[0]);
      txt(s, r[1], x + 1.02 + col * 2.75, 5.33 + row * 0.55, 2.0, 0.36, { fontSize: 10.5, valign: "middle" });
    });
  });
  txt(s, J ? "ルールとの対応は設計上の見込みで、実際に検知させた結果ではありません。"
    : "The rule mapping is a design expectation, not a measured detection.", 0.6, 6.75, 12, 0.3, { fontSize: 11, color: C.gray });
}

// 4. 全体図
{
  const s = base(J ? `全体図:${N}本を7つに分ける` : `The map: ${N} rules in 7 groups`, {
    lead: J ? "上段は攻撃の流れ、下段は流れとは別に守る対象。点線は未確証の探索的ルール、灰色は汎用の検知条件が無いもの。"
      : "Top: the attack as it unfolds. Bottom: things to protect apart from the flow. Dashed = exploratory, grey = no generic signature.",
  });
  const top = [["recon", 0.4, 1.85, 1], ["exploit", 2.51, 4.4, 2], ["post", 7.17, 2.75, 1], ["out", 10.18, 2.75, 1]];
  const y0 = 1.6, hTop = 3.2;
  top.forEach(([gid, x, w, cols], i) => {
    const g = GROUPS[gid];
    box(s, x, y0, w, hTop, g.bg);
    s.addShape(pptx.ShapeType.rect, { x, y: y0, w, h: 0.07, fill: { color: g.color }, line: { color: g.color } });
    txt(s, g[LANG], x + 0.08, y0 + 0.1, w - 0.16, 0.35, { fontSize: 12.5, bold: true, color: g.color });
    const rs = byGroup(gid), rows = Math.ceil(rs.length / cols), cw = (w - 0.16 - (cols - 1) * 0.08) / cols;
    // 7行以上になった段だけ、札の間隔を縮めて枠に収める(6行までは従来どおり 0.445)。
    const step = Math.min(0.445, (hTop - 0.55) / rows), chipH = Math.min(0.4, step - 0.045);
    rs.forEach((r, k) => chip(s, r, x + 0.08 + Math.floor(k / rows) * (cw + 0.08), y0 + 0.5 + (k % rows) * step, cw, chipH));
    if (i < top.length - 1) arrow(s, x + w + 0.02, y0 + hTop / 2, top[i + 1][1] - 0.02, y0 + hTop / 2, C.gray);
  });
  const y1 = 4.92, hB = 1.6;
  [["ai", 0.4, 8.4, 3], ["infra", 8.95, 3.98, 1]].forEach(([gid, x, w, cols]) => {
    const g = GROUPS[gid];
    box(s, x, y1, w, hB, g.bg);
    s.addShape(pptx.ShapeType.rect, { x, y: y1, w, h: 0.07, fill: { color: g.color }, line: { color: g.color } });
    txt(s, g[LANG], x + 0.08, y1 + 0.08, w - 0.16, 0.3, { fontSize: 12, bold: true, color: g.color });
    const rs = byGroup(gid), rows = Math.ceil(rs.length / cols), cw = (w - 0.16 - (cols - 1) * 0.08) / cols;
    rs.forEach((r, k) => chip(s, r, x + 0.08 + Math.floor(k / rows) * (cw + 0.08), y1 + 0.38 + (k % rows) * 0.41, cw));
  });
  box(s, 0.4, 6.6, 12.53, 0.4, C.deep);
  tag(s, "R6", 0.5, 6.65, "C98A2E", 0.5, 0.3, 11);
  txt(s, J ? "R6 は、上のルールが同じ送信元・時間帯で重なったときに、1件の事件にまとめる" : "R6 makes one incident when the rules above overlap on the same source and time window",
    1.1, 6.6, 11.7, 0.4, { fontSize: 12.5, bold: true, color: C.paper, valign: "middle" });
}

// 5〜. グループごとの表
const groupSlides = [
  ["recon", J ? "偵察:攻撃の前の下調べを見る" : "Recon: watching the look-around before the attack"],
  ["exploit", J ? "既知の脆弱性の悪用:公開済み CVE を突く入口" : "Exploiting known flaws: ways in through published CVEs"],
  ["post", J ? "侵入後の足場・権限:入ったあとに居座る・広げる" : "Foothold & privilege: staying in and spreading"],
  ["out", J ? "攻撃基盤・外への通信:AI への問い合わせ・指令・持ち出し" : "Infrastructure & outbound: AI calls, commands, data going out"],
  ["ai", J ? "AI エージェント自体が狙われる" : "Attacks on the AI agents themselves"],
  ["infra", J ? "基盤の信頼性:DNS・証明書・BIND" : "Core services: DNS, certificates, BIND"],
];
const LEADS = {
  recon: J ? "R3 は Web の管理画面への総当たり、R35 はネットワーク上のポートスキャン。R7(ツールの起動)とは別に、受ける側で見えるもの。"
    : "R3 is brute force against web admin paths; R35 is a port scan on the network. Both are seen on the receiving side, unlike R7 (tool launches).",
  exploit: J ? "AI エージェントに限らず悪用されている実在の脆弱性。多くはクラッシュやバージョンで見るので、まず版数の確認スクリプトで当たりを付ける。"
    : "Real flaws exploited by AI agents and humans alike. Many are seen through crashes or versions, so start with the version-check scripts.",
  post: J ? "Gambit 型の連鎖の中心(R2・R5・R7)と、Web シェル・カーネル・IDE 拡張の足場づくり。"
    : "The core of the Gambit-style chain (R2, R5, R7), plus footholds via web shells, the kernel and IDE extensions.",
  out: J ? "サーバが本来話さない相手(LLM API・チャット・暗号資産取引所・webhook)への通信。R1 は最も安定した観測点。"
    : "Traffic from servers to parties they normally never talk to (LLM APIs, chat, crypto exchanges, webhooks). R1 is the steadiest signal.",
  ai: J ? "AI が読んだ内容・記憶ファイル・設定を乗っ取られる側。R11 はアプリ側でツール呼び出しを記録していないと見えない。"
    : "The agent's instructions, memory and config being hijacked. R11 is only visible if the app logs its tool calls.",
  infra: J ? "AI 特有ではないが、侵入の土台になる名前解決と証明書の信頼。ブラウザ以外の TLS クライアントは更新が遅れやすい。"
    : "Not AI-specific, but DNS and certificate trust underpin every break-in. TLS clients other than browsers tend to update late.",
};
// 1枚に収まる行数を超えるグループ(既知の脆弱性の悪用は R45–R50 の追加で 19 行)は、複数枚に分ける。
const MAX_ROWS = 11;
groupSlides.forEach(([gid, title]) => {
  const g = GROUPS[gid];
  const all = byGroup(gid);
  if (gid === "recon") all.push(RULES.find((r) => r.id === "R6"));
  const pages = [];
  for (let i = 0; i < all.length; i += MAX_ROWS) pages.push(all.slice(i, i + MAX_ROWS));
  pages.forEach((rs, pi) => {
  const s = base(pages.length > 1 ? `${title} (${pi + 1}/${pages.length})` : title, { lead: LEADS[gid] });
  const head = (J ? ["ルール", "何を見るか", "見るログ", "確かさ", "調べるスクリプト"] : ["Rule", "What it watches", "Log", "Confidence", "Script"])
    .map((t) => ({ text: t, options: { bold: true, color: C.paper, fill: { color: g.color } } }));
  const rowH = rs.length > 8 ? 0.38 : 0.5;
  const fs = rs.length > 8 ? 11 : 13;
  const rows = [head].concat(rs.map((r, i) => {
    const fill = { color: i % 2 ? C.mist : C.paper };
    const rc = r.group === "corr" ? C.ink : (r.gate === 0 ? C.grey2 : g.color);
    return [
      { text: r.id, options: { bold: true, color: rc, fontFace: MONO, fill } },
      { text: r[LANG], options: { fill } },
      { text: LOGS[r.log][LANG], options: { fill, color: C.sub } },
      { text: conf(r), options: { fill, color: r.exploratory || r.gate === 0 ? "8A2B28" : C.sub } },
      { text: r.script || "—", options: { fill, fontFace: MONO, fontSize: fs - 3, color: C.sub } },
    ];
  }));
  s.addTable(rows, {
    x: 0.6, y: 1.75, w: 12.1, colW: [0.75, 3.35, 2.45, 2.55, 3.0], rowH,
    fontFace: F, fontSize: fs, color: C.ink, valign: "middle",
    border: { type: "solid", pt: 0.75, color: C.line }, margin: 0.05,
  });
  if (gid === "recon") {
    // 注記は表の下に置く(行が増えても重ならないよう、表の高さから位置を決める)
    txt(s, J ? "R6(相関)は単独のルールではなく、ほかのルールの重なりを見る。ここでは見やすさのため偵察の表に並べた。"
      : "R6 (correlation) is not a standalone rule; it looks at how the others overlap. Listed here only for convenience.",
      0.6, 1.75 + rowH * (rs.length + 1) + 0.2, 12.1, 0.5, { fontSize: 12, color: C.gray });
  }
  });
});

// 11. 確かさの見方
{
  const s = base(J ? "「確かさ」の見方" : "How to read \"confidence\"", {
    lead: J ? "このリポジトリの検証の段階(security-scan/verification-gates.md)を、ルールの表では3つの言葉で書いています。"
      : "The rule tables use three plain labels for this repository's verification stages (security-scan/verification-gates.md).",
  });
  const cnt = (f) => RULES.filter(f).length;
  const cards = [
    [C.teal, J ? "一次情報で裏取り" : "Primary source checked", "Gate 3", cnt((r) => r.gate === 3),
      J ? "元の報告・公式アドバイザリで手口を確認し、スクリプトを合成ログでも動かした。" : "Technique confirmed against the original report or official advisory; script also run on synthetic logs."],
    [C.blue, J ? "合成ログで確認" : "Synthetic logs", "Gate 2", cnt((r) => r.gate === 2),
      J ? "このリポジトリで作ったログで、陽性・陰性を正しく判定できることを確かめた。" : "This repository showed the check tells positives from negatives on logs it generated."],
    [C.grey2, J ? "汎用の検知条件なし" : "No generic signature", "Gate 0", cnt((r) => r.gate === 0),
      J ? "アプリ側でツール呼び出しを記録していないと見えない(R11)。" : "Visible only if the app logs its own tool calls (R11)."],
  ];
  cards.forEach((c, i) => {
    const x = 0.6 + i * 4.1;
    box(s, x, 1.85, 3.9, 3.0, C.paper, C.line);
    s.addShape(pptx.ShapeType.rect, { x: x + 0.02, y: 1.87, w: 3.86, h: 0.1, fill: { color: c[0] }, line: { color: c[0] } });
    txt(s, c[1], x + 0.15, 2.05, 2.6, 0.45, { fontSize: 17, bold: true });
    txt(s, String(c[3]), x + 2.7, 1.98, 1.05, 0.7, { fontSize: 32, bold: true, color: c[0], align: "right" });
    txt(s, c[2], x + 0.15, 2.5, 2.0, 0.35, { fontFace: MONO, fontSize: 12, color: C.gray });
    txt(s, c[4], x + 0.15, 2.95, 3.6, 1.8, { fontSize: 13.5, color: C.sub });
  });
  box(s, 0.6, 5.1, 12.1, 1.6, C.mist, C.line, { dash: true });
  txt(s, J ? `未確証(点線)は ${cnt((r) => r.exploratory)} 本` : `${cnt((r) => r.exploratory)} rules are unconfirmed (dashed)`, 0.8, 5.2, 11.7, 0.4, { fontSize: 16, bold: true, color: "8A2B28" });
  txt(s, J ? "報告された手口を真似た探索的なルールで、誤検知・見逃しの度合いはまだ測っていない。どのルールも、本物の環境のログでの裏取りはまだ無いものが多い。"
    : "Exploratory rules modelled on a reported technique; false-positive and miss rates are not measured yet. For most rules there is no check against real production logs yet.",
    0.8, 5.65, 11.7, 0.95, { fontSize: 13.5, color: C.sub });
}

// 12. どこから読むか
{
  const s = base(J ? "どこから読むか" : "Where to start", {
    lead: J ? "やりたいことから入口を選びます。どれもリポジトリの中のファイルです。" : "Pick the entry point by what you want to do. All are files in the repository.",
  });
  const rows = (J ? [
    ["何が起きたか・未検証のことを知る", "security-scan/security-summary.ja.md"],
    ["全ルールと必要なログを見る", "docs/detection-rules-overview.ja.md"],
    ["SIEM なしで自分のログ・版数を確かめる", "scripts/README.ja.md"],
    ["スキャン結果をブラウザで仕分ける", "vuln_triage.html"],
    ["攻撃連鎖の段ごとに守り方を見る", "security-scan/defense-playbook.ja.md"],
    ["実際に何を、どう試したかを見る", "docs/verification-status.ja.md"],
    ["ルール本体(Sigma 等)を見る", "security-scan/detections/"],
  ] : [
    ["Know what happened and what is unverified", "security-scan/security-summary.en.md"],
    ["See every rule and the log it needs", "docs/detection-rules-overview.en.md"],
    ["Check your own logs / versions without a SIEM", "scripts/README.md"],
    ["Triage scanner output in the browser", "vuln_triage.html"],
    ["Defend step by step along the chain", "security-scan/defense-playbook.en.md"],
    ["See what was actually tested, and how", "docs/verification-status.en.md"],
    ["Read the rule files (Sigma etc.)", "security-scan/detections/"],
  ]);
  rows.forEach((r, i) => {
    const y = 1.8 + i * 0.6;
    s.addShape(pptx.ShapeType.ellipse, { x: 0.7, y: y + 0.07, w: 0.38, h: 0.38, fill: { color: C.amber }, line: { color: C.amber } });
    txt(s, String(i + 1), 0.7, y + 0.07, 0.38, 0.38, { fontSize: 13, bold: true, align: "center", valign: "middle", margin: 0 });
    txt(s, r[0], 1.3, y, 5.6, 0.52, { fontSize: 15, valign: "middle" });
    box(s, 7.0, y + 0.04, 5.7, 0.44, C.mist, C.line);
    txt(s, r[1], 7.1, y + 0.04, 5.5, 0.44, { fontFace: MONO, fontSize: 12, color: C.deep2, valign: "middle" });
  });
  txt(s, J ? "この資料は docs/detection-rules/rules.json から作っています。ルールを足したら shared/taxonomy.json と rules.json の両方に足し、build_rules_overview.py とこのスクリプトを再実行。"
    : "Built from docs/detection-rules/rules.json. When you add a rule, add it to both shared/taxonomy.json and rules.json, then rerun build_rules_overview.py and this script.",
    0.6, 6.15, 12.1, 0.7, { fontSize: 11.5, color: C.gray });
}

// 書き出し: [Content_Types].xml を先頭に、フォルダの項目なし・すべて deflate で zip し直す
// (基準どおり。PowerPoint が読めない形を避ける)
(async () => {
  const JSZip = require("jszip");
  const buf = await pptx.write({ outputType: "nodebuffer" });
  const src = await JSZip.loadAsync(buf);
  const names = Object.keys(src.files).filter((n) => !src.files[n].dir).sort((a, b) =>
    (a === "[Content_Types].xml" ? -1 : b === "[Content_Types].xml" ? 1 : a.localeCompare(b)));
  const out = new JSZip();
  for (const n of names) out.file(n, await src.files[n].async("nodebuffer"), { createFolders: false });
  const data = await out.generateAsync({ type: "nodebuffer", compression: "DEFLATE", compressionOptions: { level: 9 } });
  fs.writeFileSync(OUT, data);
  console.log("wrote", OUT);
})();
