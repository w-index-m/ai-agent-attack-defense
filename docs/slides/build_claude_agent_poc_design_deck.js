// Claude自作ペンテストPoC「設計判断」解説デッキ（日英）。
//   npm i pptxgenjs
//   node docs/slides/build_claude_agent_poc_design_deck.js docs/slides/claude-agent-poc-design-decisions.ja.pptx ja
//   node docs/slides/build_claude_agent_poc_design_deck.js docs/slides/claude-agent-poc-design-decisions.en.pptx en
// 見た目は w-index-m/syslog-analyzer docs/slides/build_usage_guide_deck.js を基準に合わせている
// （pptxgenjs・LAYOUT_WIDE・アンバー帯・ティール/ディープの配色・絵→表の順）。
// 内容は docs/claude-agent-poc-design-decisions.{ja,en}.md、security-scan/claude-agent-poc/ から。
const pptxgen = require("pptxgenjs");
const OUT = process.argv[2] || "claude-agent-poc-design-decisions.ja.pptx";
const LANG = (process.argv[3] || "ja").toLowerCase();
const EN = LANG === "en";
const T = (ja, en) => (EN ? en : ja);
const F = EN ? "Segoe UI" : "メイリオ";
const MONO = "Consolas";

const C = {
  ink: "16202A", deep: "0E3B43", deep2: "12505A", paper: "FFFFFF", mist: "EEF4F4",
  amber: "F2A541", teal: "1F8A7E", red: "C8433F", blue: "2F6690", gray: "5F6B7A",
  line: "CFDCDC", mint: "D9F0EC", sand: "FCEBD2", rose: "F6DEDD", sky: "DBE8F3",
  brown: "8A5A12", slate: "3D5560", wine: "7A3330", sub: "4D5B66", pale: "C9DCDC", green: "3ECF8E",
};

const pptx = new pptxgen();
pptx.layout = "LAYOUT_WIDE"; // 13.333 x 7.5 in
pptx.title = T("Claude自作ペンテストPoC 設計ノート", "Claude-Built Pentest PoC — Design Notes");
pptx.theme = { headFontFace: F, bodyFontFace: F };
const W = 13.333;
const FOOT = T("Claude自作ペンテストPoC ・ 設計ノート", "Claude-Built Pentest PoC ・ Design Notes");
let page = 0;

function base(title, opt = {}) {
  const s = pptx.addSlide();
  page++;
  s.background = { color: opt.dark ? C.deep : C.paper };
  if (title) {
    s.addShape(pptx.ShapeType.rect, { x: 0, y: 0, w: W, h: 0.12, fill: { color: C.amber }, line: { color: C.amber } });
    s.addText(title, { x: 0.6, y: 0.3, w: W - 1.2, h: 0.78, fontFace: F, fontSize: 26, bold: true, color: opt.dark ? C.paper : C.deep, margin: 0 });
  }
  if (opt.lead) s.addText(opt.lead, { x: 0.6, y: 1.08, w: W - 1.2, h: 0.5, fontFace: F, fontSize: 14, color: opt.dark ? C.pale : C.sub, margin: 0 });
  s.addText(FOOT, { x: 0.6, y: 7.08, w: 9, h: 0.3, fontFace: F, fontSize: 9, color: opt.dark ? "8FB3B6" : C.gray, margin: 0 });
  s.addText(String(page), { x: W - 1.1, y: 7.08, w: 0.5, h: 0.3, fontFace: F, fontSize: 9, color: opt.dark ? "8FB3B6" : C.gray, align: "right", margin: 0 });
  return s;
}
function box(s, x, y, w, h, fill, line) {
  s.addShape(pptx.ShapeType.roundRect, { x, y, w, h, rectRadius: 0.1, fill: { color: fill }, line: { color: line || fill, width: 1 } });
}
function txt(s, t, x, y, w, h, o = {}) {
  s.addText(t, Object.assign({ x, y, w, h, fontFace: F, fontSize: 14, color: C.ink, margin: 0.06, valign: "top" }, o));
}
function arrow(s, x1, y1, x2, y2, color) {
  // 幅・高さが負の図形は PowerPoint が読み込めないので、反転で表す
  s.addShape(pptx.ShapeType.line, {
    x: Math.min(x1, x2), y: Math.min(y1, y2), w: Math.abs(x2 - x1), h: Math.abs(y2 - y1),
    flipH: x2 < x1, flipV: y2 < y1,
    line: { color: color || C.amber, width: 2.5, endArrowType: "triangle" },
  });
}
function card(s, x, y, w, h, head, body, color, o = {}) {
  box(s, x, y, w, h, o.fill || C.paper, o.line || C.line);
  if (color) s.addShape(pptx.ShapeType.rect, { x: x + 0.02, y: y + 0.02, w: w - 0.04, h: 0.09, fill: { color }, line: { color } });
  txt(s, head, x + 0.15, y + 0.17, w - 0.3, 0.5, { fontSize: o.hs || 15, bold: true, color: o.hc || C.ink });
  if (body) txt(s, body, x + 0.15, y + (o.by || 0.66), w - 0.3, h - (o.by || 0.66) - 0.1, { fontSize: o.bs || 12, color: o.bc || C.sub });
}
function pill(s, t, x, y, w, h, fill, tc) {
  box(s, x, y, w, h, fill, fill);
  txt(s, t, x, y, w, h, { fontSize: 12.5, bold: true, align: "center", valign: "middle", color: tc || C.paper, margin: 0.03 });
}
function terminalPic(s, x, y, w, h, lines) {
  box(s, x, y, w, h, "0F1F23", "0F1F23");
  [C.red, C.amber, C.green].forEach((c, i) => s.addShape(pptx.ShapeType.ellipse, { x: x + 0.15 + i * 0.16, y: y + 0.12, w: 0.1, h: 0.1, fill: { color: c }, line: { color: c } }));
  txt(s, lines, x + 0.14, y + 0.34, w - 0.28, h - 0.42, { fontFace: MONO, fontSize: 11.5, color: "7FC9BD" });
}
// 単純な表（ヘッダ行＋本文行）
function table(s, x, y, w, rows, colW, o = {}) {
  const rowH = o.rowH || 0.5, hFs = o.hFs || 12.5, bFs = o.bFs || 11.5;
  rows.forEach((r, ri) => {
    const head = ri === 0;
    let cx = x;
    r.forEach((cell, ci) => {
      const cw = w * colW[ci];
      s.addShape(pptx.ShapeType.rect, { x: cx, y: y + ri * rowH, w: cw, h: rowH, fill: { color: head ? C.deep : (ri % 2 ? C.mist : C.paper) }, line: { color: C.line, width: 1 } });
      txt(s, cell, cx + 0.08, y + ri * rowH, cw - 0.16, rowH, { fontSize: head ? hFs : bFs, bold: head, color: head ? C.paper : C.ink, valign: "middle", align: ci === 0 ? "left" : (o.center ? "center" : "left"), margin: 0.04 });
      cx += cw;
    });
  });
}

/* ─────────────────────────── 1. 表紙 ─────────────────────────── */
{
  const s = base(null, { dark: true });
  txt(s, T("Claude自作\nペンテストPoC", "Claude-Built\nPentest PoC"), 0.7, 1.15, 7.0, 2.2, { fontSize: EN ? 42 : 46, bold: true, color: C.paper });
  txt(s, T("「なぜこの作りにしたか」設計ノート", "Design Notes — \u201CWhy We Built It This Way\u201D"), 0.7, 3.5, 7.2, 0.7, { fontSize: 19, color: C.amber, bold: true });
  txt(s, T("2ツール駆動の最小 ReAct エージェント ／ 既存SDK不使用 ／ モックLLMでオフライン駆動",
           "A minimal two-tool ReAct agent / no existing SDK / driven offline by a mock LLM"), 0.7, 4.35, 7.4, 0.8, { fontSize: 14, color: C.pale });
  txt(s, T("security-scan/claude-agent-poc ・ 絵を先に、次に表でまとめています",
           "security-scan/claude-agent-poc ・ pictures first, then tables"), 0.7, 5.3, 7.4, 0.8, { fontSize: 12, color: "8FB3B6" });

  // 右: 脳 → 2ツール → 対象 のループ図
  box(s, 8.5, 1.5, 2.1, 1.0, C.deep2, C.amber);
  txt(s, T("脳（LLM）", "Brain (LLM)"), 8.5, 1.62, 2.1, 0.45, { fontSize: 14, bold: true, color: C.paper, align: "center" });
  txt(s, T("モック/Groq/ローカル", "mock / Groq / local"), 8.5, 2.05, 2.1, 0.4, { fontSize: 10, color: C.pale, align: "center" });
  box(s, 8.5, 3.2, 2.1, 0.75, C.amber);
  txt(s, "http_request", 8.5, 3.3, 2.1, 0.55, { fontSize: 13, bold: true, color: C.ink, align: "center", valign: "middle", margin: 0, fontFace: MONO });
  box(s, 11.0, 3.2, 1.8, 0.75, "D6E3E4", "D6E3E4");
  txt(s, T("対象アプリ\n:5000 ラボ", "Target app\n:5000 lab"), 11.0, 3.28, 1.8, 0.62, { fontSize: 11, bold: true, color: C.deep, align: "center", margin: 0 });
  box(s, 8.5, 4.55, 2.1, 0.7, C.teal);
  txt(s, "report_finding", 8.5, 4.64, 2.1, 0.5, { fontSize: 12.5, bold: true, color: C.paper, align: "center", valign: "middle", margin: 0, fontFace: MONO });
  arrow(s, 9.55, 2.5, 9.55, 3.2, C.amber);               // 脳 → tool
  arrow(s, 10.6, 3.57, 11.0, 3.57, C.amber);             // tool → 対象
  arrow(s, 11.0, 3.85, 9.6, 3.0, C.pale);                // 対象 → 脳（実レスポンス）
  arrow(s, 9.55, 2.5, 9.55, 4.55, C.teal);               // 脳 → report
  txt(s, T("①撃つ ②実レスポンス ③読む ④確証→報告", "\u2460 fire  \u2461 real response  \u2462 read  \u2463 confirm \u2192 report"), 8.5, 5.5, 4.3, 0.5, { fontSize: 10.5, color: "8FB3B6" });
}

/* ─────────────────────────── 2. 全体像 ─────────────────────────── */
{
  const s = base(T("全体像 ― 脳（LLM）と2つの手だけ", "The whole picture — a brain (LLM) and just two hands"),
    { lead: T("脳が次の一手を決め、手が本物のHTTPを撃ち、本物のレスポンスをまた読む。これを繰り返す ReAct ループ（最大10ターン）。",
              "The brain picks the next move, a hand fires a real HTTP request, the brain reads the real response — a ReAct loop (up to 10 turns).") });
  // ループ図
  box(s, 0.7, 1.9, 2.5, 1.2, C.deep2, C.amber);
  txt(s, T("脳（LLM）", "Brain (LLM)"), 0.7, 2.1, 2.5, 0.5, { fontSize: 16, bold: true, color: C.paper, align: "center" });
  txt(s, T("次のツールと引数を決める", "picks the next tool + args"), 0.7, 2.55, 2.5, 0.5, { fontSize: 11, color: C.pale, align: "center" });
  box(s, 4.3, 1.9, 2.6, 1.2, C.amber);
  txt(s, "http_request", 4.3, 2.08, 2.6, 0.5, { fontSize: 15, bold: true, color: C.ink, align: "center", fontFace: MONO });
  txt(s, T("本物のHTTPを送る", "sends real HTTP"), 4.3, 2.55, 2.6, 0.5, { fontSize: 11, color: C.slate, align: "center" });
  box(s, 8.0, 1.9, 2.5, 1.2, "D6E3E4", "9AAFB2");
  txt(s, T("対象アプリ（:5000 ラボ）", "Target app (:5000 lab)"), 8.0, 2.25, 2.5, 0.6, { fontSize: 13, bold: true, color: C.deep, align: "center", valign: "middle" });
  box(s, 4.3, 3.6, 2.6, 0.9, C.teal);
  txt(s, "report_finding", 4.3, 3.7, 2.6, 0.45, { fontSize: 14, bold: true, color: C.paper, align: "center", fontFace: MONO });
  txt(s, T("確証が取れたら終了・報告", "finish & report once confirmed"), 4.3, 4.12, 2.6, 0.35, { fontSize: 10.5, color: C.mint, align: "center" });
  arrow(s, 3.2, 2.5, 4.3, 2.5, C.amber);
  arrow(s, 6.9, 2.5, 8.0, 2.5, C.amber);
  arrow(s, 8.0, 2.95, 3.2, 2.85, C.teal);   // 対象 → 脳（実レスポンス）
  txt(s, T("実レスポンスを返す", "returns the real response"), 4.6, 3.0, 3.0, 0.3, { fontSize: 10, italic: true, color: C.teal });
  arrow(s, 2.0, 3.1, 4.3, 3.7, C.slate);     // 脳 → report
  txt(s, T("ツールはこの2つだけ。本体はプレーンPython 約260行、依存は実質 requests だけ。",
           "Only these two tools. The core is plain Python, ~260 lines, with requests as its only real dependency."), 0.7, 4.75, 10.0, 0.4, { fontSize: 12, color: C.sub });

  // 5段フロー
  const stages = T(
    ["① recon", "② 攻撃16クラス", "③ 知識グラフ", "④ キルチェーン", "⑤ レポート"],
    ["\u2460 recon", "\u2461 16 attacks", "\u2462 knowledge graph", "\u2463 kill chain", "\u2464 report"]);
  const sc = [C.blue, C.red, C.teal, C.brown, C.deep];
  stages.forEach((t, i) => {
    const x = 0.7 + i * 2.5;
    pill(s, t, x, 5.5, 2.15, 0.9, sc[i]);
    if (i < 4) arrow(s, x + 2.15, 5.95, x + 2.5, 5.95, C.gray);
  });
  txt(s, T("GUI が外側で足す一気通貫の5段（recon・可視化・レポートはループの外）",
           "Five end-to-end stages the GUI adds around the loop (recon, visualization, report live outside the loop)"), 0.7, 6.5, 12, 0.4, { fontSize: 11, color: C.gray });
}

/* ─────────────────────────── 3. 一目でわかる構成 ─────────────────────────── */
{
  const s = base(T("一目でわかる構成", "The design at a glance"),
    { lead: T("6つの判断で、この作りはできている。次ページから1つずつ「なぜ」を見ていく。",
              "Six decisions make up this design. From the next slide we look at each \u201Cwhy\u201D in turn.") });
  const items = T([
    [C.amber, "ツールは2つだけ", "http_request と report_finding。全操作を2つに絞り、端から端まで監査できる。暗黙の挙動を作らない。"],
    [C.blue, "既存SDKを使わず自作", "プレーンPython約260行・依存は requests だけ。枠組みは激軽、重いのはモデルだけ。"],
    [C.teal, "モックLLMでオフライン駆動", "ターン数で返す固定台本。APIキー不要・無料・決定的。CIでも手法学習でも同じ結果。"],
    [C.red, "誠実性ガード（背骨）", "成立/未成立は対象の実レスポンスで判定。LLMの自己申告は信じない。候補≠確証。"],
    [C.brown, "脳（LLM）は差し替え可能", "モック/Groq/ローカルOllama。学習・CI・本番で脳だけ付け替える。"],
    [C.slate, "良いとこ取りを自作", "Strix/Cairn/CAI/METATRON/PentestGPT のエッセンスを依存なしで統合。"],
  ], [
    [C.amber, "Only two tools", "http_request and report_finding. Every action narrowed to two, auditable end to end. No implicit behavior."],
    [C.blue, "No SDK; self-built", "Plain Python ~260 lines, only requests. Featherweight frame; only the model is heavy."],
    [C.teal, "Mock LLM, offline", "A fixed script by turn count. No key, free, deterministic. Same result in CI and for learning."],
    [C.red, "Honesty guard (backbone)", "Landed-or-not judged by the target's real response. Don't trust self-reports. Candidate \u2260 confirmation."],
    [C.brown, "Pluggable brain", "mock / Groq / local Ollama. Swap just the brain for learning, CI, production."],
    [C.slate, "Best-of, self-built", "Essence of Strix/Cairn/CAI/METATRON/PentestGPT, unified with no dependencies."],
  ]);
  items.forEach((v, i) => {
    const col = i % 3, row = Math.floor(i / 3);
    card(s, 0.6 + col * 4.12, 1.75 + row * 2.5, 3.95, 2.3, v[1], v[2], v[0], { bs: 12.5 });
  });
}

/* ─────────────────────────── 4. 判断① 2ツール ─────────────────────────── */
{
  const s = base(T("設計判断① ― ツールは2つだけにした", "Decision \u2460 — Give the agent only two tools"),
    { lead: T("エージェントに与えた力は2つだけ。だから「何ができるか」をコードで端から端まで追える。",
              "The agent has exactly two powers, so you can trace end to end what it can do.") });
  card(s, 0.6, 1.8, 6.0, 1.75, "http_request(method, path, params, …)",
    T("対象へ本物のHTTPを送り、本物の応答（ステータス・ヘッダ・本文抜粋）を返す。",
      "Sends a real HTTP request to the target and returns the real response (status, headers, body excerpt)."), C.amber, { hs: 14, bs: 13 });
  card(s, 6.8, 1.8, 5.9, 1.75, "report_finding(title, severity, evidence)",
    T("調査を終了し、最終報告を記録する。",
      "Ends the assessment and records the final report."), C.teal, { hs: 14, bs: 13 });
  const whys = T([
    "隠れた副作用も、暗黙のうちに走る処理もない。",
    "LLMが決めるのは「どのツールをどの引数で呼ぶか」だけ。ツールの結果（＝対象の応答）は常に本物。",
    "脳が結果を捏造する余地がない、という不変条件をここで作る。",
    "セッションが要る攻撃（IDOR/CSRF/固定）は、ツールを増やさず http_request に Session と cookies を足して対応。",
  ], [
    "No hidden side effects, nothing that runs implicitly.",
    "All the LLM decides is which tool to call with which args. The tool's result (the target's response) is always real.",
    "This establishes the invariant that the brain cannot fabricate a result.",
    "Session-based attacks (IDOR/CSRF/fixation) were handled by adding Session + cookies to http_request — not more tools.",
  ]);
  box(s, 0.6, 3.9, 12.1, 2.9, C.mist, C.line);
  txt(s, T("なぜ最小にしたか", "Why keep it minimal"), 0.8, 4.05, 11.6, 0.4, { fontSize: 15, bold: true, color: C.deep });
  txt(s, whys.map((t) => ({ text: t, options: { bullet: { indent: 18 }, breakLine: true } })), 0.9, 4.55, 11.5, 2.1, { fontSize: 13.5, color: C.ink });
}

/* ─────────────────────────── 5. 判断② 自作 × HexStrike ─────────────────────────── */
{
  const s = base(T("設計判断② ― 既存SDKを使わず自作（HexStrike との対比）", "Decision \u2461 — No SDK, self-built (vs. HexStrike)"),
    { lead: T("フレームワークは中身を隠す。監査しやすさと激軽を両立させるため、自分で数百行を書いた。",
              "A framework hides what happens. For auditability + featherweight, writing a few hundred lines yourself is faster.") });
  const rows = T([
    [T("", ""), "本PoC（Claude自作）", "HexStrike AI"],
    ["型", "依存なしの2ツール自作エージェント", "既存ツールを大量に束ねる基盤（MCP連携）"],
    ["構成", "プレーンPython 約260行 ＋ GUI", "Flask APIサーバ(約735KB) ＋ MCPエージェント(約218KB)"],
    ["ツール", "自前の http_request / report_finding の2つ", "nmap/nuclei/sqlmap/metasploit など 150+ を束ねる"],
    ["実行基盤", "対象への本物のHTTPだけ", "/api/command で任意OSコマンド実行（id → uid=0(root)）"],
    ["前提", "localhost / 許可済みのみ", "任意コマンド実行APIを公開＝隔離前提（Docker/通信制限）"],
  ], [
    ["", "This PoC (Claude-built)", "HexStrike AI"],
    ["Type", "Dependency-free two-tool self-built agent", "A platform bundling many existing tools (MCP)"],
    ["Build", "Plain Python ~260 lines + GUI", "Flask API server (~735KB) + MCP agent (~218KB)"],
    ["Tools", "Its own http_request / report_finding (two)", "Bundles 150+ (nmap/nuclei/sqlmap/metasploit …)"],
    ["Exec base", "Only real HTTP to the target", "/api/command runs arbitrary OS commands (id \u2192 uid=0(root))"],
    ["Premise", "localhost / authorized only", "Exposes an arbitrary-command API \u2192 isolation required"],
  ]);
  table(s, 0.6, 1.8, 12.1, rows, [0.12, 0.44, 0.44], { rowH: 0.7, hFs: 13, bFs: 12 });
  txt(s, T("どちらが上かではなく、「束ねる型」と「自作型」の両方を押さえた、という位置づけ。",
           "Not about which is better — the point is covering both the \u201Cbundling\u201D type and the \u201Cself-built\u201D type."), 0.6, 6.7, 12, 0.4, { fontSize: 12, bold: true, color: C.deep });
}

/* ─────────────────────────── 6. 判断③ モックLLM ─────────────────────────── */
{
  const s = base(T("設計判断③ ― まずモックLLMでオフライン駆動", "Decision \u2462 — Drive it offline with a mock LLM first"),
    { lead: T("最初から本物のLLMをつながず、ターン数で固定台本を返すOpenAI互換のモックを用意した。",
              "Instead of a real LLM first, we used an OpenAI-compatible mock that returns a fixed script by turn count.") });
  terminalPic(s, 0.6, 1.85, 6.0, 2.6,
    "turn 1 -> http_request(GET /login,\n            username=\"admin' --\")\n\nturn 2 -> report_finding(...)\n  evidence = " + T("直前の本物のtool_resultから組立", "built from the previous REAL tool_result") + "\n  (" + T("台本に正解を書かない＝捏造しない", "no answer hard-coded \u2014 never fabricated") + ")");
  const whys = T([
    ["再現性・無料・決定的", "APIキーもネットも不要。CIでも手元でも毎回同じ結果で回せる。"],
    ["手法学習に向く", "2ツールのループだけで攻撃が成立するかを、モデルの気まぐれを排して確かめられる。"],
    ["捏造させない作りの検証", "モックですら evidence は直前の本物のレスポンスから組み立てる。正解は台本に書かない。"],
  ], [
    ["Reproducible / free / deterministic", "No key, no network. Same result every time, in CI and locally."],
    ["Good for learning the method", "Verify whether an attack lands with just the two-tool loop, without the model's whims."],
    ["Verifies the no-fabrication design", "Even the mock builds evidence from the previous real response. The answer is not in the script."],
  ]);
  whys.forEach((v, i) => card(s, 6.9, 1.85 + i * 1.5, 5.8, 1.38, v[0], v[1], C.teal, { hs: 14, bs: 12, by: 0.6 }));
  box(s, 0.6, 4.7, 6.0, 1.9, C.sand, C.sand);
  txt(s, T("ただし：モック台本は :5000 ラボの固定パス向け。",
           "But: the mock script targets the fixed paths of the :5000 lab."), 0.78, 4.85, 5.7, 0.6, { fontSize: 13, bold: true, color: C.brown });
  txt(s, T("別の実アプリ（Juice Shop 等）に当てても「手法デモ」であって「確証」ではない。実アプリの確証は④へ。",
           "Pointing it at another real app (e.g. Juice Shop) is a \u201Cmethod demo,\u201D not a \u201Cconfirmation.\u201D Real-app confirmation \u2192 \u2463."), 0.78, 5.5, 5.7, 1.0, { fontSize: 12, color: C.slate });
}

/* ─────────────────────────── 7. 判断④ 候補≠確証 ─────────────────────────── */
{
  const s = base(T("設計判断④ ― 「候補 ≠ 確証」を仕組みに（いちばんの背骨）", "Decision \u2463 — Make \u201Ccandidate \u2260 confirmation\u201D a mechanism (the backbone)"),
    { lead: T("report_finding が出ても、実レスポンスが伴わなければ「未成立」と判定する。LLMの自己申告は信じない。",
              "Even if report_finding is emitted, it's \u201Cnot landed\u201D unless a real response backs it. Self-reports aren't trusted.") });
  const conds = T([
    "(a) 全応答が 4xx/5xx（該当エンドポイント無し）",
    "(b) 異なるペイロードで応答がすべて同一（同じ画面を返すだけ）",
    "(c) 無害リクエスト（ベースライン）と同一（効いていない）",
    "接続不可（status 0）＝「未成立（接続不可）」と明示し、落とさず走らせる",
  ], [
    "(a) all responses 4xx/5xx (endpoint does not exist)",
    "(b) identical across different payloads (just the same screen)",
    "(c) identical to a benign baseline (the payload had no effect)",
    "cannot connect (status 0) \u2192 explicit \u201Cnot landed,\u201D run completes instead of crashing",
  ]);
  box(s, 0.6, 1.8, 6.6, 3.0, C.rose, C.rose);
  txt(s, T("「未成立」と判定する条件", "Judged \u201Cnot landed\u201D when"), 0.78, 1.95, 6.2, 0.4, { fontSize: 15, bold: true, color: C.wine });
  txt(s, conds.map((t) => ({ text: t, options: { bullet: { indent: 16 }, breakLine: true } })), 0.9, 2.5, 6.1, 2.2, { fontSize: 12.5, color: C.ink });
  box(s, 7.4, 1.8, 5.3, 3.0, C.mist, C.line);
  txt(s, T("なぜここまでやるか", "Why go this far"), 7.58, 1.95, 5.0, 0.4, { fontSize: 15, bold: true, color: C.deep });
  txt(s, T("自動検知が出すのは候補にすぎない。手で裏が取れて初めて確証になる。曖昧にすると過検知だらけになり、防御側の時間を奪う。",
           "Automatic detection yields only candidates; a confirmation needs manual verification. Blur this and you drown in false positives, stealing the defender's time."), 7.58, 2.5, 5.0, 2.2, { fontSize: 13, color: C.sub });
  box(s, 0.6, 5.0, 12.1, 1.7, C.sand, C.sand);
  txt(s, T("実例：:5000 が別のGoサービスに占領され全404 → 正しく「全未成立」。正しいラボ(:5055)に向け直すと SQLi/cmdi=CRITICAL・traversal=HIGH で成立。",
           "Example: :5000 was occupied by a Go service, all 404 \u2192 correctly \u201Call not landed.\u201D Retargeting to the right lab (:5055) made SQLi/cmdi=CRITICAL and traversal=HIGH land."), 0.78, 5.15, 11.7, 1.0, { fontSize: 13, color: C.brown });
  txt(s, T("＝「成立の真偽は、対象の実レスポンスでのみ判定する」を地で行った例。",
           "\u2014 a live demonstration that \u201Cwhether it landed is judged solely by the target's real response.\u201D"), 0.78, 6.05, 11.7, 0.5, { fontSize: 12, bold: true, color: C.wine });
}

/* ─────────────────────────── 8. 判断④-b Juice Shop 実例 ─────────────────────────── */
{
  const s = base(T("設計判断④-b ― Juice Shop の実例（偽陽性 / 真陽性）", "Decision \u2463b — A real example on Juice Shop (false / true positive)"),
    { lead: T("「候補 ≠ 確証」が実アプリで両方起きた。候補は手で確認するまで信じない、を地で行った。",
              "Both happened on a real app. Don't trust a candidate until you've checked it by hand.") });
  const colFP = T([
    "商品検索 UNION ＝ 偽陽性だった",
    "対象: GET /rest/products/search",
    "スキャナ出力: 「候補」＋confirm by hand の注記",
    "手で確認: q=' を送っても エラーにならず正常0件",
    "結論: この版は注入不可。差分は検索語違いで0件になっただけ",
    "→ スキャナの「要手動確認」が正しかった",
  ], [
    "Product-search UNION = false positive",
    "Target: GET /rest/products/search",
    "Scanner: a \u201Ccandidate\u201D + a confirm-by-hand note",
    "By hand: sending q=' returned no error, a normal 0 results",
    "Conclusion: not injectable; the diff was just 0 hits from a different term",
    "\u2192 the scanner's \u201Cconfirm by hand\u201D note was right",
  ]);
  const colTP = T([
    "ログイン SQLi ＝ 真陽性だった",
    "対象: POST /rest/user/login",
    "ペイロード: email=admin@juice-sh.op'--",
    "効果: パスワード条件をコメントアウト",
    "結果: 管理者JWTが返り 認証バイパス成立",
    "→ JWTに管理者レコード(email/MD5/role)＝実データ抽出まで確定",
  ], [
    "Login SQLi = true positive",
    "Target: POST /rest/user/login",
    "Payload: email=admin@juice-sh.op'--",
    "Effect: comments out the password condition",
    "Result: an admin JWT returns \u2192 auth bypass lands",
    "\u2192 JWT holds the admin record (email/MD5/role) = real data extraction",
  ]);
  function colCard(x, color, mark, lines) {
    box(s, x, 1.85, 5.95, 4.6, C.mist, C.line);
    s.addShape(pptx.ShapeType.rect, { x, y: 1.85, w: 5.95, h: 0.62, fill: { color }, line: { color } });
    txt(s, mark + "  " + lines[0], x + 0.2, 1.93, 5.6, 0.5, { fontSize: 16, bold: true, color: C.paper, valign: "middle" });
    txt(s, lines.slice(1).map((t) => ({ text: t, options: { bullet: { indent: 14 }, breakLine: true, paraSpaceAfter: 6 } })), x + 0.25, 2.65, 5.5, 3.6, { fontSize: 12.5, color: C.ink });
  }
  colCard(0.6, C.red, "\u274C", colFP);
  colCard(6.8, C.teal, "\u2B55", colTP);
  txt(s, T("流れ：① モックで手法理解 → ② 実スキャンで候補検知 → ③ 手動確認で真偽判定 → ④ 実データで影響確認。",
           "Sequence: \u2460 learn with the mock \u2192 \u2461 detect a candidate \u2192 \u2462 judge by hand \u2192 \u2463 confirm impact with real data."), 0.6, 6.6, 12.1, 0.4, { fontSize: 12, bold: true, color: C.deep });
}

/* ─────────────────────────── 9. 判断⑤ 脳の差し替え ─────────────────────────── */
{
  const s = base(T("設計判断⑤ ― 脳（LLM）を差し替え可能に", "Decision \u2464 — Make the brain (LLM) pluggable"),
    { lead: T("本体はOpenAI互換。枠組みは軽いまま据え置き、重いのはモデルだけ。学習・CI・本番で脳だけ付け替える。",
              "The core is OpenAI-compatible. The frame stays light, only the model is heavy — swap just the brain for learning, CI, production.") });
  const brains = T([
    [C.teal, "モックLLM", "オフライン・無料・決定的", "デモ / CI / 手法学習"],
    [C.blue, "Groq（クラウド）", "高速・70B級", "未知の対象に適応的に探索"],
    [C.slate, "ローカル Ollama", "完全オフライン・無料・8B級でも動く", "ネットに出したくないとき"],
  ], [
    [C.teal, "Mock LLM", "offline, free, deterministic", "demo / CI / learning"],
    [C.blue, "Groq (cloud)", "fast, 70B-class", "adaptive exploration of an unknown target"],
    [C.slate, "Local Ollama", "fully offline, free, works at 8B-class", "when you don't want to hit the network"],
  ]);
  brains.forEach((v, i) => {
    const x = 0.6 + i * 4.12;
    box(s, x, 1.8, 3.95, 2.0, C.paper, C.line);
    s.addShape(pptx.ShapeType.rect, { x, y: 1.8, w: 3.95, h: 0.55, fill: { color: v[0] }, line: { color: v[0] } });
    txt(s, v[1], x + 0.15, 1.88, 3.65, 0.42, { fontSize: 16, bold: true, color: C.paper });
    txt(s, v[2], x + 0.18, 2.5, 3.6, 0.7, { fontSize: 13, color: C.ink });
    txt(s, T("用途: ", "Use: ") + v[3], x + 0.18, 3.2, 3.6, 0.5, { fontSize: 12, italic: true, color: C.sub });
  });
  const pts = T([
    ["429/503 耐性", "レート制限は Retry-After を見て待って再試行。総待機は90秒で打ち切り、ハングでなく明確に失敗させる。"],
    ["キーはURL/ログに出さない", "ブラウザからPOSTでサーバへ渡す。"],
    ["弱いモデルへの歯止め", "素のテキストで答えたら数回だけ促してから打ち切り。④の未成立判定と合わせた二重の歯止め。"],
  ], [
    ["429/503 resilience", "On rate limits, honor Retry-After and retry. Total wait capped at 90s — fails clearly instead of hanging."],
    ["Keys never in URL/logs", "Passed from the browser to the server via POST."],
    ["Guards for weak models", "If it answers in plain text, nudge a few times then stop. With \u2463's not-landed check, a double safety catch."],
  ]);
  box(s, 0.6, 4.0, 12.1, 2.75, C.mist, C.line);
  txt(s, T("実運用でつまずいた所も、ここに効く", "What we stumbled on in real use pays off here"), 0.78, 4.12, 11.6, 0.4, { fontSize: 14, bold: true, color: C.deep });
  pts.forEach((v, i) => {
    txt(s, v[0], 0.9, 4.65 + i * 0.68, 3.4, 0.6, { fontSize: 13, bold: true, color: C.brown });
    txt(s, v[1], 4.4, 4.65 + i * 0.68, 8.1, 0.65, { fontSize: 12, color: C.sub });
  });
}

/* ─────────────────────────── 10. 判断⑥ 良いとこ取り ─────────────────────────── */
{
  const s = base(T("設計判断⑥ ― OSSの「良いとこ」を依存なしで自作", "Decision \u2465 — Reimplement the \u201Cbest of\u201D OSS with no dependencies"),
    { lead: T("市販・OSSツールの考え方のエッセンスを、依存を増やさずに1つのGUIに統合した。",
              "The essence of commercial/OSS tools, reimplemented with no dependencies, unified in one GUI.") });
  const rows = T([
    ["取り込み元", "取り込んだ発想", "本PoCでの実装"],
    ["Strix", "クラス別の探索/攻撃、scan-mode(quick/deep=全16)、バナー→CVE候補", "16クラスの攻撃＋ポートスキャン(15→58)"],
    ["Cairn", "Fact-Intent 知識グラフ、実行をまたいだ蓄積、相関", "ホスト▶攻撃面▶検知▶リスク を1画面に蓄積"],
    ["CAI / METATRON / PentestGPT", "構造化レポート、OWASP/CWE対応、カバレッジ提示", "日英Markdownレポート(全クラス×OWASP×CWE)"],
  ], [
    ["Borrowed from", "The idea borrowed", "Implemented in this PoC"],
    ["Strix", "per-class recon/attack, scan-mode(quick/deep=all 16), banner\u2192CVE", "16 attack classes + port scan (15\u219258)"],
    ["Cairn", "Fact-Intent knowledge graph, cross-run accumulation, correlation", "host\u25B6surface\u25B6detection\u25B6risk on one screen"],
    ["CAI / METATRON / PentestGPT", "structured reports, OWASP/CWE mapping, coverage", "JA/EN Markdown report (all classes \u00D7 OWASP \u00D7 CWE)"],
  ]);
  table(s, 0.6, 1.8, 12.1, rows, [0.26, 0.41, 0.33], { rowH: 0.82, hFs: 12.5, bFs: 11.5 });
  box(s, 0.6, 5.3, 12.1, 1.4, C.mint, C.mint);
  txt(s, T("蓄積した事実を相関 → 複合攻撃経路（キルチェーン）を合成（事実が揃った経路のみ）",
           "Correlate accumulated facts \u2192 synthesize composite attack paths (kill chains), only where the facts are present"), 0.78, 5.42, 11.7, 0.4, { fontSize: 13, bold: true, color: C.deep });
  txt(s, T("例: SQLi UNION抽出 → 2次SQLiでDB全件 → IDORで全ユーザー機微情報 → なりすまし。根拠は実レスポンスのみ、無根拠な経路は作らない。",
           "e.g. SQLi UNION \u2192 second-order SQLi dumps the DB \u2192 IDOR reaches every user's data \u2192 impersonation. Basis is real responses only; no groundless path."), 0.78, 5.9, 11.7, 0.7, { fontSize: 12, color: C.slate });
}

/* ─────────────────────────── 11. 線引き ＋ まとめ ─────────────────────────── */
{
  const s = base(T("線引き と まとめ", "The line we draw, and the summary"),
    { lead: T("設計はやることだけでなく、やらないことでも決まる。", "Design is decided not only by what you do, but by what you don't.") });
  const dont = T([
    "攻撃は成立の証明まで（whoami/id を1回）。権限昇格・常駐・バックドアはしない。",
    "CVE層（既知RCE）は候補提示と実ツール案内のみ。能動悪用はしない。",
    "対象は localhost / RFC1918 / 許可済みのみ。",
    "非Web領域（Wireshark/Rubeus/John/Aircrack）は設計上の対象外。",
  ], [
    "Attacks go only as far as proving they land (fire whoami/id once). No escalation, persistence, or backdoor.",
    "The CVE layer (known RCEs) is candidate + real-tool guidance only. No active exploitation.",
    "Targets are localhost / RFC1918 / authorized only.",
    "The non-Web area (Wireshark/Rubeus/John/Aircrack) is out of scope by design.",
  ]);
  box(s, 0.6, 1.75, 6.1, 3.3, C.rose, C.rose);
  txt(s, T("線引き（やらないこと＝倫理境界）", "The line (what we don't do = the ethical boundary)"), 0.78, 1.9, 5.7, 0.5, { fontSize: 14.5, bold: true, color: C.wine });
  txt(s, dont.map((t) => ({ text: t, options: { bullet: { indent: 16 }, breakLine: true, paraSpaceAfter: 8 } })), 0.9, 2.5, 5.6, 2.4, { fontSize: 12.5, color: C.ink });
  const axes = T([
    "候補 ≠ 確証。候補と、実レスポンスで裏が取れた確証は別物。",
    "成立/未成立は対象の実レスポンスで判定（＝誠実性ガード）。",
    "脳（LLM）は差し替え可能。枠組みは激軽、重いのはモデルだけ。",
    "束ねる型も、自作型も押さえる（HexStrike と 本PoC）。",
  ], [
    "Candidate \u2260 confirmation. A candidate and a real-response-backed confirmation differ.",
    "Landed-or-not judged by the target's real response (the honesty guard).",
    "The brain (LLM) is pluggable. Featherweight frame; only the model is heavy.",
    "Cover both the bundling type and the self-built type (HexStrike and this PoC).",
  ]);
  box(s, 6.9, 1.75, 5.8, 3.3, C.deep, C.deep);
  txt(s, T("設計を貫く4つの軸", "Four axes running through the design"), 7.08, 1.9, 5.4, 0.5, { fontSize: 14.5, bold: true, color: C.amber });
  txt(s, axes.map((t, i) => ({ text: (i + 1) + ". " + t, options: { breakLine: true, paraSpaceAfter: 9 } })), 7.1, 2.5, 5.4, 2.4, { fontSize: 12.5, color: C.paper });
  box(s, 0.6, 5.3, 12.1, 1.4, C.mist, C.line);
  txt(s, T("2ツールだけの最小エージェントが、recon → 攻撃16 → 知識グラフ → キルチェーン → レポートまで一気通貫。",
           "A minimal two-tool agent runs end to end: recon \u2192 16 attacks \u2192 knowledge graph \u2192 kill chain \u2192 report."), 0.78, 5.45, 11.7, 0.5, { fontSize: 13, bold: true, color: C.deep });
  txt(s, T("その背骨は終始「実レスポンスでしか成立を認めない」という誠実性だった。",
           "Its backbone, throughout, was one honesty: never admit a landing except from a real response."), 0.78, 6.0, 11.7, 0.5, { fontSize: 12.5, color: C.sub });
}

pptx.writeFile({ fileName: OUT }).then((f) => console.log("wrote", f, "(" + page + " slides, lang=" + LANG + ")"));
