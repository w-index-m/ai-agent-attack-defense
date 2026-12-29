// 見た目は基準(syslog-analyzer の使い方スライド)にそろえる: このスクリプトで作ったあと
// `python3 docs/slides/restyle_deck.py <出力.pptx>` をかける(docs/slides/README.md の「見た目の基準」)。
const pptxgen = require("pptxgenjs");
const React = require("react");
const ReactDOMServer = require("react-dom/server");
const sharp = require("sharp");
const fa = require("react-icons/fa");
const path = require("path");
// Theme helper from the authoring environment's pptx skill. Set PPTX_APPLY_THEME to its path to use it;
// without it the deck is still written, with Office's stock theme colors.
let applyTheme = null;
if (process.env.PPTX_APPLY_THEME) ({ applyTheme } = require(process.env.PPTX_APPLY_THEME));

const THEME = {
  name: "AI Era Defense",
  headFontFace: "Calibri",
  bodyFontFace: "Calibri",
  colors: {
    dk1: "1A1F2B", lt1: "FFFFFF", dk2: "16223A", lt2: "EEF2F7",
    accent1: "E4572E", accent2: "E39B2D", accent3: "1F8A7E",
    accent4: "3D5A80", accent5: "6B7A8F", accent6: "9FD3EA",
    hlink: "1F8A7E", folHlink: "6B7A8F",
  },
};
const HEX = THEME.colors;
const OUT = path.join(__dirname, "ai-era-attack-defense_EN.pptx");

async function icon(name, color, size = 256) {
  const svg = ReactDOMServer.renderToStaticMarkup(React.createElement(fa[name], { color: "#" + color, size: String(size) }));
  const buf = await sharp(Buffer.from(svg)).png().toBuffer();
  return "image/png;base64," + buf.toString("base64");
}

(async () => {
  const pres = new pptxgen();
  pres.layout = "LAYOUT_16x9";
  pres.title = "Preparing a company for attacks in the AI era";
  pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
  const C = pres.SchemeColor;

  pres.defineSlideMaster({
    title: "DARK_TITLE",
    background: { color: C.text2 },
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 1.2, w: 6.6, h: 1.5, fontSize: 34, bold: true, color: C.background1, valign: "bottom", align: "left", margin: 0 }, text: "" } },
      { placeholder: { options: { name: "body", type: "body", x: 0.6, y: 2.9, w: 6.6, h: 1.0, fontSize: 16, color: C.accent6, valign: "top", align: "left", margin: 0 }, text: "" } },
    ],
  });
  pres.defineSlideMaster({
    title: "CONTENT",
    background: { color: C.background1 },
    margin: [0.5, 0.5, 0.5, 0.5],
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: 0.5, y: 0.28, w: 8.3, h: 0.7, fontSize: 22, bold: true, color: C.text2, valign: "middle", align: "left", margin: 0 }, text: "" } },
      { text: { text: "Preparing a company for attacks in the AI era", options: { x: 0.5, y: 5.25, w: 5, h: 0.25, fontSize: 9, color: C.accent5, margin: 0 } } },
    ],
    slideNumber: { x: 9.0, y: 5.25, w: 0.5, h: 0.25, fontSize: 9, color: C.accent5, align: "right" },
  });

  const W = HEX.lt1;
  const ic = {};
  for (const [k, n, c] of [
    ["shield", "FaShieldAlt", HEX.accent6], ["bolt", "FaBolt", W], ["eye", "FaEye", W], ["robot", "FaRobot", W],
    ["search", "FaSearch", W], ["clock", "FaClock", W], ["globe", "FaGlobeAsia", W], ["stairs", "FaRandom", W],
    ["door", "FaDoorOpen", W], ["patch", "FaTools", W], ["lock", "FaUserLock", W], ["key", "FaKey", W],
    ["radar", "FaSatelliteDish", W], ["brain", "FaBrain", W], ["check", "FaUserCheck", W],
    ["server", "FaServer", W], ["user", "FaUserSecret", W], ["fire", "FaFire", W], ["warn", "FaExclamationTriangle", W],
    ["list", "FaClipboardList", W], ["flask", "FaFlask", W],
  ]) ic[k] = await icon(n, c);

  const circleIcon = (s, key, x, y, d, fill) => {
    s.addShape(pres.shapes.OVAL, { x, y, w: d, h: d, fill: { color: fill }, line: { color: fill }, objectName: "icon circle" });
    const p = d * 0.24;
    s.addImage({ data: ic[key], x: x + p, y: y + p, w: d - 2 * p, h: d - 2 * p, objectName: "icon" });
  };
  const num = (s, n, x, y, d, fill, fs) => {
    s.addShape(pres.shapes.OVAL, { x, y, w: d, h: d, fill: { color: fill }, line: { color: fill }, objectName: "number circle" });
    s.addText(String(n), { x, y, w: d, h: d, fontSize: fs || Math.round(d * 30), bold: true, color: C.background1, align: "center", valign: "middle", isTextBox: true, margin: 0 });
  };
  const card = (s, x, y, w, h, fill, name) => s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: fill }, rectRadius: 0.08, objectName: name });
  const txt = (s, t, o) => s.addText(t, Object.assign({ isTextBox: true, margin: 0, valign: "top", color: C.text1 }, o));
  const content = (sec, title) => {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: sec });
    s.addText(title, { placeholder: "title" });
    return s;
  };
  const bl = (arr, o = {}) => arr.map((t, i) => ({ text: t, options: Object.assign({ bullet: true }, o, i < arr.length - 1 ? { breakLine: true } : {}) }));
  const th = (t) => ({ text: t, options: { bold: true, color: C.background1, fill: { color: C.text2 }, fontSize: 11, valign: "middle" } });
  const td = (t, o = {}) => ({ text: t, options: Object.assign({ fontSize: 10.5, color: C.text1, fill: { color: C.background1 }, valign: "middle" }, o) });
  const tdz = (t, o = {}) => td(t, Object.assign({ fill: { color: C.background2 } }, o));
  const SEC = { bg: "Background: what changed", seven: "Seven things a company should watch", r35: "R35: port scan detection", fw: "IPA, OWASP and CISSP mappings", end: "Summary" };

  // ===== 1 Title =====
  pres.addSection({ title: SEC.bg });
  let s = pres.addSlide({ masterName: "DARK_TITLE", sectionTitle: SEC.bg });
  s.addText("Preparing a company\nfor attacks in the AI era", { placeholder: "title" });
  s.addText("Seven things to watch, and R35 port scan detection", { placeholder: "body" });
  s.addImage({ data: ic.shield, x: 7.55, y: 1.45, w: 1.9, h: 1.9, objectName: "shield icon" });
  txt(s, "From the ai-agent-attack-defense repository  |  December 2026", { x: 0.6, y: 4.5, w: 7, h: 0.35, fontSize: 12, color: C.background2, valign: "middle" });
  s.addNotes("Offensive AI agents are now used in real intrusions. This talk covers what a company should watch first, built around seven items and R35, a detection rule for port scans. The material comes from the research notes in my ai-agent-attack-defense repository on GitHub. No attack procedures are covered.");

  // ===== 2 Key messages =====
  s = content(SEC.bg, "Three takeaways");
  const km = [
    ["bolt", C.accent1, "Same techniques, new speed and scale", "AI agents run reconnaissance and exploitation faster and wider than people. Assume a newly disclosed flaw will be targeted, whoever you are"],
    ["shield", C.accent3, "Reduce, patch, notice", "Shrink what is reachable from outside, patch edge devices first, and make reconnaissance such as port scans visible"],
    ["check", C.accent4, "People verify AI verdicts", "Your own AI tools are attack surface. Never decide on an AI assessment's \"no issue\" alone"],
  ];
  km.forEach(([k, col, h, b], i) => {
    const x = 0.5 + i * 3.08;
    card(s, x, 1.25, 2.84, 3.55, C.background2, "message card " + (i + 1));
    circleIcon(s, k === "shield" ? "server" : k, x + 0.25, 1.48, 0.7, col);
    txt(s, h, { x: x + 0.25, y: 2.35, w: 2.4, h: 0.8, fontSize: 15, bold: true, color: C.text2 });
    txt(s, b, { x: x + 0.25, y: 3.2, w: 2.4, h: 1.5, fontSize: 13, color: C.text1 });
  });
  s.addNotes("Three conclusions up front. First, the techniques themselves are the familiar ones; what changed is speed and scale. Second, preparation rests on three pillars: shrink what is visible from outside, patch edge devices quickly, and notice reconnaissance. Third, the AI you use yourself is attack surface too, and a person has to verify AI assessment results.");

  // ===== 3 What changed =====
  s = content(SEC.bg, "What changed: familiar techniques at machine speed");
  const stats = [
    ["< 10 hours", C.accent1, "An AI-assisted intrusion of a scale that usually takes about two weeks", "Unit 42, 2026-09"],
    ["Seconds", C.accent2, "How quickly autonomous attack frameworks move to the next stage (seconds to tens of seconds)", "GTIG/Mandiant, 2026-10-30"],
    ["Fresh flaws", C.accent4, "LLMs automate patch diffing, so known flaws are weaponized quickly", "GTIG, 2026-11-17 (summary)"],
  ];
  stats.forEach(([big, col, lab, src], i) => {
    const x = 0.5 + i * 3.08;
    card(s, x, 1.2, 2.84, 2.55, C.background2, "stat card " + (i + 1));
    txt(s, big, { x: x + 0.2, y: 1.38, w: 2.45, h: 0.8, fontSize: 28, bold: true, color: col, valign: "middle" });
    txt(s, lab, { x: x + 0.2, y: 2.25, w: 2.45, h: 1.0, fontSize: 12, color: C.text1 });
    txt(s, src, { x: x + 0.2, y: 3.32, w: 2.45, h: 0.3, fontSize: 10, color: C.accent5 });
  });
  card(s, 0.5, 3.95, 9.0, 0.75, C.text2, "stealth note");
  circleIcon(s, "eye", 0.68, 4.06, 0.52, C.accent3);
  txt(s, "Speed costs stealth: these tools leave many traces in traffic and code, so there is room to notice. They still reach their goals (GTIG, November)", { x: 1.38, y: 3.99, w: 7.95, h: 0.67, fontSize: 12, color: C.background1, valign: "middle" });
  txt(s, "Figures and claims are as stated in each report and transcribed by the repository; they were not independently verified", { x: 0.5, y: 4.83, w: 9.0, h: 0.3, fontSize: 10, color: C.accent5 });
  s.addNotes("Unit 42 reported an AI-assisted intrusion finished in under 10 hours, work that would normally take several red teams about two weeks, using more than 50 ATT&CK techniques. GTIG and Mandiant describe autonomous frameworks advancing to the next stage in bursts of seconds to tens of seconds, and the November report points to LLM-driven patch diffing that weaponizes newly disclosed flaws quickly. Speed leaves more traces, so there are chances to detect. The key point is that detection alone does not stop them. Only the summary of the November report could be read, so that item is marked as based on the summary.");

  // ===== 4 Why outside surface =====
  s = content(SEC.bg, "Attackers start with what is visible from outside");
  const why = [
    ["search", "Cheap to probe, no login needed", "Open ports, version banners, admin pages and exposed files are visible to anyone (JPCERT/CC)"],
    ["clock", "Hit new flaws before they are patched", "The version visible from outside is the first thing they want (GTIG, November)"],
    ["globe", "Untargeted and wide", "Not just online shops: library catalogs and university booking sites too (Macnica)"],
    ["stairs", "No line between probing and attacking", "Recon shifts to checking admin pages and backups, then to SQL injection attempts (Scutum)"],
  ];
  why.forEach(([k, h, b], i) => {
    const y = 1.2 + i * 0.95;
    circleIcon(s, k, 0.5, y + 0.05, 0.6, C.accent1);
    txt(s, h, { x: 1.3, y, w: 4.9, h: 0.36, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
    txt(s, b, { x: 1.3, y: y + 0.38, w: 4.9, h: 0.5, fontSize: 11.5, color: C.text1 });
  });
  card(s, 6.55, 1.2, 2.95, 3.7, C.text2, "inference callout");
  txt(s, [
    { text: "Inference", options: { fontSize: 11, bold: true, color: C.accent2, breakLine: true } },
    { text: "\"We're not worth targeting\" is no reason to put defenses off", options: { fontSize: 15, bold: true, color: C.background1, breakLine: true } },
    { text: " ", options: { fontSize: 8, breakLine: true } },
    { text: "Attackers running AI at volume look for weak spots, not for particular companies", options: { fontSize: 12, color: C.accent6 } },
  ], { x: 6.8, y: 1.45, w: 2.5, h: 3.3 });
  s.addNotes("Attackers start by probing from outside because it is cheap, needs no login, and lets them hit new flaws before they are patched. In Japan, Macnica reported indiscriminate targeting that reaches beyond online shops to library catalogs and university booking sites. In traffic that Scutum identified as an AI agent, the activity moved step by step from recon to checking admin pages and backups, then to SQL injection attempts. The statement on the right is an inference from these cases, not a case itself.");

  // ===== 5 First look x where to defend =====
  s = content(SEC.bg, "What attackers look at first, and where to defend");
  const rows5 = [
    ["Open ports (DB, admin)", "Perimeter firewall", "DB reachable only from app servers; admin ports never exposed. R35 notices scans"],
    ["Server version banners", "Server config, operations", "Remove version strings. Hiding does not fix the flaw; patching does"],
    ["Admin-looking URLs", "Perimeter (VPN, IP limits), auth", "Behind VPN or IP limits, plus MFA. R3 notices enumeration"],
    [".env, .git, backups", "Where files sit on the server", "Keep them out of the web root. If exposed, reissue the credentials"],
    ["Public app APIs", "App authorization, rate limits", "Authorize every request server-side. Checked by hand"],
  ];
  const tbl5 = [[th("What is seen"), th("Where to defend"), th("How to defend and notice")]].concat(rows5.map((r, i) => {
    const f = i % 2 ? tdz : td;
    return [f(r[0], { bold: true, color: C.text2 }), f(r[1]), f(r[2])];
  }));
  s.addTable(tbl5, { x: 0.5, y: 1.15, w: 9.0, colW: [2.25, 2.05, 4.7], rowH: 0.5, border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "first look table" });
  const layers = [["Perimeter", C.accent4], ["Server and app config", C.accent5], ["Monitoring", C.accent3], ["Operations", C.accent2]];
  txt(s, "Four layers", { x: 0.5, y: 4.4, w: 1.4, h: 0.45, fontSize: 11, bold: true, color: C.text2, valign: "middle" });
  layers.forEach(([t, col], i) => {
    const x = 1.95 + i * 1.9;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 4.4, w: 1.78, h: 0.45, fill: { color: col }, line: { color: col }, rectRadius: 0.2, objectName: "layer chip " + (i + 1) });
    txt(s, t, { x, y: 4.4, w: 1.78, h: 0.45, fontSize: 11, bold: true, color: C.background1, align: "center", valign: "middle" });
  });
  s.addNotes("For each thing attackers look at first, this maps which layer defends it. The four layers are the perimeter, server and app configuration, monitoring and detection, and operations. Close open ports at the perimeter, and use R35 to notice the scans that still arrive. Removing version strings is fine, but hiding does not remove the flaw, so patching is what counts. Put admin pages behind VPN or IP limits with MFA. Keep config files and backups out of the web root. For API authorization flaws the repository has no tool or detection rule yet, so they have to be checked by hand.");

  // ===== 6 What defenders can see =====
  s = content(SEC.bg, "At first, defenders see only their own logs");
  const vis = [
    ["1", C.accent1, "Inbound traces", "Recon and web attacks from outside", ["Bursts of requests", "Spikes in 404 and 403", "Outside access to admin pages"], "R3, R35"],
    ["2", C.accent2, "Activity on a foothold", "After intrusion, on your servers", ["Traffic to LLM APIs (R1)", "Privileged containers (R2)", "Rapid tool launches (R7)"], "R1, R2, R4, R5, R7"],
    ["3", C.accent4, "Your own agents", "Agents used in-house", ["Approval and scope", "Execution logs", "Permissions and sub-agents"], "G1 to G6"],
  ];
  vis.forEach(([n, col, h, sub, items, rules], i) => {
    const x = 0.5 + i * 3.08;
    card(s, x, 1.15, 2.84, 2.75, C.background2, "visibility card " + n);
    num(s, n, x + 0.2, 1.32, 0.5, col, 16);
    txt(s, h, { x: x + 0.82, y: 1.3, w: 1.9, h: 0.32, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
    txt(s, sub, { x: x + 0.82, y: 1.62, w: 1.95, h: 0.28, fontSize: 10, color: C.accent5, valign: "middle" });
    txt(s, bl(items), { x: x + 0.2, y: 2.05, w: 2.5, h: 1.2, fontSize: 11.5, paraSpaceAfter: 3 });
    txt(s, rules, { x: x + 0.2, y: 3.42, w: 2.5, h: 0.32, fontSize: 11, bold: true, color: col, valign: "middle" });
  });
  card(s, 0.5, 4.08, 9.0, 0.95, C.text2, "visibility note");
  circleIcon(s, "warn", 0.68, 4.29, 0.52, C.accent1);
  txt(s, [
    { text: "LLM traffic from the attacker's infrastructure is invisible to you.", options: { bold: true, breakLine: true } },
    { text: "With a local LLM, R1 never fires either. So the first place to look is the logs of what is reachable from outside (R3, R35)", options: {} },
  ], { x: 1.38, y: 4.12, w: 7.95, h: 0.87, fontSize: 12, color: C.background1, valign: "middle" });
  s.addNotes("It matters not to confuse what is visible where. While you are only being attacked from outside, all you see is your own server and firewall logs. The attacker's LLM traffic leaves their infrastructure, so you cannot see it. Rules like R1 work only after a foothold exists, or when you run agents in-house. That makes R3, and R35 covered later, the first observation points. The R numbers are this repository's own labels.");

  // ===== 6b Detection rules at a glance =====
  s = content(SEC.bg, "Detection rules at a glance (R1–R7)");
  const ruleRows = [["R1", "Server hosts contacting an external LLM API", "Proxy logs", "After a foothold"], ["R2", "A privileged, raw-socket or host-network container starting", "Host audit log (auditd)", "After a foothold"], ["R3", "Probing admin-style paths (one source, over 30 responses of 401/403/404 in a minute)", "Web and WAF access logs", "Incoming"], ["R4", "Server hosts contacting a messaging API (Telegram, Discord, Slack, Signal): possible remote control", "Proxy logs", "After a foothold"], ["R5", "A new cron or systemd persistence entry", "File change logs", "After a foothold"], ["R7", "One parent process launching attack tools in quick succession (5 or more kinds in 5 minutes)", "Process start logs", "After a foothold"]];
  const tbl6b = [[th("Rule"), th("What it notices"), th("Log to watch"), th("Stage")]].concat(ruleRows.map(([r, w, l, st], i) => {
    const f = i % 2 ? tdz : td;
    const stCol = st === "Incoming" ? C.accent1 : C.accent2;
    return [f(r, { bold: true, color: C.text2, fontSize: 12 }), f(w, { fontSize: 9.5 }), f(l, { fontSize: 9.5 }), f(st, { fontSize: 9.5, bold: true, color: stCol })];
  }));
  s.addTable(tbl6b, { x: 0.5, y: 1.12, w: 9.0, colW: [0.7, 4.85, 2.05, 1.4], rowH: [0.36, 0.44, 0.44, 0.5, 0.5, 0.44, 0.5], border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "rule table" });
  txt(s, "There is no R6. R32 (writes to an agent's persistent memory) is on slide 12, and R35 (port scans) on slides 13–15. The repository has rules up to R57; only the ones that appear in this deck are listed here. Tune the thresholds to your own logs", { x: 0.5, y: 4.48, w: 9.0, h: 0.55, fontSize: 9.5, color: C.accent5, valign: "top" });
  s.addNotes("This is a quick reference for the detection rules that appear in this deck. The R numbers are the detection rule numbers in this repository. Only R3 shows up while you are being probed from outside, in web and WAF access logs. R1, R2, R4, R5 and R7 appear after one of your servers has already become a foothold. R1 is traffic to an external LLM API and R4 is traffic to messaging APIs such as Telegram or Discord; servers should not be making either. R2 is a privileged container starting, R5 is a cron or systemd persistence entry, and R7 is one parent process launching attack tools one after another, which is how AI agents behave. There is no R6. R32 and R35 each have their own slides.");

  // ===== 7 Seven items overview (dark) =====
  pres.addSection({ title: SEC.seven });
  s = pres.addSlide({ sectionTitle: SEC.seven });
  s.background = { color: HEX.dk2 };
  txt(s, "Seven things a company should watch", { x: 0.5, y: 0.35, w: 9.0, h: 0.6, fontSize: 26, bold: true, color: C.background1, valign: "middle" });
  const seven = [
    ["Inventory what is reachable from outside and close what you don't need", C.accent1],
    ["Patch fast, edge devices first", C.accent1],
    ["Isolate admin panels and require MFA", C.accent2],
    ["Keep secrets out of public locations", C.accent2],
    ["Make reconnaissance visible and keep logs", C.accent3],
    ["Review your own AI use", "4F7CAC"],
    ["Don't take your own AI assessment at face value", "4F7CAC"],
  ];
  seven.forEach(([t, col], i) => {
    const colN = i < 4 ? 0 : 1, row = i < 4 ? i : i - 4;
    const x = 0.5 + colN * 4.6, y = 1.2 + row * 0.85;
    num(s, i + 1, x, y, 0.55, col, 18);
    txt(s, t, { x: x + 0.72, y, w: 3.75, h: 0.55, fontSize: 13.5, bold: true, color: C.background1, valign: "middle" });
  });
  txt(s, [
    { text: "Reduce (1-4)", options: { color: C.accent2, bold: true } },
    { text: "   Notice (5)", options: { color: "4FC3B4", bold: true } },
    { text: "   Your AI (6, 7)", options: { color: C.accent6, bold: true } },
  ], { x: 5.1, y: 3.95, w: 4.4, h: 0.4, fontSize: 12 });
  txt(s, "The order is partly an inference. Set it to fit your own exposure and business (defense playbook key points, 2026-12-12)", { x: 0.5, y: 4.85, w: 9.0, h: 0.35, fontSize: 10, color: C.background2 });
  s.addNotes("These are the seven items at the top of the defense playbook. Items 1 to 4 reduce what can be attacked, item 5 is about noticing, and items 6 and 7 concern your own AI. The order is a guide drawn from the repository's research and is not optimal for every company. We will go through them two at a time.");

  // ===== 8 Items 1-2 =====
  s = content(SEC.seven, "1, 2  Shrink the outside surface and patch the edge first");
  card(s, 0.5, 1.15, 4.3, 3.85, C.background2, "item 1 card");
  num(s, 1, 0.72, 1.32, 0.55, C.accent1, 18);
  txt(s, "Inventory and close what you don't need", { x: 1.42, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl([
    "List open ports, admin panels, VPN appliances and public APIs",
    "Attacking agents start with nmap and ffuf recon (Strix ships both)",
    "Check with netcheck, the repo's own read-only exposure checker",
    "Make sure vCenter, ESXi and similar consoles are not reachable",
  ]), { x: 0.72, y: 2.05, w: 3.9, h: 2.8, fontSize: 12, paraSpaceAfter: 6 });
  card(s, 5.2, 1.15, 4.3, 3.85, C.background2, "item 2 card");
  num(s, 2, 5.42, 1.32, 0.55, C.accent1, 18);
  txt(s, "Decide the patch order in advance", { x: 6.12, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  const order = ["Internet-facing devices (VPN, FW, admin)", "Flaws exploitable without authentication", "Flaws with public exploit code"];
  order.forEach((t, i) => {
    const y = 2.05 + i * 0.52;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 5.42, y, w: 3.86, h: 0.42, fill: { color: C.background1 }, line: { color: "D5DCE6", width: 0.75 }, rectRadius: 0.06, objectName: "order " + (i + 1) });
    txt(s, `(${i + 1}) ${t}`, { x: 5.55, y, w: 3.65, h: 0.42, fontSize: 11, color: C.text2, valign: "middle", bold: i === 0 });
  });
  txt(s, bl([
    "Internal-only devices come after",
    "Per-device interim measures when you can't patch yet (source limits, disabling the feature, blocking rules)",
    "Set your own target days and measure (the report gives no number)",
  ]), { x: 5.42, y: 3.68, w: 3.9, h: 1.25, fontSize: 11, paraSpaceAfter: 3 });
  s.addNotes("Item 1 is inventorying what is visible from outside. Attacking agents start with nmap and ffuf recon, so look at the same things yourself first. The repository uses netcheck, a home-made tool that only checks what is reachable. Item 2 is patch speed. Based on the summary of the GTIG report, the guide is: internet-facing devices first, then flaws exploitable without authentication, then flaws with public exploit code. The report gives no specific number of days, so set and measure your own target.");

  // ===== 9 Items 3-4 =====
  s = content(SEC.seven, "3, 4  Keep admin panels and secrets out of reach");
  card(s, 0.5, 1.15, 4.3, 3.85, C.background2, "item 3 card");
  num(s, 3, 0.72, 1.32, 0.55, C.accent2, 18);
  txt(s, "Isolate admin panels and require MFA", { x: 1.42, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl([
    "Put them behind VPN or IP restrictions",
    "Admin products such as BI tools were targeted in Japanese advisories",
  ]), { x: 0.72, y: 2.05, w: 3.9, h: 1.0, fontSize: 12, paraSpaceAfter: 6 });
  card(s, 0.72, 3.25, 3.86, 1.55, C.background1, "otp pitfall");
  circleIcon(s, "warn", 0.88, 3.4, 0.45, C.accent1);
  txt(s, [
    { text: "Pitfall", options: { bold: true, color: C.accent1, breakLine: true } },
    { text: "If one-time passwords are stored in plaintext in the DB, MFA can be bypassed", options: { color: C.text1 } },
  ], { x: 1.48, y: 3.38, w: 3.0, h: 1.3, fontSize: 11.5 });
  card(s, 5.2, 1.15, 4.3, 3.85, C.background2, "item 4 card");
  num(s, 4, 5.42, 1.32, 0.55, C.accent2, 18);
  txt(s, "Keep secrets out of public locations", { x: 6.12, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl([
    "Exposed .env files, configs and backups also appear in Japanese advisories",
    "Keep them out of the web root and delete what you don't need",
    "Scan repositories, history included, with gitleaks",
  ]), { x: 5.42, y: 2.05, w: 3.9, h: 1.65, fontSize: 12, paraSpaceAfter: 6 });
  card(s, 5.42, 3.8, 3.86, 1.0, C.text2, "rotate keys");
  circleIcon(s, "key", 5.58, 4.04, 0.5, C.accent2);
  txt(s, "Don't just delete a found key: revoke and reissue it", { x: 6.25, y: 3.85, w: 2.9, h: 0.9, fontSize: 12, bold: true, color: C.background1, valign: "middle" });
  s.addNotes("Item 3 is admin panels: put them behind VPN or IP restrictions and require MFA. In the breach the repository followed, though, one stage of the attack chain had one-time passwords stored in plaintext in the database, which made MFA meaningless. Item 4 is secrets. Config files and backups reachable from the web are a pattern Japanese advisories have also described. Deleting the file is not enough for a found key: revoke it and issue a new one.");

  // ===== 10 Item 5 =====
  s = content(SEC.seven, "5  Notice recon and set a time to containment");
  num(s, 5, 0.5, 1.15, 0.55, C.accent3, 18);
  txt(s, "Three signals to watch", { x: 1.2, y: 1.15, w: 3.5, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  const sig = [
    ["R35", "Port scan", "One source hits over 50 distinct ports in 60 s"],
    ["R3", "Admin path enumeration", "Over 30 401/403/404s from one source in 1 min"],
    ["R7", "Rapid offensive-tool launches", "One parent starts 5+ kinds of tools in 5 min"],
  ];
  sig.forEach(([r, h, b], i) => {
    const y = 1.85 + i * 1.0;
    card(s, 0.5, y, 4.3, 0.88, C.background2, "signal " + r);
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.65, y: y + 0.19, w: 0.85, h: 0.5, fill: { color: i === 0 ? C.accent1 : C.accent3 }, line: { color: i === 0 ? C.accent1 : C.accent3 }, rectRadius: 0.1, objectName: "rule chip" });
    txt(s, r, { x: 0.65, y: y + 0.19, w: 0.85, h: 0.5, fontSize: 14, bold: true, color: C.background1, align: "center", valign: "middle" });
    txt(s, h, { x: 1.65, y: y + 0.08, w: 3.05, h: 0.34, fontSize: 12.5, bold: true, color: C.text2, valign: "middle" });
    txt(s, b, { x: 1.65, y: y + 0.42, w: 3.1, h: 0.42, fontSize: 10.5, color: C.text1, valign: "middle" });
  });
  card(s, 5.2, 1.15, 4.3, 3.85, C.text2, "response card");
  txt(s, "Detection alone doesn't stop them (GTIG/Mandiant). Decide in advance:", { x: 5.42, y: 1.3, w: 3.9, h: 0.6, fontSize: 12.5, bold: true, color: C.accent6 });
  const resp = [
    ["Small automatic actions, pre-approved", "Revoke suspect sessions and short-lived credentials, briefly block the host's egress. Only easily reversed steps"],
    ["Actions that wait for a person", "Disabling accounts, isolating hosts, production network changes. Name approvers and contacts"],
    ["Target time", "Set detection-to-first-action time per signal and measure it in drills"],
  ];
  resp.forEach(([h, b], i) => {
    const y = 2.0 + i * 0.98;
    txt(s, [
      { text: h, options: { bold: true, color: C.background1, breakLine: true } },
      { text: b, options: { color: C.background2, fontSize: 10.5 } },
    ], { x: 5.42, y, w: 3.9, h: 0.92, fontSize: 12 });
  });
  s.addNotes("Item 5 is noticing reconnaissance. R35 covers port scans from outside, R3 covers enumeration of admin paths, and R7 covers offensive tools launched one after another after an intrusion. The numbers are the rules' defaults and are meant to be tuned to your environment. GTIG and Mandiant point out that against machine-speed attacks, detection and blocking are separate functions, and detection alone does not stop the attacker reaching the goal. So pre-approve small automatic actions that are easy to undo, and have high-impact actions wait for a person's approval.");

  // ===== 11 Items 6-7 =====
  s = content(SEC.seven, "6, 7  Your own AI is attack surface, and only one input");
  card(s, 0.5, 1.15, 4.3, 3.85, C.background2, "item 6 card");
  num(s, 6, 0.72, 1.32, 0.55, C.accent4, 18);
  txt(s, "Review your own AI use", { x: 1.42, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  const ai6 = [
    ["key", "Plaintext API keys in AI dev-tool config files"],
    ["brain", "Poisoning of an agent's persistent memory such as CLAUDE.md (R32)"],
    ["robot", "Permissions given to agents: approval, scope and logging (G1 to G6)"],
  ];
  ai6.forEach(([k, t], i) => {
    const y = 2.1 + i * 0.92;
    circleIcon(s, k, 0.72, y, 0.5, C.accent4);
    txt(s, t, { x: 1.38, y: y - 0.08, w: 3.25, h: 0.7, fontSize: 12, color: C.text1, valign: "middle" });
  });
  card(s, 5.2, 1.15, 4.3, 3.85, C.background2, "item 7 card");
  num(s, 7, 5.42, 1.32, 0.55, C.accent4, 18);
  txt(s, "Don't trust AI assessments blindly", { x: 6.12, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, "2 of 5 runs", { x: 5.42, y: 2.0, w: 3.9, h: 0.7, fontSize: 30, bold: true, color: C.accent1, valign: "middle" });
  txt(s, "A small (3B) model dismissed real OS command injection and path traversal as \"false positives\" (the repo's AI-SAST trial)", { x: 5.42, y: 2.72, w: 3.9, h: 0.95, fontSize: 11, color: C.text1 });
  txt(s, bl([
    "Never accept \"no vulnerability\" alone; compare with rule-based findings",
    "A person makes the final call and records why (NISC, 2026-11-05, says the same)",
  ]), { x: 5.42, y: 3.75, w: 3.9, h: 1.15, fontSize: 11.5, paraSpaceAfter: 4 });
  s.addNotes("Item 6 is your own AI use. Check for API keys left in plaintext in AI dev-tool configs, for other processes writing to the memory files an agent reads every session, and for how much permission agents are given. Item 7 is how to treat AI assessments. When the repository ran AI-assisted static analysis against a practice app with known answers, a small model dismissed real vulnerabilities as false positives in 2 of 5 runs. So never accept an AI's \"no issue\" alone; a person makes the final call and records the basis. NISC's guidance for businesses says the same; that point is based on a summary from a screenshot.");

  // ===== 12 R35 diagram =====
  pres.addSection({ title: SEC.r35 });
  s = content(SEC.r35, "R35: noticing the port scan itself");
  // zones
  s.addShape(pres.shapes.RECTANGLE, { x: 0.5, y: 1.15, w: 2.9, h: 2.95, fill: { color: C.background2 }, line: { color: C.background2 }, objectName: "internet zone" });
  txt(s, "Internet", { x: 0.65, y: 1.22, w: 2.6, h: 0.3, fontSize: 10.5, color: C.accent5 });
  s.addShape(pres.shapes.RECTANGLE, { x: 4.4, y: 1.15, w: 5.1, h: 2.95, fill: { color: "E3F2EF" }, line: { color: "E3F2EF" }, objectName: "internal zone" });
  txt(s, "Your network", { x: 6.4, y: 1.22, w: 2.9, h: 0.3, fontSize: 10.5, color: C.accent3, align: "right" });
  circleIcon(s, "user", 1.2, 2.1, 0.9, C.accent1);
  txt(s, "Scanning IP\n(nmap, masscan, etc.)", { x: 0.55, y: 3.12, w: 2.2, h: 0.6, fontSize: 10.5, color: C.text2, align: "center" });
  // firewall
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 3.55, y: 1.35, w: 0.7, h: 2.55, fill: { color: C.text2 }, line: { color: C.text2 }, rectRadius: 0.08, objectName: "firewall" });
  s.addImage({ data: ic.fire, x: 3.68, y: 1.5, w: 0.44, h: 0.44, objectName: "firewall icon" });
  txt(s, "Firewall", { x: 3.55, y: 2.05, w: 0.7, h: 1.7, fontSize: 10.5, bold: true, color: C.background1, align: "center", vert: "vert270" });
  // server + ports
  circleIcon(s, "server", 8.45, 2.1, 0.9, C.accent3);
  txt(s, "Public server", { x: 8.1, y: 3.12, w: 1.6, h: 0.3, fontSize: 10.5, color: C.text2, align: "center" });
  const ports = [":22", ":80", ":443", ":3306", ":8080", "…"];
  ports.forEach((p, i) => {
    const y = 1.48 + i * 0.4;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 6.95, y, w: 0.95, h: 0.3, fill: { color: C.background1 }, line: { color: C.accent3, width: 0.75 }, rectRadius: 0.05, objectName: "port " + p });
    txt(s, p, { x: 6.95, y, w: 0.95, h: 0.3, fontSize: 10.5, color: C.text2, align: "center", valign: "middle" });
    s.addShape(pres.shapes.LINE, { x: 2.1, y: Math.min(2.55, y + 0.15), w: 4.85, h: Math.abs(y + 0.15 - 2.55), flipV: y + 0.15 < 2.55, line: { color: C.accent1, width: 1.25, endArrowType: "triangle" }, objectName: "scan arrow " + i });
  });
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 4.45, y: 1.25, w: 2.0, h: 0.42, fill: { color: C.background1 }, line: { color: C.accent1, width: 1 }, rectRadius: 0.06, objectName: "log label" });
  txt(s, "← R35 counts this log", { x: 4.45, y: 1.25, w: 2.0, h: 0.42, fontSize: 11, bold: true, color: C.accent1, align: "center", valign: "middle" });
  card(s, 0.5, 4.25, 9.0, 0.85, C.text2, "r35 condition");
  txt(s, [
    { text: "Alert when one source IP connects to more than 50 distinct destination ports within 60 seconds", options: { bold: true, color: C.background1, breakLine: true } },
    { text: "Repeat connections to the same port count once. These are defaults; tune them to your normal traffic", options: { color: C.accent6, fontSize: 11 } },
  ], { x: 0.75, y: 4.3, w: 8.6, h: 0.75, fontSize: 13, valign: "middle" });
  s.addNotes("R35 aggregates firewall or connection logs per source IP and alerts on any source that connects to more than 50 distinct destination ports within 60 seconds. It looks at port scanning itself, the long-standing behavior of mechanically probing for open ports and running services. Strix ships nmap, so AI agent recon shows up here too. It is a generic rule not tied to any campaign, added on December 9, 2026.");

  // ===== 13 R35 fills the gap =====
  s = content(SEC.r35, "R35 fills a gap in existing detection");
  const tbl13 = [
    [th("Mechanism"), th("What it sees"), th("Log source")],
    [td("netcheck", { bold: true }), td("Your own check of your assets (self-assessment)"), td("- (you probe from outside)")],
    [tdz("R7", { bold: true }), tdz("Launch of scanning tools"), tdz("Process logs on a compromised host")],
    [td("R3", { bold: true }), td("Enumeration of admin web paths"), td("Web and WAF access logs")],
    [tdz("R35", { bold: true, color: C.accent1 }), tdz("The port connections themselves", { bold: true }), tdz("Firewall and connection logs", { bold: true })],
  ];
  s.addTable(tbl13, { x: 0.5, y: 1.15, w: 5.2, colW: [1.0, 2.25, 1.95], rowH: 0.55, border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "gap table" });
  txt(s, "Until R35, no rule looked at the connections that reach the scanned side", { x: 0.5, y: 4.05, w: 5.2, h: 0.55, fontSize: 11.5, bold: true, color: C.text2 });
  txt(s, "Sigma and Datadog versions (no Falco or Elastic)   MITRE ATT&CK: T1595, T1046", { x: 0.5, y: 4.65, w: 5.2, h: 0.4, fontSize: 10, color: C.accent5 });
  card(s, 6.0, 1.15, 3.5, 3.9, "1E2430", "terminal");
  txt(s, "Run on a synthetic log (2026-12-13)", { x: 6.18, y: 1.27, w: 3.2, h: 0.3, fontSize: 10.5, bold: true, color: C.accent6 });
  txt(s, [
    { text: "$ python3 port_scan_burst_check.py \\", options: { breakLine: true } },
    { text: "    --log-path conn.jsonl", options: { breakLine: true } },
    { text: " ", options: { breakLine: true } },
    { text: "Found an R35-like pattern in", options: { breakLine: true } },
    { text: "1 (source IP, time window):", options: { breakLine: true } },
    { text: " ", options: { breakLine: true } },
    { text: "[R35] 203.0.113.50", options: { color: "FF8A65", breakLine: true } },
    { text: "59 distinct destination ports", options: { color: "FF8A65" } },
  ], { x: 6.18, y: 1.7, w: 3.2, h: 2.4, fontSize: 10, color: "D8E1EA", fontFace: "Courier New" });
  txt(s, "Output translated from the tool's Japanese. Repeat 80/443 traffic from another source is not flagged", { x: 6.18, y: 4.25, w: 3.2, h: 0.65, fontSize: 10.5, color: C.background2 });
  s.addNotes("The repository already had three things related to port scanning. netcheck is a tool for checking your own assets; it does not notice outside scans. R7 sees the launch of scanning tools in process logs on a host that is already compromised. R3 covers web path enumeration. No rule looked at the connections that reach the scanned side, and R35 fills that gap. On the right is a run on a synthetic log made for this deck. It caught 59 distinct ports from one source and did not flag the legitimate traffic. The addresses are documentation example addresses.");

  // ===== 14 R35 caveats =====
  s = content(SEC.r35, "Deploying R35: caveats and what was verified");
  card(s, 0.5, 1.15, 4.3, 3.85, C.background2, "false positive card");
  circleIcon(s, "warn", 0.72, 1.32, 0.55, C.accent2);
  txt(s, "Likely false positives", { x: 1.42, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl([
    "Authorized vulnerability scanners and monitoring",
    "NAT gateways and load balancers",
    "Internal IT service discovery tools",
  ]), { x: 0.72, y: 2.05, w: 3.9, h: 1.15, fontSize: 12, paraSpaceAfter: 4 });
  txt(s, [
    { text: "What to do", options: { bold: true, color: C.text2, breakLine: true } },
    { text: "Allowlist those sources or tune the threshold. Start with alerts only, then blocking with human approval, then limited auto-blocking", options: {} },
  ], { x: 0.72, y: 3.25, w: 3.9, h: 1.0, fontSize: 11.5 });
  txt(s, "Inference: slow scans spread across many sources are hard to see in per-source counts", { x: 0.72, y: 4.3, w: 3.9, h: 0.6, fontSize: 10.5, color: C.accent5 });
  card(s, 5.2, 1.15, 4.3, 3.85, C.text2, "verified card");
  circleIcon(s, "flask", 5.42, 1.32, 0.55, C.accent3);
  txt(s, "What was verified", { x: 6.12, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.background1, valign: "middle" });
  const ver = [
    ["Done", C.accent3, "Synthetic log: 1 scan detected, 0 false positives on legitimate traffic (Gate 2)"],
    ["Not yet", C.accent1, "Validation on real firewall or NetFlow logs"],
    ["N/A", C.accent5, "A generic rule not based on a specific campaign, so no match against a real incident (Gate 3)"],
  ];
  ver.forEach(([tag, col, t], i) => {
    const y = 2.1 + i * 0.95;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 5.42, y, w: 0.8, h: 0.38, fill: { color: col }, line: { color: col }, rectRadius: 0.08, objectName: "status " + tag });
    txt(s, tag, { x: 5.42, y, w: 0.8, h: 0.38, fontSize: 10.5, bold: true, color: C.background1, align: "center", valign: "middle" });
    txt(s, t, { x: 6.35, y: y - 0.03, w: 3.0, h: 0.85, fontSize: 11, color: C.background1 });
  });
  s.addNotes("Caveats for deployment. Sources that legitimately connect to many ports, such as your scheduled scanners, monitoring, NAT gateways and load balancers, look the same, so allowlist them or tune the threshold. Jumping straight to automatic blocking can take your own services down, so start with alerts only. To be clear about what was verified: testing went only as far as synthetic logs, not real firewall logs. The point about slow scans spread across sources being hard to see is an inference from how the rule works.");

  // ===== 15 IPA 10 threats 2026 =====
  pres.addSection({ title: SEC.fw });
  s = content(SEC.fw, "IPA's 10 Major Threats 2026 and this deck's seven items");
  const IPC = { 1: C.accent1, 2: C.accent1, 3: C.accent2, 4: C.accent2, 5: C.accent3, 6: "4F7CAC", 7: "4F7CAC" };
  card(s, 0.5, 1.08, 5.75, 3.6, C.background2, "ipa list card");
  txt(s, "10 Major Information Security Threats 2026 [organizations]", { x: 0.66, y: 1.13, w: 4.4, h: 0.32, fontSize: 11.5, bold: true, color: C.text2, valign: "middle" });
  txt(s, "Items", { x: 5.0, y: 1.13, w: 1.15, h: 0.32, fontSize: 9.5, bold: true, color: C.accent5, valign: "middle", align: "center" });
  const ipa = [
    [1, "Damage from ransomware attacks", [1, 2, 5]],
    [2, "Attacks on the supply chain and contractors", [2]],
    [3, "Cyber risks around the use of AI (new)", [6, 7]],
    [4, "Attacks exploiting system vulnerabilities", [1, 2]],
    [5, "Targeted attacks aimed at confidential information", [4, 5]],
    [6, "Cyberattacks driven by geopolitical risk", []],
    [7, "Information leaks through insider misconduct, etc.", []],
    [8, "Attacks on remote-work environments and systems", [2, 3]],
    [9, "DDoS attacks", []],
    [10, "Business email compromise", []],
  ];
  ipa.forEach(([n, t, items], i) => {
    const y = 1.5 + i * 0.315;
    const hl = n === 3;
    if (hl) s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.6, y: y - 0.01, w: 5.55, h: 0.31, fill: { color: C.background1 }, line: { color: C.accent2, width: 1.25 }, rectRadius: 0.05, objectName: "ipa highlight" });
    s.addShape(pres.shapes.OVAL, { x: 0.68, y: y + 0.02, w: 0.26, h: 0.26, fill: { color: C.text2 }, line: { color: C.text2 }, objectName: "ipa rank" });
    txt(s, String(n), { x: 0.68, y: y + 0.02, w: 0.26, h: 0.26, fontSize: 9, bold: true, color: C.background1, align: "center", valign: "middle" });
    txt(s, t, { x: 1.04, y, w: 3.95, h: 0.3, fontSize: 9.5, bold: hl, color: C.text2, valign: "middle" });
    if (!items.length) txt(s, "—", { x: 5.0, y, w: 1.15, h: 0.3, fontSize: 10, color: C.accent5, align: "center", valign: "middle" });
    items.forEach((it, j) => {
      const cx = 5.05 + j * 0.36;
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: cx, y: y + 0.04, w: 0.3, h: 0.23, fill: { color: IPC[it] }, line: { color: IPC[it] }, rectRadius: 0.06, objectName: "item chip" });
      txt(s, String(it), { x: cx, y: y + 0.04, w: 0.3, h: 0.23, fontSize: 9, bold: true, color: it === 5 ? C.text2 : C.background1, align: "center", valign: "middle" });
    });
  });
  card(s, 6.45, 1.08, 3.05, 1.68, C.text2, "ipa ai callout");
  circleIcon(s, "brain", 6.6, 1.2, 0.45, C.accent2);
  txt(s, "AI enters the list at #3", { x: 7.15, y: 1.17, w: 2.25, h: 0.5, fontSize: 12, bold: true, color: C.background1, valign: "middle" });
  txt(s, "Matches items 6 and 7. IPA names unapproved AI use at work (shadow AI), trusting outputs unchecked (hallucination), and flaws in AI itself", { x: 6.6, y: 1.72, w: 2.8, h: 0.98, fontSize: 9.5, color: C.accent6 });
  card(s, 6.45, 2.9, 3.05, 1.78, C.background2, "ipa sme card");
  txt(s, "IPA SME guidelines, v4.0", { x: 6.6, y: 2.96, w: 2.8, h: 0.34, fontSize: 11.5, bold: true, color: C.text2, valign: "middle" });
  txt(s, "\"Take backups!\" joined the basic rules (now six) → first-week step 6 (test recovery). The self-check added blocking unneeded inbound traffic and running websites safely → items 1 and 2", { x: 6.6, y: 3.32, w: 2.8, h: 1.3, fontSize: 9, color: C.text1 });
  txt(s, "Based on IPA \"Information Security 10 Major Threats 2026\" (incl. the organizations explainer) https://www.ipa.go.jp/security/10threats/10threats2026.html and IPA \"Information Security Guidelines for SMEs\" https://www.ipa.go.jp/security/guide/sme/about.html. English names are our translation. \"—\" = not covered in this deck. The item mapping is this deck's own judgment. IPA notes the ranking is not a priority order for countermeasures", { x: 0.5, y: 4.72, w: 9.0, h: 0.45, fontSize: 8, color: C.accent5 });
  s.addNotes("For Japanese companies, the most familiar reference is IPA's annual list of the 10 major information security threats. Here is the 2026 list for organizations, with this deck's seven items beside it. Note number 3: cyber risks around the use of AI made the list for the first time this year. That matches item 6, reviewing your own AI use, and item 7, not taking AI assessments at face value. For number 1, ransomware, closing the outside surface, patching fast and noticing reconnaissance all shrink the way in. Geopolitical attacks, insider misconduct, DDoS and business email compromise are not covered in this deck, so they are marked with a dash. Bottom right is version 4.0 of IPA's guidelines for small and medium businesses. Take backups was added to the basic rules, now six, and the five-minute self-check added blocking unneeded inbound traffic and running websites safely. Both point the same way as this deck. IPA also notes that the ranking is not a priority order for countermeasures; decide based on your own environment. For number 3, its explainer names unapproved AI use at work, known as shadow AI, using generated output without checking it, and vulnerabilities in AI itself. The ranking and threat names come from IPA, the English names are my translation, and the mapping is my own judgment.");

  // ===== 16 SCS evaluation scheme =====
  s = content(SEC.fw, "#2 Supply chain: Japan's SCS evaluation scheme (★3, ★4)");
  card(s, 0.5, 1.08, 3.0, 2.55, C.background2, "scs what card");
  txt(s, "What it is", { x: 0.66, y: 1.14, w: 2.7, h: 0.32, fontSize: 12, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl(["A buyer shows a supplier the level (stars) it needs, encourages the measures and checks how they are done", "Suppliers no longer answer a different checklist for every customer", "Expected to help small and medium businesses most", "If customers ask you for security measures, ★3 is the floor"]), { x: 0.66, y: 1.5, w: 2.75, h: 2.05, fontSize: 9.5, paraSpaceAfter: 4 });
  const scsRows = [["", "★3", "★4"], ["Attacks assumed", "Common attacks on widely known flaws", "Attacks whose supply stoppage would hit partners hard"], ["Positioning", "The minimum for every company", "The standard to aim for"], ["Requirements", "26", "43"], ["Valid for", "1 year", "3 years"], ["How assessed", "Self-assessment checked by an expert", "Third-party (on-site audit, vulnerability testing)"]];
  s.addTable(scsRows.map((r, i) => r.map((t, j) => i === 0 ? th(t) : (i % 2 ? td : tdz)(t, { fontSize: 9, bold: j === 0, color: C.text2, align: j > 0 && i >= 3 && i <= 4 ? "center" : "left" }))), { x: 3.7, y: 1.08, w: 5.8, colW: [1.3, 2.25, 2.25], rowH: 0.42, border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "scs table" });
  txt(s, "Seven categories (mapped to the six NIST CSF functions)", { x: 0.5, y: 3.74, w: 6.2, h: 0.28, fontSize: 10.5, bold: true, color: C.text2, valign: "middle" });
  ["Governance", "Supplier management", "Risk identification", "Protection", "Detection", "Incident response", "Incident recovery"].forEach((t, i) => {
    const x = 0.5 + i * 0.89;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 4.06, w: 0.84, h: 0.46, fill: { color: C.accent3 }, line: { color: C.accent3 }, rectRadius: 0.06, objectName: "scs category" });
    txt(s, t, { x, y: 4.06, w: 0.84, h: 0.46, fontSize: 7.5, bold: true, color: C.background1, align: "center", valign: "middle" });
  });
  card(s, 6.85, 3.74, 2.65, 0.78, C.text2, "scs schedule");
  txt(s, "March 2027\n★3, ★4 applications open", { x: 6.95, y: 3.76, w: 2.45, h: 0.74, fontSize: 11, bold: true, color: C.accent2, align: "center", valign: "middle" });
  txt(s, "★5 is under consideration. Higher levels include lower ones, but ★3 is not a prerequisite for ★4. The experts who check ★3 and assess ★4 must hold a credential such as CISSP", { x: 0.5, y: 4.58, w: 9.0, h: 0.3, fontSize: 8.5, color: C.text1 });
  txt(s, "Based on IPA \"Supply chain security evaluation scheme (SCS evaluation scheme)\" https://www.ipa.go.jp/security/scs/details.html (summarized and translated by us)", { x: 0.5, y: 4.92, w: 9.0, h: 0.25, fontSize: 8, color: C.accent5 });
  s.addNotes("For threat number 2, attacks on the supply chain and contractors, Japan has set up the SCS evaluation scheme. A buyer shows a supplier the level it needs as a number of stars, encourages the measures, and checks how they are done. For suppliers, the different checklists from each customer become one yardstick, which lowers the burden. Three stars assumes common attacks on widely known flaws and is the minimum for every company: 26 requirements, valid for one year, assessed as a self-assessment checked by an expert. Four stars is the standard to aim for at companies whose stoppage would hit partners hard: 43 requirements, valid for three years, with a third-party assessment that includes an on-site audit and vulnerability testing. Five stars is still under consideration. The seven categories map to the six functions of the NIST Cybersecurity Framework. Applications are planned to open in March 2027. The experts who check three stars and assess four stars must hold a credential such as CISSP. This is my summary based on IPA's page.");

  // ===== 17 OWASP (Web + LLM) =====
  s = content(SEC.fw, "Through the OWASP lens: the Web and AI Top 10s");
  card(s, 0.5, 1.05, 9.0, 0.38, C.background2, "owasp definition");
  s.addShape(pres.shapes.RECTANGLE, { x: 0.5, y: 1.05, w: 0.06, h: 0.38, fill: { color: C.accent1 }, line: { color: C.accent1 }, objectName: "owasp definition bar" });
  txt(s, [{ text: "What is OWASP  ", options: { bold: true, color: C.accent1 } }, { text: "A nonprofit, worldwide community working to improve software security, especially web and app security (Open Worldwide Application Security Project, formerly Open Web Application Security Project). Its work is free for anyone, and its \"Top 10\" lists of common weaknesses are widely used", options: { color: C.text2 } }], { x: 0.66, y: 1.05, w: 8.8, h: 0.38, fontSize: 8, valign: "middle" });
  card(s, 0.5, 1.5, 5.2, 2.66, C.background2, "owasp web card");
  txt(s, "OWASP Top 10:2025 (web apps)", { x: 0.68, y: 1.54, w: 4.9, h: 0.34, fontSize: 12, bold: true, color: C.text2, valign: "middle" });
  const web = [
    ["A01", "Broken Access Control", "Public API authorization, admin pages (item 3)"],
    ["A02", "Security Misconfiguration", "Version banners, exposed .env, plaintext keys (items 4, 6)"],
    ["A03", "Software Supply Chain Failures", "Outdated components = slow patching (item 2)"],
    ["A04", "Cryptographic Failures", "One-time passwords stored in plaintext (item 3)"],
    ["A05", "Injection", "SQL injection attempts (slide 4)"],
    ["A07", "Authentication Failures", "MFA gets bypassed (item 3)"],
    ["A09", "Security Logging & Alerting Failures", "Missing recon → R35, R3 (item 5)"],
  ];
  web.forEach(([id, h, b], i) => {
    const y = 1.86 + i * 0.32;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.68, y: y + 0.03, w: 0.62, h: 0.26, fill: { color: C.accent1 }, line: { color: C.accent1 }, rectRadius: 0.08, objectName: "owasp id " + id });
    txt(s, id, { x: 0.68, y: y + 0.03, w: 0.62, h: 0.26, fontSize: 10, bold: true, color: C.background1, align: "center", valign: "middle" });
    txt(s, h, { x: 1.42, y, w: 1.75, h: 0.32, fontSize: 8.5, bold: true, color: C.text2, valign: "middle" });
    txt(s, b, { x: 3.2, y, w: 2.43, h: 0.32, fontSize: 8, color: C.text1, valign: "middle" });
  });
  card(s, 5.9, 1.5, 3.6, 2.66, C.text2, "owasp llm card");
  txt(s, "OWASP Top 10 for LLM 2025 (AI)", { x: 6.08, y: 1.54, w: 3.3, h: 0.34, fontSize: 12, bold: true, color: C.accent6, valign: "middle" });
  const llm = [
    ["LLM06", "Excessive Agency", "Permissions given to agents, G1–G6 (item 6)"],
    ["LLM04", "Data and Model Poisoning", "Writes to persistent memory, R32 (item 6)"],
    ["LLM09", "Misinformation", "Trusting an AI \"all clear\" as is (item 7)"],
    ["LLM01", "Prompt Injection", "For reference: check first if you expose your own AI"],
  ];
  llm.forEach(([id, h, b], i) => {
    const y = 1.88 + i * 0.56;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 6.08, y: y + 0.03, w: 0.78, h: 0.3, fill: { color: "4F7CAC" }, line: { color: "4F7CAC" }, rectRadius: 0.08, objectName: "owasp id " + id });
    txt(s, id, { x: 6.08, y: y + 0.03, w: 0.78, h: 0.3, fontSize: 10.5, bold: true, color: C.background1, align: "center", valign: "middle" });
    txt(s, h, { x: 6.98, y, w: 2.4, h: 0.32, fontSize: 10.5, bold: true, color: C.background1, valign: "middle" });
    txt(s, b, { x: 6.08, y: y + 0.32, w: 3.3, h: 0.22, fontSize: 8.5, color: C.background2, valign: "middle" });
  });
  txt(s, "Similar but different: both are injection, where input meant as data is treated as a command", { x: 0.5, y: 4.19, w: 9.0, h: 0.2, fontSize: 8.0, bold: true, color: C.text2, valign: "middle" });
  [["OS command injection (A05, CWE-78)", "Input gets mixed into a server OS command and runs on the server. The target is a machine, so keeping input separate from commands reliably prevents it"], ["Prompt injection (LLM01)", "Input, or text the AI reads (web pages, documents), gets mixed into its instructions. Instructions and text share the same language, so it is hard to stop fully, and it can hide in content the AI fetches"]].forEach(([h, b], i) => {
    const x = 0.5 + i * 4.55;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 4.41, w: 4.45, h: 0.5, fill: { color: C.background1 }, line: { color: i === 0 ? C.accent1 : "4F7CAC", width: 1 }, rectRadius: 0.06, objectName: "injection compare " + (i + 1) });
    txt(s, [{ text: h + "  ", options: { bold: true, color: i === 0 ? C.accent1 : "4F7CAC" } }, { text: b, options: { color: C.text1 } }], { x: x + 0.1, y: 4.41, w: 4.27, h: 0.5, fontSize: 7.5, valign: "middle" });
  });
  txt(s, "Sources: OWASP https://owasp.org, OWASP Top 10 https://owasp.org/www-project-top-ten/, OWASP Top 10 for LLM Applications 2025 (official IDs and names). Which item each one matches is this deck's own mapping. Some IDs differ from the 2021 edition (e.g. Injection moved from A03 to A05)", { x: 0.5, y: 4.94, w: 9.0, h: 0.28, fontSize: 7, color: C.accent5 });
  s.addNotes("First, what OWASP is, in one line: a nonprofit, worldwide community working to improve software security. Its work is free for anyone to use, and the best known is the Top 10 used here. OWASP Top 10 is the best-known list of web application weaknesses, and the 2025 edition is the latest. It is a shared vocabulary with development and testing vendors, so here is where today's points land on it. Public API authorization is A01. Exposed settings files and version banners are A02. Slow patching means running outdated components, which is A03. Storing one-time passwords in plaintext is A04, SQL injection attempts are A05, bypassed MFA is A07, and failing to notice reconnaissance is A09. On the right is the OWASP Top 10 for LLM Applications. Item 6, your own AI use, matches LLM06 for giving agents too much permission and LLM04 for memory poisoning. Item 7, trusting an AI assessment as is, matches LLM09, Misinformation. Prompt injection, LLM01, is not among today's seven items, but it is the first thing to check if outsiders can use your AI, so it is shown for reference. Plaintext API keys in config files are a misconfiguration rather than an AI-specific issue, so they are treated under A02 on the web side. The mapping is my own, not an official one, and note that some IDs changed from the 2021 edition. Finally, how prompt injection differs from OS command injection. Both belong to the injection family, where input meant as data is treated as a command, but treat them as different things. OS command injection targets a machine, the server shell, so keeping input separate from commands reliably prevents it. Prompt injection targets the AI, and since instructions and text are mixed in the same language, there is no clean way to separate them, so it is hard to stop fully. It can also succeed without anyone typing it in, hidden in a web page or document the AI reads. That is why this deck treats A05 and LLM01 as separate items.");

  // ===== 18 CISSP (8 domains, reference) =====
  s = content(SEC.fw, "For reference: the eight CISSP domains (for security teams)");
  const IC = { 1: C.accent1, 2: C.accent1, 3: C.accent2, 4: C.accent2, 5: C.accent3, 6: "4F7CAC", 7: "4F7CAC", R35: C.text2 };
  const doms = [
    [1, "Security and\nRisk Management", "Decide what to protect and what to fix first", [2, 7]],
    [2, "Asset\nSecurity", "Know what you have and where it is", [1, 4]],
    [3, "Security Architecture\nand Engineering", "Build it to be defensible (isolation, how AI fits in)", [3, 6]],
    [4, "Communication and\nNetwork Security", "Narrow the paths in from outside, keep logs", [1, 3, "R35"]],
    [5, "Identity and Access\nManagement", "Who can do what (MFA, least privilege)", [3, 6]],
    [6, "Security Assessment\nand Testing", "Check, and have people verify results", [1, 7, "R35"]],
    [7, "Security\nOperations", "Patching, monitoring, response", [2, 5, "R35"]],
    [8, "Software Development\nSecurity", "No secrets or holes left in code and config", [4, 6]],
  ];
  doms.forEach(([n, h, b, items], i) => {
    const colN = i % 4, rowN = Math.floor(i / 4);
    const x = 0.5 + colN * 2.3, y = 1.12 + rowN * 1.78;
    card(s, x, y, 2.1, 1.62, C.background2, "cissp domain " + n);
    s.addShape(pres.shapes.OVAL, { x: x + 0.14, y: y + 0.14, w: 0.42, h: 0.42, fill: { color: C.background1 }, line: { color: C.text2, width: 1.25 }, objectName: "domain circle" });
    txt(s, String(n), { x: x + 0.14, y: y + 0.14, w: 0.42, h: 0.42, fontSize: 13, bold: true, color: C.text2, align: "center", valign: "middle" });
    txt(s, h, { x: x + 0.64, y: y + 0.08, w: 1.42, h: 0.54, fontSize: 9.5, bold: true, color: C.text2, valign: "middle" });
    txt(s, b, { x: x + 0.14, y: y + 0.66, w: 1.84, h: 0.5, fontSize: 9, color: C.text1 });
    items.forEach((it, j) => {
      const w = it === "R35" ? 0.52 : 0.36, cx = x + 0.14 + j * 0.44 + (j > 0 && items[j - 1] === "R35" ? 0.16 : 0);
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: cx, y: y + 1.2, w, h: 0.3, fill: { color: IC[it] }, line: { color: IC[it] }, rectRadius: 0.1, objectName: "item chip" });
      txt(s, String(it), { x: cx, y: y + 1.2, w, h: 0.3, fontSize: 10, bold: true, color: it === 5 ? C.text2 : C.background1, align: "center", valign: "middle" });
    });
  });
  txt(s, "Source: ISC2 \"CISSP Certification Exam Outline\" (effective 2024-04-15). White circles: the eight CISSP domains. Colored tags: the seven items and R35. One measure can span several domains. This mapping is this deck's own, not an official one", { x: 0.5, y: 4.72, w: 9.0, h: 0.4, fontSize: 10, color: C.accent5 });
  s.addNotes("This one is for reference, mainly for security teams and CISOs. The CISSP certification splits security into eight domains, and this shows which domains today's seven items and R35 belong to. For example, item 2, patching fast, sits in both Risk Management, where you decide what to fix first, and day-to-day Security Operations. Item 3, isolating admin pages with MFA, spans Network Security and Identity and Access Management. Item 7, not taking AI assessments at face value, belongs to Assessment and Testing. Looking for an empty domain is a quick way to spot a missing measure. This mapping is my own, not an official ISC2 table.");

  // ===== 19 First week =====
  pres.addSection({ title: SEC.end });
  s = content(SEC.end, "What to do in the first week");
  const wk = [
    ["search", "Check exposure", "Run netcheck on your assets. Are admin consoles reachable?"],
    ["key", "Inventory secrets", "Run gitleaks on full history; revoke and reissue any key found"],
    ["door", "Restrict egress", "Block server traffic to LLM APIs and messaging by default"],
    ["lock", "Tighten IAM", "Find allow-everything grants and narrow them"],
    ["radar", "Add detection", "Start with R1, R4 and R2, alerts only"],
    ["patch", "Test recovery", "Actually restore from immutable backups"],
  ];
  wk.forEach(([k, h, b], i) => {
    const colN = i % 3, rowN = Math.floor(i / 3);
    const x = 0.5 + colN * 3.08, y = 1.05 + rowN * 1.53;
    card(s, x, y, 2.84, 1.42, C.background2, "week step " + (i + 1));
    num(s, i + 1, x + 0.18, y + 0.18, 0.45, C.accent3, 14);
    circleIcon(s, k, x + 2.2, y + 0.16, 0.45, C.accent4);
    txt(s, h, { x: x + 0.18, y: y + 0.58, w: 2.5, h: 0.35, fontSize: 13.5, bold: true, color: C.text2, valign: "middle" });
    txt(s, b, { x: x + 0.18, y: y + 0.9, w: 2.5, h: 0.48, fontSize: 10.5, color: C.text1 });
  });
  card(s, 0.5, 4.13, 9.0, 0.52, C.text2, "sme stats");
  [["48.0%", "Share of Japanese SMEs hit by unauthorized access where an unpatched vulnerability was the way in. The most common method"], ["5.8 days", "Average time to recover. Average damage was 730,000 yen, and about 70% saw effects on business partners"]].forEach(([big, lab], i) => {
    const x = 0.62 + i * 4.5;
    txt(s, big, { x, y: 4.13, w: 1.15, h: 0.52, fontSize: 15, bold: true, color: C.accent2, valign: "middle" });
    txt(s, lab, { x: x + 1.15, y: 4.13, w: 3.2, h: 0.52, fontSize: 8.5, color: C.background1, valign: "middle" });
  });
  txt(s, "Based on IPA \"2024 survey of information security measures at SMEs\" report (May 2025) and press release https://www.ipa.go.jp/pressrelease/2024/press20250214.html, and IPA \"SECURITY ACTION\" https://www.ipa.go.jp/security/security-action/ (summarized and translated by us)", { x: 0.5, y: 5.0, w: 9.0, h: 0.22, fontSize: 7, color: C.accent5 });
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.5, y: 4.71, w: 9.0, h: 0.27, fill: { color: C.background1 }, line: { color: C.accent3, width: 1 }, rectRadius: 0.06, objectName: "security action" });
  txt(s, [{ text: "Next step  ", options: { bold: true, color: C.accent3 } }, { text: "Check with the six basic rules and the 5-minute self-check, then self-declare via IPA's SECURITY ACTION (one or two stars). Some subsidies give extra points", options: { color: C.text2 } }], { x: 0.62, y: 4.71, w: 8.8, h: 0.27, fontSize: 8, valign: "middle" });
  s.addNotes("This is the playbook's priority list for the first week. Start by checking exposure and inventorying secrets, restrict egress from servers and tighten IAM, add detection as alerts only, and finally test that you can actually recover. This section of the playbook lists R1, R4 and R2 first, which work after a foothold exists. R35 and R3 from today's talk fall under item 5 and can be added in parallel by any company that has logs for its internet-facing surface. The two figures at the bottom come from IPA's 2024 survey of 4,191 small and medium businesses in Japan. About half of the companies hit by unauthorized access were breached through an unpatched vulnerability. Recovery took 5.8 days on average, and about 70 percent saw effects on their business partners. Fast patching and testing recovery are where the numbers say it pays. One step further is IPA's SECURITY ACTION, a scheme in which small and medium businesses declare on their own that they are working on information security. It has two levels, one star and two stars. After checking yourself with the basic rules and the five-minute self-check, you can declare and use the logo. Some subsidies, such as one in Saitama Prefecture, give extra points for it in their review.");

  // ===== 20 Summary + limits (dark) =====
  s = pres.addSlide({ sectionTitle: SEC.end });
  s.background = { color: HEX.dk2 };
  txt(s, "Summary", { x: 0.5, y: 0.35, w: 9.0, h: 0.6, fontSize: 26, bold: true, color: C.background1, valign: "middle" });
  const sum = [
    ["Same techniques, new speed and scale", "Assume new flaws get targeted, whoever you are"],
    ["Reduce, patch fast, notice", "Close the outside surface, patch the edge first, catch recon with R35 and R3"],
    ["Protect your own AI too", "Review configs, memory and permissions; people verify AI verdicts"],
  ];
  sum.forEach(([h, b], i) => {
    const y = 1.2 + i * 1.08;
    num(s, i + 1, 0.5, y, 0.55, C.accent1, 18);
    txt(s, h, { x: 1.2, y: y - 0.04, w: 4.3, h: 0.4, fontSize: 15, bold: true, color: C.background1, valign: "middle" });
    txt(s, b, { x: 1.2, y: y + 0.38, w: 4.3, h: 0.5, fontSize: 12, color: C.accent6 });
  });
  card(s, 5.85, 1.15, 3.65, 3.55, "22314F", "limits card");
  txt(s, "Limits of this deck", { x: 6.08, y: 1.3, w: 3.2, h: 0.4, fontSize: 14, bold: true, color: C.accent2, valign: "middle" });
  txt(s, bl([
    "The order of the seven items is partly inferred",
    "Report figures are transcribed, not independently verified",
    "R35 is tested on synthetic logs only, not real ones",
    "The IPA, OWASP and CISSP mappings are this deck's own",
    "No attack procedures are covered",
  ]), { x: 6.08, y: 1.8, w: 3.2, h: 2.8, fontSize: 11, color: C.background1, paraSpaceAfter: 6 });
  txt(s, "Source: github.com/w-index-m/ai-agent-attack-defense (security-scan/defense-playbook.en.md and others)", { x: 0.5, y: 4.9, w: 9.0, h: 0.35, fontSize: 10, color: C.background2 });
  s.addNotes("To sum up: the techniques are the same, but speed and scale have changed. So shrink what is visible from outside, patch edge devices quickly, and notice reconnaissance. Your own AI is something to protect too, and people verify its verdicts. On the right are the limits of this deck: the ordering includes inference, report figures were not independently verified, R35 has not yet been tried on real logs, and the mappings to IPA's list, OWASP and CISSP are my own, not official ones.");

  // ===== 21 References =====
  s = content(SEC.end, "References");
  const refRows = [["Source", "Where used", "URL"], ["IPA \"Information Security 10 Major Threats 2026\" (incl. the organizations explainer)", "Slide 16 (ranking, #3 contents)", "https://www.ipa.go.jp/security/10threats/10threats2026.html"], ["IPA \"Information Security Guidelines for SMEs\", v4.0", "Slide 16 (basic rules, self-check)", "https://www.ipa.go.jp/security/guide/sme/about.html"], ["IPA \"Supply chain security evaluation scheme (SCS evaluation scheme)\"", "Slide 17 (★3, ★4)", "https://www.ipa.go.jp/security/scs/details.html"], ["IPA \"2024 survey of information security measures at SMEs\" report (May 2025)", "Slide 20 (48.0%, 5.8 days, etc.)", "See IPA's official site"], ["IPA press release on the 2024 SME survey, preliminary results (2025-02-14)", "Slide 20 (same)", "https://www.ipa.go.jp/pressrelease/2024/press20250214.html"], ["IPA \"SECURITY ACTION\" (SME self-declaration scheme)", "Slide 20 (next step)", "https://www.ipa.go.jp/security/security-action/"], ["OWASP (the organization) and OWASP Top 10:2025", "Slide 18", "https://owasp.org / https://owasp.org/www-project-top-ten/ / https://owasp.org/Top10/2025/"], ["OWASP Top 10 for LLM Applications 2025", "Slide 18", "https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/"], ["ISC2 \"CISSP Certification Exam Outline\" (effective 2024-04-15)", "Slide 19 (eight domains)", "https://www.isc2.org/Certifications/cissp/Certification-Exam-Outline"], ["Reports by Unit 42, GTIG/Mandiant, JPCERT/CC, Macnica, Scutum, NISC", "Slides 3–12 (named on each slide)", "URLs in the repo's research notes (security-scan/)"], ["ai-agent-attack-defense repository (defense playbook, detection rule R35, etc.)", "Throughout", "github.com/w-index-m/ai-agent-attack-defense"]];
  s.addTable(refRows.map((r, i) => i === 0 ? r.map((t) => th(t)) : r.map((t, j) => (i % 2 ? td : tdz)(t, { fontSize: j === 2 ? 7 : 7.5, bold: j === 0, color: C.text2 }))), { x: 0.5, y: 1.0, w: 9.0, colW: [4.3, 1.75, 2.95], rowH: 0.27, border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "references table" });
  txt(s, "IPA material is summarized and translated by us, not quoted verbatim. Which item each source maps to is this deck's own judgment", { x: 0.5, y: 5.06, w: 9.0, h: 0.18, fontSize: 7.5, color: C.accent5 });
  s.addNotes("These are the sources used in this deck. IPA material is summarized and translated, so it is marked as based on the source. From OWASP and CISSP only the category IDs and names are used; the mapping to items is my own. URLs for the background reports are in the research notes under security-scan in the repository.");

  await pres.writeFile({ fileName: OUT });
  if (applyTheme) await applyTheme(OUT, THEME);
  console.log("wrote", OUT);
})();
