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
  headFontFace: "メイリオ",
  bodyFontFace: "メイリオ",
  colors: {
    dk1: "1A1F2B", lt1: "FFFFFF", dk2: "16223A", lt2: "EEF2F7",
    accent1: "E4572E", accent2: "E39B2D", accent3: "1F8A7E",
    accent4: "3D5A80", accent5: "6B7A8F", accent6: "9FD3EA",
    hlink: "1F8A7E", folHlink: "6B7A8F",
  },
};
const HEX = THEME.colors;
const OUT = path.join(__dirname, "ai-era-attack-defense.pptx");

async function icon(name, color, size = 256) {
  const svg = ReactDOMServer.renderToStaticMarkup(React.createElement(fa[name], { color: "#" + color, size: String(size) }));
  const buf = await sharp(Buffer.from(svg)).png().toBuffer();
  return "image/png;base64," + buf.toString("base64");
}

(async () => {
  const pres = new pptxgen();
  pres.layout = "LAYOUT_16x9";
  pres.title = "AI 時代の攻撃に、企業はどう備えるか";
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
      { text: { text: "AI 時代の攻撃に、企業はどう備えるか", options: { x: 0.5, y: 5.25, w: 5, h: 0.25, fontSize: 9, color: C.accent5, margin: 0 } } },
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
  const SEC = { bg: "背景：何が変わったか", seven: "民間企業が注意する7項目", r35: "R35：ポートスキャン検知", fw: "IPA・OWASP・CISSP との対応", end: "まとめ" };

  // ===== 1 Title =====
  pres.addSection({ title: SEC.bg });
  let s = pres.addSlide({ masterName: "DARK_TITLE", sectionTitle: SEC.bg });
  s.addText("AI 時代の攻撃に、\n企業はどう備えるか", { placeholder: "title" });
  s.addText("民間企業が注意する7項目と、ポートスキャン検知 R35", { placeholder: "body" });
  s.addImage({ data: ic.shield, x: 7.55, y: 1.45, w: 1.9, h: 1.9, objectName: "shield icon" });
  txt(s, "ai-agent-attack-defense リポジトリの調査から　2026年12月", { x: 0.6, y: 4.5, w: 7, h: 0.35, fontSize: 12, color: C.background2, valign: "middle" });
  s.addNotes("攻撃用の AI エージェントが実際の侵入で使われるようになった今、民間企業がまず何に注意すればよいかを、7つの項目と、ポートスキャンを見つける検知ルール R35 を軸にお話しします。材料は、私が GitHub で続けている ai-agent-attack-defense リポジトリの調査記録です。攻撃の手順は扱いません。");

  // ===== 2 Key messages =====
  s = content(SEC.bg, "今日お伝えしたいこと");
  const km = [
    ["bolt", C.accent1, "手口は同じ。変わるのは速さと規模", "AI エージェントが偵察と悪用を、人より速く広く回す。公開直後の脆弱性を、相手を選ばずに狙われる前提で考える"],
    ["shield", C.accent3, "減らす・直す・気づく", "外から見える面を減らし、境界の機器から先に直し、ポートスキャンなどの偵察に気づけるようにする"],
    ["check", C.accent4, "AI の判定も、人が確かめる", "自社で使う AI の設定は攻撃面になる。AI 診断の「問題なし」だけで判断しない"],
  ];
  km.forEach(([k, col, h, b], i) => {
    const x = 0.5 + i * 3.08;
    card(s, x, 1.25, 2.84, 3.55, C.background2, "message card " + (i + 1));
    circleIcon(s, k === "shield" ? "server" : k, x + 0.25, 1.48, 0.7, col);
    txt(s, h, { x: x + 0.25, y: 2.35, w: 2.4, h: 0.8, fontSize: 15, bold: true, color: C.text2 });
    txt(s, b, { x: x + 0.25, y: 3.2, w: 2.4, h: 1.5, fontSize: 13, color: C.text1 });
  });
  s.addNotes("結論を先に3つ。1つ目、攻撃の手口そのものは昔からあるものと同じで、変わったのは速さと規模です。2つ目、だから備えは、外から見える面を減らす、境界の機器から早く直す、偵察に気づく、の3つが柱になります。3つ目、自社で使う AI も攻撃面であり、AI 診断の結果も人が確かめる必要があります。");

  // ===== 3 What changed =====
  s = content(SEC.bg, "何が変わったか：同じ手口が、機械の速さで来る");
  const stats = [
    ["10時間未満", C.accent1, "通常は約2週間かかる規模の侵入を、AI 支援で完了した事例", "Unit 42、2026-09"],
    ["数秒〜数十秒", C.accent2, "自律型の攻撃基盤が、攻撃の次の段へ進む間隔", "GTIG/Mandiant、2026-10-30"],
    ["公開直後", C.accent4, "パッチの差分解析を LLM で自動化し、既知の脆弱性を素早く武器化", "GTIG、2026-11-17（要約）"],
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
  txt(s, "ただし、速さと引き換えに隠密性は低い。通信やコードに痕跡が多く残るので、気づく余地はある。それでも目的の達成はできてしまう（GTIG 11月）", { x: 1.38, y: 3.99, w: 7.95, h: 0.67, fontSize: 12, color: C.background1, valign: "middle" });
  txt(s, "数字と主張は各レポートの記載をリポジトリが転記したもので、リポジトリで独立には確かめていない", { x: 0.5, y: 4.83, w: 9.0, h: 0.3, fontSize: 10, color: C.accent5 });
  s.addNotes("Unit 42 は、通常なら複数のレッドチームが約2週間かける規模の侵入を、AI 支援で10時間未満に終えた事例を報告しました。50以上の ATT&CK の手法が使われています。GTIG と Mandiant は、自律型の攻撃基盤が数秒から数十秒の連続操作で次の段へ進むと述べ、11月のレポートでは、パッチの差分を LLM で解析して公開直後の脆弱性を素早く武器化する動きを指摘しています。一方で、速さを取った分だけ痕跡は多く、検知の機会はあります。ただし検知しただけでは止まらない、というのがポイントです。11月のレポートは要約部分しか読めていないので、そこは要約に基づくと注記しています。");

  // ===== 4 Why outside surface =====
  s = content(SEC.bg, "攻撃者は「外から見える面」から始める");
  const why = [
    ["search", "ログインなしで、安く調べられる", "開いているポート、版の名乗り、管理画面、公開ファイルは誰でも見える（JPCERT/CC）"],
    ["clock", "公開直後の脆弱性を、直される前に突く", "外から見える版が、最初に欲しい情報になる（GTIG 11月）"],
    ["globe", "相手を選ばず、広く当たる", "EC サイトに限らず、図書館の蔵書検索や大学の施設予約まで（Macnica）"],
    ["stairs", "様子見と攻撃の境目がない", "偵察、管理画面やバックアップの確認、SQL インジェクションの試行と切り替わる（Scutum）"],
  ];
  why.forEach(([k, h, b], i) => {
    const y = 1.2 + i * 0.95;
    circleIcon(s, k, 0.5, y + 0.05, 0.6, C.accent1);
    txt(s, h, { x: 1.3, y, w: 4.9, h: 0.36, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
    txt(s, b, { x: 1.3, y: y + 0.38, w: 4.9, h: 0.5, fontSize: 11.5, color: C.text1 });
  });
  card(s, 6.55, 1.2, 2.95, 3.7, C.text2, "inference callout");
  txt(s, [
    { text: "推測", options: { fontSize: 11, bold: true, color: C.accent2, breakLine: true } },
    { text: "「うちは狙われるほどのサイトではない」は、対策を後回しにする理由にならない", options: { fontSize: 15, bold: true, color: C.background1, breakLine: true } },
    { text: " ", options: { fontSize: 8, breakLine: true } },
    { text: "AI で数を回す相手は、会社ではなく「弱い所」を探している", options: { fontSize: 12, color: C.accent6 } },
  ], { x: 6.8, y: 1.45, w: 2.5, h: 3.3 });
  s.addNotes("攻撃者が外からの様子見から始めるのは、ログインなしで安く調べられ、公開直後の脆弱性を直される前に突けるからです。国内でも Macnica が、EC サイトだけでなく図書館の蔵書検索や大学の施設予約まで無差別に狙われていると報告しています。Scutum が AI エージェントと判定した通信では、偵察から管理画面やバックアップの確認、SQL インジェクションの試行へと段階的に切り替わりました。右の一文は事例からの推測で、実例そのものではありません。");

  // ===== 5 First look x where to defend =====
  s = content(SEC.bg, "攻撃者が最初に見るもの × どこで防ぐか");
  const rows5 = [
    ["開いているポート（DB・管理用）", "境界のファイアウォール", "DB はアプリのサーバーからだけ。管理用は外に出さない。R35 で気づく"],
    ["サーバーが名乗る版", "サーバー設定・運用", "版の表示を消す。隠しても脆弱性は残る。本命はパッチ"],
    ["管理画面らしき URL", "境界（VPN・IP 制限）と認証", "VPN・IP 制限の内側＋多要素認証。列挙は R3 で気づく"],
    [".env・.git・バックアップ", "サーバー上の置き場所", "Web から取れる所に置かない。出たら認証情報を作り直す"],
    ["公開アプリの API", "アプリの認可・件数制限", "リクエストごとにサーバー側で認可。確認は手作業"],
  ];
  const tbl5 = [[th("見られるもの"), th("どこで防ぐか"), th("防ぎ方・気づき方")]].concat(rows5.map((r, i) => {
    const f = i % 2 ? tdz : td;
    return [f(r[0], { bold: true, color: C.text2 }), f(r[1]), f(r[2])];
  }));
  s.addTable(tbl5, { x: 0.5, y: 1.15, w: 9.0, colW: [2.25, 2.05, 4.7], rowH: 0.5, border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "first look table" });
  const layers = [["境界", C.accent4], ["サーバー・アプリ設定", C.accent5], ["監視と検知", C.accent3], ["運用（パッチ）", C.accent2]];
  txt(s, "防ぐ場所の4層", { x: 0.5, y: 4.4, w: 1.4, h: 0.45, fontSize: 11, bold: true, color: C.text2, valign: "middle" });
  layers.forEach(([t, col], i) => {
    const x = 1.95 + i * 1.9;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 4.4, w: 1.78, h: 0.45, fill: { color: col }, line: { color: col }, rectRadius: 0.2, objectName: "layer chip " + (i + 1) });
    txt(s, t, { x, y: 4.4, w: 1.78, h: 0.45, fontSize: 11, bold: true, color: C.background1, align: "center", valign: "middle" });
  });
  s.addNotes("攻撃者が最初に見るものごとに、どの層で防ぐかを整理しました。層は、境界、サーバーとアプリの設定、監視と検知、運用の4つです。開いているポートは境界で閉じ、それでも来るスキャンには R35 で気づきます。版の表示は消してもよいですが、隠しても脆弱性は残るので本命はパッチです。管理画面は VPN や IP 制限の内側に置いて多要素認証。設定ファイルやバックアップは Web から取れる場所に置かない。API の認可の不備は、リポジトリにも道具や検知ルールがまだ無く、手作業で確かめるしかありません。");

  // ===== 6 What defenders can see =====
  s = content(SEC.bg, "防御側に見えるのは、まず自社のログだけ");
  const vis = [
    ["1", C.accent1, "受け側の痕跡", "外からの偵察・Web 攻撃", ["短時間の大量リクエスト", "404・403 の急増", "管理画面への外部アクセス"], "R3・R35"],
    ["2", C.accent2, "足場の上の動き", "侵入後、自社のサーバー上", ["LLM API への通信（R1）", "特権コンテナ（R2）", "攻撃ツールの連続起動（R7）"], "R1・R2・R4・R5・R7"],
    ["3", C.accent4, "自社のエージェント", "社内でエージェントを使う", ["承認とスコープ", "実行の記録", "権限とサブエージェントの監視"], "G1〜G6"],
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
    { text: "攻撃側の基盤から出る LLM の通信は、こちらには見えない。", options: { bold: true, breakLine: true } },
    { text: "攻撃側がローカル LLM を使えば R1 も出ない。だから最初の観測点は、外から届く面のログ（R3・R35）になる", options: {} },
  ], { x: 1.38, y: 4.12, w: 7.95, h: 0.87, fontSize: 12, color: C.background1, valign: "middle" });
  s.addNotes("見え方を取り違えないことが大事です。外から攻撃を受けているだけの段階で見えるのは、自社のサーバーやファイアウォールのログだけです。攻撃側の LLM の通信は相手の基盤から出るので見えません。R1 などのルールが効くのは、足場を作られた後か、社内で自分たちがエージェントを使う場合です。だから最初の観測点は、R3 と、この後で詳しく話す R35 になります。R 番号はこのリポジトリ独自の整理番号です。");

  // ===== 6b Detection rules at a glance =====
  s = content(SEC.bg, "検知ルールの早見表（R1〜R7）");
  const ruleRows = [["R1", "サーバー群から、外部の LLM API への通信", "プロキシのログ", "足場の上"], ["R2", "特権・raw ソケット・ホストネットワークのコンテナの起動", "ホストの監査ログ（auditd）", "足場の上"], ["R3", "管理画面などのパスの探し回り（1つの送信元から1分で 401・403・404 が30件超）", "Web・WAF のアクセスログ", "受け側"], ["R4", "サーバー群から、メッセージング API（Telegram・Discord・Slack・Signal）への通信。遠隔操作の疑い", "プロキシのログ", "足場の上"], ["R5", "新しい cron・systemd の常駐設定が作られた", "ファイルの変更ログ", "足場の上"], ["R7", "1つの親プロセスが、攻撃ツールを立て続けに起動（5分で5種類以上）", "プロセスの起動ログ", "足場の上"]];
  const tbl6b = [[th("ルール"), th("何に気づくか"), th("見るログ"), th("見える段階")]].concat(ruleRows.map(([r, w, l, st], i) => {
    const f = i % 2 ? tdz : td;
    const stCol = st === "受け側" ? C.accent1 : C.accent2;
    return [f(r, { bold: true, color: C.text2, fontSize: 12 }), f(w, { fontSize: 10 }), f(l, { fontSize: 10 }), f(st, { fontSize: 10, bold: true, color: stCol })];
  }));
  s.addTable(tbl6b, { x: 0.5, y: 1.12, w: 9.0, colW: [0.7, 4.85, 2.05, 1.4], rowH: [0.36, 0.44, 0.44, 0.5, 0.5, 0.44, 0.5], border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "rule table" });
  txt(s, "R6 は欠番です。R32（エージェントの永続メモリへの書き込み）は12枚目、R35（ポートスキャン）は13〜15枚目で扱います。リポジトリには R57 までありますが、ここではこの資料に出てくるものだけを並べました。しきい値は自社のログに合わせて調整します", { x: 0.5, y: 4.48, w: 9.0, h: 0.55, fontSize: 9.5, color: C.accent5, valign: "top" });
  s.addNotes("この資料に出てくる検知ルールの早見表です。R の番号は、このリポジトリの検知ルールの番号です。R3 だけは、外から偵察を受けている段階で、Web や WAF のアクセスログに出ます。R1、R2、R4、R5、R7 は、すでに自社のサーバーが足場にされたあとに出るものです。R1 は外部の LLM API への通信、R4 は Telegram や Discord などのメッセージング API への通信で、どちらもサーバー群から出るはずのない通信です。R2 は特権のあるコンテナの起動、R5 は cron や systemd の常駐設定、R7 は1つの親プロセスが攻撃ツールを立て続けに起動する、AI エージェントらしい動きです。R6 は欠番です。R32 と R35 は、それぞれ別のスライドで説明します。");

  // ===== 7 Seven items overview (dark) =====
  pres.addSection({ title: SEC.seven });
  s = pres.addSlide({ sectionTitle: SEC.seven });
  s.background = { color: HEX.dk2 };
  txt(s, "民間企業が注意する7項目", { x: 0.5, y: 0.35, w: 9.0, h: 0.6, fontSize: 26, bold: true, color: C.background1, valign: "middle" });
  const seven = [
    ["外から見える面を棚卸しし、要らないものを閉じる", C.accent1],
    ["パッチを早く当てる（境界の機器から）", C.accent1],
    ["管理画面を隔離し、多要素認証を必須にする", C.accent2],
    ["秘密情報を公開領域に置かない", C.accent2],
    ["偵察に気づけるようにし、ログを残す", C.accent3],
    ["自社の AI 利用を見直す", "4F7CAC"],
    ["自分たちの AI 診断の結果を、そのまま信じない", "4F7CAC"],
  ];
  seven.forEach(([t, col], i) => {
    const colN = i < 4 ? 0 : 1, row = i < 4 ? i : i - 4;
    const x = 0.5 + colN * 4.6, y = 1.2 + row * 0.85;
    num(s, i + 1, x, y, 0.55, col, 18);
    txt(s, t, { x: x + 0.72, y, w: 3.75, h: 0.55, fontSize: 13.5, bold: true, color: C.background1, valign: "middle" });
  });
  txt(s, [
    { text: "減らす（1〜4）", options: { color: C.accent2, bold: true } },
    { text: "　気づく（5）", options: { color: "4FC3B4", bold: true } },
    { text: "　自社の AI（6・7）", options: { color: C.accent6, bold: true } },
  ], { x: 5.1, y: 3.95, w: 4.4, h: 0.4, fontSize: 12 });
  txt(s, "優先順位の付け方は推測を含む。自社の露出と業務に合わせて決める（防御プレイブックの要点、2026-12-12）", { x: 0.5, y: 4.85, w: 9.0, h: 0.35, fontSize: 10, color: C.background2 });
  s.addNotes("防御プレイブックの冒頭に入れた、民間企業がまず注意する7項目です。1から4は攻撃される面を減らすもの、5は気づくもの、6と7は自社の AI に関わるものです。並び順は、リポジトリの調査から考えた目安で、どの会社にもこの順が最適とは限りません。ここから2項目ずつ見ていきます。");

  // ===== 8 Items 1-2 =====
  s = content(SEC.seven, "1・2　外から見える面を減らし、境界の機器から直す");
  card(s, 0.5, 1.15, 4.3, 3.85, C.background2, "item 1 card");
  num(s, 1, 0.72, 1.32, 0.55, C.accent1, 18);
  txt(s, "棚卸しして、要らないものを閉じる", { x: 1.42, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl([
    "開いているポート、管理画面、VPN 機器、公開 API を一覧にする",
    "攻撃用エージェントは nmap・ffuf での偵察から始める（Strix は両方を同梱）",
    "点検はリポジトリ自作の netcheck（外から見えるかを確かめるだけ）",
    "vCenter・ESXi などの管理面が外から届いていないか",
  ]), { x: 0.72, y: 2.05, w: 3.9, h: 2.8, fontSize: 12, paraSpaceAfter: 6 });
  card(s, 5.2, 1.15, 4.3, 3.85, C.background2, "item 2 card");
  num(s, 2, 5.42, 1.32, 0.55, C.accent1, 18);
  txt(s, "直す順番を決めておく", { x: 6.12, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  const order = ["外から届く機器（VPN・FW・管理画面など）", "認証なしで悪用できるもの", "公開された攻撃コードがあるもの"];
  order.forEach((t, i) => {
    const y = 2.05 + i * 0.52;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 5.42, y, w: 3.86, h: 0.42, fill: { color: C.background1 }, line: { color: "D5DCE6", width: 0.75 }, rectRadius: 0.06, objectName: "order " + (i + 1) });
    txt(s, `(${i + 1}) ${t}`, { x: 5.55, y, w: 3.65, h: 0.42, fontSize: 11, color: C.text2, valign: "middle", bold: i === 0 });
  });
  txt(s, bl([
    "内部だけの機器は、その後",
    "すぐ直せない間の暫定策（接続元の制限・機能の停止・ルールで遮断）を機器ごとに",
    "目標日数は自社で決めて実績を測る（レポートに日数の目安は無い）",
  ]), { x: 5.42, y: 3.68, w: 3.9, h: 1.25, fontSize: 11, paraSpaceAfter: 3 });
  s.addNotes("1つ目は、外から見える面の棚卸しです。攻撃用エージェントは nmap や ffuf での偵察から始めるので、まず自分で同じものを見ておきます。リポジトリでは netcheck という、外から見えるかを確かめるだけの自作ツールを使っています。2つ目はパッチの速さです。GTIG のレポートの要約をもとに、外から届く機器、認証なしで悪用できるもの、公開された攻撃コードがあるもの、の順を目安にしました。レポートに具体的な日数は無いので、目標日数は自社で決めて測ります。");

  // ===== 9 Items 3-4 =====
  s = content(SEC.seven, "3・4　管理画面と秘密情報を、外から取れない所へ");
  card(s, 0.5, 1.15, 4.3, 3.85, C.background2, "item 3 card");
  num(s, 3, 0.72, 1.32, 0.55, C.accent2, 18);
  txt(s, "管理画面を隔離し、多要素認証を必須に", { x: 1.42, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl([
    "VPN や IP 制限の内側に置く",
    "BI ツールなど管理系の製品も、国内の注意喚起で狙われた型",
  ]), { x: 0.72, y: 2.05, w: 3.9, h: 1.0, fontSize: 12, paraSpaceAfter: 6 });
  card(s, 0.72, 3.25, 3.86, 1.55, C.background1, "otp pitfall");
  circleIcon(s, "warn", 0.88, 3.4, 0.45, C.accent1);
  txt(s, [
    { text: "落とし穴", options: { bold: true, color: C.accent1, breakLine: true } },
    { text: "ワンタイムパスワードを DB に平文で保存していると、多要素認証も回避される", options: { color: C.text1 } },
  ], { x: 1.48, y: 3.38, w: 3.0, h: 1.3, fontSize: 11.5 });
  card(s, 5.2, 1.15, 4.3, 3.85, C.background2, "item 4 card");
  num(s, 4, 5.42, 1.32, 0.55, C.accent2, 18);
  txt(s, "秘密情報を公開領域に置かない", { x: 6.12, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl([
    ".env・設定ファイル・バックアップの露出は、国内の注意喚起でも示された型",
    "Web から取れる場所に置かず、要らないものは消す",
    "gitleaks でリポジトリを履歴ごと探す",
  ]), { x: 5.42, y: 2.05, w: 3.9, h: 1.65, fontSize: 12, paraSpaceAfter: 6 });
  card(s, 5.42, 3.8, 3.86, 1.0, C.text2, "rotate keys");
  circleIcon(s, "key", 5.58, 4.04, 0.5, C.accent2);
  txt(s, "見つかった鍵は、消すだけでなく無効化して作り直す", { x: 6.25, y: 3.85, w: 2.9, h: 0.9, fontSize: 12, bold: true, color: C.background1, valign: "middle" });
  s.addNotes("3つ目は管理画面です。VPN や IP 制限の内側に置き、多要素認証を付けます。ただし、リポジトリで追った侵害事例の攻撃連鎖では、ワンタイムパスワードが DB に平文で保存されていて多要素認証が意味をなさなくなる段がありました。4つ目は秘密情報です。設定ファイルやバックアップが Web から取れる状態は、国内の注意喚起でも示された型です。見つかった鍵はファイルを消すだけでは足りず、無効化して作り直します。");

  // ===== 10 Item 5 =====
  s = content(SEC.seven, "5　偵察に気づき、封じ込めまでの時間を決めておく");
  num(s, 5, 0.5, 1.15, 0.55, C.accent3, 18);
  txt(s, "気づくための3つのシグナル", { x: 1.2, y: 1.15, w: 3.5, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  const sig = [
    ["R35", "ポートスキャン", "1つの送信元が60秒で50超の異なるポートへ"],
    ["R3", "管理画面系パスの列挙", "1つの送信元から1分で401/403/404が30件超"],
    ["R7", "攻撃ツールの連続起動", "同じ親プロセスが5分で5種類以上"],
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
  txt(s, "検知だけでは止まらない（GTIG/Mandiant）。事前に決めておくこと", { x: 5.42, y: 1.3, w: 3.9, h: 0.6, fontSize: 12.5, bold: true, color: C.accent6 });
  const resp = [
    ["先に承認しておく小さな自動の動作", "疑わしいセッションの失効、短命の資格情報の失効、当該ホストの外向き通信の一時遮断。すぐ戻せるものだけ"],
    ["人の承認を待つ動作", "アカウントの停止、ホストの隔離、本番のネットワーク変更。承認者と連絡経路も"],
    ["目標時間", "検知から最初の動作までをシグナルごとに決め、訓練で測る"],
  ];
  resp.forEach(([h, b], i) => {
    const y = 2.0 + i * 0.98;
    txt(s, [
      { text: h, options: { bold: true, color: C.background1, breakLine: true } },
      { text: b, options: { color: C.background2, fontSize: 10.5 } },
    ], { x: 5.42, y, w: 3.9, h: 0.92, fontSize: 12 });
  });
  s.addNotes("5つ目は偵察に気づくことです。外からのポートスキャンは R35、管理画面系のパスの列挙は R3、侵入後に攻撃ツールが次々起動されるのは R7 で見ます。数字はリポジトリのルールの既定値で、環境に合わせて調整する前提です。GTIG と Mandiant は、機械の速さの攻撃では検知と遮断は別の機能で、検知だけでは目的の達成を妨げないと指摘しています。そこで、すぐ元に戻せる小さな自動の動作は事前に承認しておき、影響の大きい動作は人の承認を待つ、と分けて決めておきます。");

  // ===== 11 Items 6-7 =====
  s = content(SEC.seven, "6・7　自社の AI も、攻撃面であり判断材料の一つ");
  card(s, 0.5, 1.15, 4.3, 3.85, C.background2, "item 6 card");
  num(s, 6, 0.72, 1.32, 0.55, C.accent4, 18);
  txt(s, "自社の AI 利用を見直す", { x: 1.42, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  const ai6 = [
    ["key", "AI 開発ツールの設定ファイルに、平文の API キー"],
    ["brain", "エージェントの永続メモリ（CLAUDE.md など）への書き込みによる汚染（R32）"],
    ["robot", "エージェントに渡す権限。承認・スコープ・記録を持たせる（G1〜G6）"],
  ];
  ai6.forEach(([k, t], i) => {
    const y = 2.1 + i * 0.92;
    circleIcon(s, k, 0.72, y, 0.5, C.accent4);
    txt(s, t, { x: 1.38, y: y - 0.08, w: 3.25, h: 0.7, fontSize: 12, color: C.text1, valign: "middle" });
  });
  card(s, 5.2, 1.15, 4.3, 3.85, C.background2, "item 7 card");
  num(s, 7, 5.42, 1.32, 0.55, C.accent4, 18);
  txt(s, "AI 診断を鵜呑みにしない", { x: 6.12, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, "5回中2回", { x: 5.42, y: 2.0, w: 3.9, h: 0.7, fontSize: 30, bold: true, color: C.accent1, valign: "middle" });
  txt(s, "小さなモデル（3B）が、本物の OS コマンドインジェクションとパストラバーサルを「誤検知」として自分で消した（リポジトリの AI-SAST の試し）", { x: 5.42, y: 2.72, w: 3.9, h: 0.95, fontSize: 11, color: C.text1 });
  txt(s, bl([
    "「脆弱性なし」は単独で採らず、ルールベースの指摘と並べる",
    "最終判断は人が、根拠を残して行う（NISC 2026-11-05 も同じ趣旨）",
  ]), { x: 5.42, y: 3.75, w: 3.9, h: 1.15, fontSize: 11.5, paraSpaceAfter: 4 });
  s.addNotes("6つ目は自社の AI 利用です。AI 開発ツールの設定ファイルに API キーが平文で残っていないか、エージェントが毎回読むメモリファイルに別のプロセスが書き込んでいないか、エージェントにどこまで権限を渡しているか、を見直します。7つ目は AI 診断の扱いです。リポジトリで AI 付きの静的解析を正解つきの練習アプリにかけたところ、小さなモデルは本物の脆弱性を5回中2回、誤検知だとして自分で消しました。だから AI の問題なしは単独で採らず、最終判断は人が根拠を残して行います。NISC の事業者向け文書も同じ趣旨を書いています。こちらはスクリーンショットからの要約に基づきます。");

  // ===== 12 R35 diagram =====
  pres.addSection({ title: SEC.r35 });
  s = content(SEC.r35, "R35：ポートスキャンそのものに気づく");
  // zones
  s.addShape(pres.shapes.RECTANGLE, { x: 0.5, y: 1.15, w: 2.9, h: 2.95, fill: { color: C.background2 }, line: { color: C.background2 }, objectName: "internet zone" });
  txt(s, "インターネット", { x: 0.65, y: 1.22, w: 2.6, h: 0.3, fontSize: 10.5, color: C.accent5 });
  s.addShape(pres.shapes.RECTANGLE, { x: 4.4, y: 1.15, w: 5.1, h: 2.95, fill: { color: "E3F2EF" }, line: { color: "E3F2EF" }, objectName: "internal zone" });
  txt(s, "自社のネットワーク", { x: 6.4, y: 1.22, w: 2.9, h: 0.3, fontSize: 10.5, color: C.accent3, align: "right" });
  circleIcon(s, "user", 1.2, 2.1, 0.9, C.accent1);
  txt(s, "スキャン元の IP\n（nmap・masscan など）", { x: 0.55, y: 3.12, w: 2.2, h: 0.6, fontSize: 10.5, color: C.text2, align: "center" });
  // firewall
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 3.55, y: 1.35, w: 0.7, h: 2.55, fill: { color: C.text2 }, line: { color: C.text2 }, rectRadius: 0.08, objectName: "firewall" });
  s.addImage({ data: ic.fire, x: 3.68, y: 1.5, w: 0.44, h: 0.44, objectName: "firewall icon" });
  txt(s, "ファイアウォール", { x: 3.55, y: 2.05, w: 0.7, h: 1.7, fontSize: 10.5, bold: true, color: C.background1, align: "center", vert: "eaVert" });
  // server + ports
  circleIcon(s, "server", 8.45, 2.1, 0.9, C.accent3);
  txt(s, "公開サーバー", { x: 8.1, y: 3.12, w: 1.6, h: 0.3, fontSize: 10.5, color: C.text2, align: "center" });
  const ports = [":22", ":80", ":443", ":3306", ":8080", "…"];
  ports.forEach((p, i) => {
    const y = 1.48 + i * 0.4;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 6.95, y, w: 0.95, h: 0.3, fill: { color: C.background1 }, line: { color: C.accent3, width: 0.75 }, rectRadius: 0.05, objectName: "port " + p });
    txt(s, p, { x: 6.95, y, w: 0.95, h: 0.3, fontSize: 10.5, color: C.text2, align: "center", valign: "middle" });
    s.addShape(pres.shapes.LINE, { x: 2.1, y: Math.min(2.55, y + 0.15), w: 4.85, h: Math.abs(y + 0.15 - 2.55), flipV: y + 0.15 < 2.55, line: { color: C.accent1, width: 1.25, endArrowType: "triangle" }, objectName: "scan arrow " + i });
  });
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 4.45, y: 1.25, w: 2.0, h: 0.42, fill: { color: C.background1 }, line: { color: C.accent1, width: 1 }, rectRadius: 0.06, objectName: "log label" });
  txt(s, "← このログを数える", { x: 4.45, y: 1.25, w: 2.0, h: 0.42, fontSize: 11, bold: true, color: C.accent1, align: "center", valign: "middle" });
  card(s, 0.5, 4.25, 9.0, 0.85, C.text2, "r35 condition");
  txt(s, [
    { text: "同じ送信元 IP が 60 秒のうちに、50 を超える異なる宛先ポートへ接続したら知らせる", options: { bold: true, color: C.background1, breakLine: true } },
    { text: "同じポートへの繰り返しは1件と数える。数字は既定値で、自社の通常の通信に合わせて調整する", options: { color: C.accent6, fontSize: 11 } },
  ], { x: 0.75, y: 4.3, w: 8.6, h: 0.75, fontSize: 13, valign: "middle" });
  s.addNotes("R35 は、ファイアウォールや接続のログを送信元 IP ごとに集計し、60秒のうちに50を超える異なる宛先ポートへ接続した送信元を知らせるルールです。開いているポートと動いているサービスを機械的に探す、ポートスキャンという昔からある動きそのものを見ます。Strix も nmap を同梱しているので、AI エージェントの偵察もここに出ます。特定の攻撃キャンペーンに依らない汎用的なルールで、2026年12月9日に追加しました。");

  // ===== 13 R35 fills the gap =====
  s = content(SEC.r35, "R35 は、これまでの検知のすき間を埋める");
  const tbl13 = [
    [th("仕組み"), th("見ているもの"), th("どのログ")],
    [td("netcheck", { bold: true }), td("自社の資産を自分で点検する（防御側の自己点検）"), td("—（自分で外から確かめる）")],
    [tdz("R7", { bold: true }), tdz("スキャンツールの「起動」"), tdz("足場にされたホストのプロセスログ")],
    [td("R3", { bold: true }), td("Web の管理画面系パスの列挙"), td("Web・WAF のアクセスログ")],
    [tdz("R35", { bold: true, color: C.accent1 }), tdz("ポートへの接続そのもの", { bold: true }), tdz("ファイアウォール・接続ログ", { bold: true })],
  ];
  s.addTable(tbl13, { x: 0.5, y: 1.15, w: 5.2, colW: [1.0, 2.25, 1.95], rowH: 0.55, border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "gap table" });
  txt(s, "R35 を足すまで、スキャンされる側に届く接続そのものを見るルールは無かった", { x: 0.5, y: 4.05, w: 5.2, h: 0.55, fontSize: 11.5, bold: true, color: C.text2 });
  txt(s, "Sigma・Datadog 版あり（Falco・Elastic 版は無し）　MITRE ATT&CK: T1595・T1046", { x: 0.5, y: 4.65, w: 5.2, h: 0.4, fontSize: 10, color: C.accent5 });
  card(s, 6.0, 1.15, 3.5, 3.9, "1E2430", "terminal");
  txt(s, "合成ログで試した例（2026-12-13）", { x: 6.18, y: 1.27, w: 3.2, h: 0.3, fontSize: 10.5, bold: true, color: C.accent6 });
  txt(s, [
    { text: "$ python3 port_scan_burst_check.py \\", options: { breakLine: true } },
    { text: "    --log-path conn.jsonl", options: { breakLine: true } },
    { text: " ", options: { breakLine: true } },
    { text: "1 件の(送信元IP, 時間窓)で", options: { breakLine: true } },
    { text: "R35相当のパターンが見つかりました:", options: { breakLine: true } },
    { text: " ", options: { breakLine: true } },
    { text: "[R35] 203.0.113.50", options: { color: "FF8A65", breakLine: true } },
    { text: "異なる宛先ポートへの接続が 59 件", options: { color: "FF8A65" } },
  ], { x: 6.18, y: 1.7, w: 3.2, h: 2.4, fontSize: 10, color: "D8E1EA", fontFace: "Courier New" });
  txt(s, "正当な 80・443 への繰り返し接続（別の送信元）は出ない", { x: 6.18, y: 4.25, w: 3.2, h: 0.65, fontSize: 10.5, color: C.background2 });
  s.addNotes("これまでリポジトリには、ポートスキャンに関係する仕組みが3つありました。netcheck は自社を自分で点検するツールで、外からのスキャンに気づくものではありません。R7 はスキャンツールの起動を、すでに足場にされたホストのプロセスログで見るものです。R3 は Web のパスの列挙です。スキャンされる側に届く接続そのものを見るルールは無く、R35 でそこを埋めました。右は、今回この資料のために合成ログで動かした例です。1つの送信元から59個の異なるポートへの接続を検出し、正当な通信は出ていません。アドレスは文書用の例示アドレスです。");

  // ===== 14 R35 caveats =====
  s = content(SEC.r35, "R35 を入れるときの注意と、確かめた範囲");
  card(s, 0.5, 1.15, 4.3, 3.85, C.background2, "false positive card");
  circleIcon(s, "warn", 0.72, 1.32, 0.55, C.accent2);
  txt(s, "誤検知しやすい送信元", { x: 1.42, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl([
    "正規の脆弱性スキャナ・監視ツール",
    "NAT ゲートウェイ・ロードバランサー",
    "社内 IT のサービス探索ツール",
  ]), { x: 0.72, y: 2.05, w: 3.9, h: 1.15, fontSize: 12, paraSpaceAfter: 4 });
  txt(s, [
    { text: "対処", options: { bold: true, color: C.text2, breakLine: true } },
    { text: "送信元の許可リストか閾値の調整。アラートだけから始め、人の承認つきの遮断、限定的な自動遮断の順に進める", options: {} },
  ], { x: 0.72, y: 3.25, w: 3.9, h: 1.0, fontSize: 11.5 });
  txt(s, "推測: 送信元を分散したゆっくりしたスキャンは、送信元ごとの件数では見えにくい", { x: 0.72, y: 4.3, w: 3.9, h: 0.6, fontSize: 10.5, color: C.accent5 });
  card(s, 5.2, 1.15, 4.3, 3.85, C.text2, "verified card");
  circleIcon(s, "flask", 5.42, 1.32, 0.55, C.accent3);
  txt(s, "確かめた範囲", { x: 6.12, y: 1.32, w: 3.25, h: 0.55, fontSize: 14, bold: true, color: C.background1, valign: "middle" });
  const ver = [
    ["済", C.accent3, "合成ログで、スキャンを1件検出、正当な通信の誤検知は0件（Gate 2）"],
    ["未", C.accent1, "実機のファイアウォールや NetFlow のログでの裏取り"],
    ["対象外", C.accent5, "特定の攻撃キャンペーン由来ではない汎用ルールのため、実際の事件との一致確認（Gate 3）はしない"],
  ];
  ver.forEach(([tag, col, t], i) => {
    const y = 2.1 + i * 0.95;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 5.42, y, w: 0.8, h: 0.38, fill: { color: col }, line: { color: col }, rectRadius: 0.08, objectName: "status " + tag });
    txt(s, tag, { x: 5.42, y, w: 0.8, h: 0.38, fontSize: 10.5, bold: true, color: C.background1, align: "center", valign: "middle" });
    txt(s, t, { x: 6.35, y: y - 0.03, w: 3.0, h: 0.85, fontSize: 11, color: C.background1 });
  });
  s.addNotes("入れるときの注意です。自社の定期スキャナや監視ツール、NAT ゲートウェイやロードバランサーのように、正当に多くのポートへつなぐ送信元は同じ形になるので、許可リストか閾値の調整が必要です。いきなり自動遮断にすると自社のサービスを止めかねないので、アラートだけから始めます。確かめた範囲も正直に言うと、検証は合成ログまでで、実機のファイアウォールのログではまだ試していません。送信元を分散したゆっくりしたスキャンが見えにくいという点は、ルールの作りからの推測です。");

  // ===== 15 IPA 10 threats 2026 =====
  pres.addSection({ title: SEC.fw });
  s = content(SEC.fw, "IPA「10大脅威 2026」と、この資料の7項目");
  const IPC = { 1: C.accent1, 2: C.accent1, 3: C.accent2, 4: C.accent2, 5: C.accent3, 6: "4F7CAC", 7: "4F7CAC" };
  card(s, 0.5, 1.08, 5.75, 3.6, C.background2, "ipa list card");
  txt(s, "情報セキュリティ10大脅威 2026［組織］", { x: 0.66, y: 1.13, w: 4.4, h: 0.32, fontSize: 11.5, bold: true, color: C.text2, valign: "middle" });
  txt(s, "関係する項目", { x: 5.0, y: 1.13, w: 1.15, h: 0.32, fontSize: 9.5, bold: true, color: C.accent5, valign: "middle", align: "center" });
  const ipa = [
    [1, "ランサム攻撃による被害", [1, 2, 5]],
    [2, "サプライチェーンや委託先を狙った攻撃", [2]],
    [3, "AIの利用をめぐるサイバーリスク（初選出）", [6, 7]],
    [4, "システムの脆弱性を悪用した攻撃", [1, 2]],
    [5, "機密情報を狙った標的型攻撃", [4, 5]],
    [6, "地政学的リスクに起因するサイバー攻撃", []],
    [7, "内部不正による情報漏えい等", []],
    [8, "リモートワーク等の環境や仕組みを狙った攻撃", [2, 3]],
    [9, "DDoS攻撃（分散型サービス妨害攻撃）", []],
    [10, "ビジネスメール詐欺", []],
  ];
  ipa.forEach(([n, t, items], i) => {
    const y = 1.5 + i * 0.315;
    const hl = n === 3;
    if (hl) s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.6, y: y - 0.01, w: 5.55, h: 0.31, fill: { color: C.background1 }, line: { color: C.accent2, width: 1.25 }, rectRadius: 0.05, objectName: "ipa highlight" });
    s.addShape(pres.shapes.OVAL, { x: 0.68, y: y + 0.02, w: 0.26, h: 0.26, fill: { color: C.text2 }, line: { color: C.text2 }, objectName: "ipa rank" });
    txt(s, String(n), { x: 0.68, y: y + 0.02, w: 0.26, h: 0.26, fontSize: 9, bold: true, color: C.background1, align: "center", valign: "middle" });
    txt(s, t, { x: 1.04, y, w: 3.95, h: 0.3, fontSize: 10, bold: hl, color: C.text2, valign: "middle" });
    if (!items.length) txt(s, "—", { x: 5.0, y, w: 1.15, h: 0.3, fontSize: 10, color: C.accent5, align: "center", valign: "middle" });
    items.forEach((it, j) => {
      const cx = 5.05 + j * 0.36;
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: cx, y: y + 0.04, w: 0.3, h: 0.23, fill: { color: IPC[it] }, line: { color: IPC[it] }, rectRadius: 0.06, objectName: "item chip" });
      txt(s, String(it), { x: cx, y: y + 0.04, w: 0.3, h: 0.23, fontSize: 9, bold: true, color: it === 5 ? C.text2 : C.background1, align: "center", valign: "middle" });
    });
  });
  card(s, 6.45, 1.08, 3.05, 1.68, C.text2, "ipa ai callout");
  circleIcon(s, "brain", 6.6, 1.2, 0.45, C.accent2);
  txt(s, "3位に AI が初めて入った", { x: 7.15, y: 1.17, w: 2.25, h: 0.5, fontSize: 12, bold: true, color: C.background1, valign: "middle" });
  txt(s, "この資料の6・7に当たる。IPA は、許可のない AI の業務利用（シャドーAI）、生成結果のうのみ（ハルシネーション）、AI 自体の脆弱性を挙げている", { x: 6.6, y: 1.72, w: 2.8, h: 0.98, fontSize: 10, color: C.accent6 });
  card(s, 6.45, 2.9, 3.05, 1.78, C.background2, "ipa sme card");
  txt(s, "中小企業ガイドライン 第4.0版", { x: 6.6, y: 2.96, w: 2.8, h: 0.34, fontSize: 11.5, bold: true, color: C.text2, valign: "middle" });
  txt(s, "6か条に「バックアップを取ろう!」→ 最初の1週間の6（復旧を確かめる）。自社診断に「外部から内部への不要な通信の遮断」「ウェブサイトの安全な運用」→ 項目1・2", { x: 6.6, y: 3.32, w: 2.8, h: 1.3, fontSize: 9.5, color: C.text1 });
  txt(s, "出典：IPA「情報セキュリティ10大脅威 2026」（組織編 解説書を含む）https://www.ipa.go.jp/security/10threats/10threats2026.html、IPA「中小企業の情報セキュリティ対策ガイドライン」https://www.ipa.go.jp/security/guide/sme/about.html を基に作成。「—」はこの資料で扱っていない脅威。項目との対応はこの資料の判断。IPA は、順位は対策の優先順位ではないとしている", { x: 0.5, y: 4.72, w: 9.0, h: 0.45, fontSize: 8, color: C.accent5 });
  s.addNotes("国内の企業にいちばん通じやすいのは、IPA が毎年出している情報セキュリティ10大脅威です。2026年の組織向けの順位に、この資料の7項目を並べました。注目は3位で、AI の利用をめぐるサイバーリスクが今年初めて選ばれました。これは、自社の AI 利用を見直す6番と、AI 診断をうのみにしない7番に当たります。1位のランサム攻撃は、外から見える面を閉じ、パッチを早く当て、偵察に気づくことで入口を減らせます。ただし地政学的リスク、内部不正、DDoS、ビジネスメール詐欺は、この資料では扱っていないので、「—」としています。右下は、IPA の中小企業向けガイドラインの第4.0版です。6か条に「バックアップを取ろう」が加わり、5分でできる自社診断には、外部から内部への不要な通信の遮断と、ウェブサイトの安全な運用が加わりました。どちらもこの資料の内容と同じ方向です。なお IPA は、順位は対策の優先順位ではなく、自社の環境に照らして決めるよう書いています。解説書では3位の中身として、許可のない AI の業務利用、つまりシャドーAI、生成結果を確かめずに使うこと、AI そのものの脆弱性を挙げています。順位と脅威の名前は IPA の資料から、対応づけは私の判断です。");

  // ===== 16 SCS evaluation scheme =====
  s = content(SEC.fw, "2位 サプライチェーン：国の SCS評価制度（★3・★4）");
  card(s, 0.5, 1.08, 3.0, 2.55, C.background2, "scs what card");
  txt(s, "どんな制度か", { x: 0.66, y: 1.14, w: 2.7, h: 0.32, fontSize: 12, bold: true, color: C.text2, valign: "middle" });
  txt(s, bl(["委託元が委託先に段階（★）を示し、対策を促して実施状況を確かめる", "委託先は、取引先ごとにばらばらな要求に応える負担が減る", "中小企業ほど効果が大きいと想定されている", "取引先から対策を求められる立場なら、★3 が最低ライン"]), { x: 0.66, y: 1.5, w: 2.75, h: 2.05, fontSize: 10, paraSpaceAfter: 4 });
  const scsRows = [["", "★3", "★4"], ["想定する攻撃", "広く知られた脆弱性を突く一般的な攻撃", "供給停止などで取引先に大きな影響が出る攻撃"], ["位置づけ", "全ての企業が最低限そなえる", "標準的に目指す"], ["要求事項", "26件", "43件"], ["有効期間", "1年", "3年"], ["評価のしかた", "自己評価を専門家が確認", "第三者評価（実地審査・脆弱性検査）"]];
  s.addTable(scsRows.map((r, i) => r.map((t, j) => i === 0 ? th(t) : (i % 2 ? td : tdz)(t, { fontSize: 9.5, bold: j === 0, color: C.text2, align: j > 0 && i >= 3 && i <= 4 ? "center" : "left" }))), { x: 3.7, y: 1.08, w: 5.8, colW: [1.3, 2.25, 2.25], rowH: 0.42, border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "scs table" });
  txt(s, "7つの大分類（NIST CSF の6機能に対応）", { x: 0.5, y: 3.74, w: 6.2, h: 0.28, fontSize: 10.5, bold: true, color: C.text2, valign: "middle" });
  ["ガバナンスの整備", "取引先管理", "リスクの特定", "攻撃等の防御", "攻撃等の検知", "インシデントへの対応", "インシデントからの復旧"].forEach((t, i) => {
    const x = 0.5 + i * 0.89;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 4.06, w: 0.84, h: 0.46, fill: { color: C.accent3 }, line: { color: C.accent3 }, rectRadius: 0.06, objectName: "scs category" });
    txt(s, t, { x, y: 4.06, w: 0.84, h: 0.46, fontSize: 8, bold: true, color: C.background1, align: "center", valign: "middle" });
  });
  card(s, 6.85, 3.74, 2.65, 0.78, C.text2, "scs schedule");
  txt(s, "2027年3月\n★3・★4 受付開始", { x: 6.95, y: 3.76, w: 2.45, h: 0.74, fontSize: 12, bold: true, color: C.accent2, align: "center", valign: "middle" });
  txt(s, "★5 は検討中。上位は下位を含むが、★3 を持っていなくても ★4 を取れる。★3 を確認し ★4 を評価する専門家の資格要件に CISSP などがある", { x: 0.5, y: 4.58, w: 9.0, h: 0.3, fontSize: 9, color: C.text1 });
  txt(s, "出典：IPA「サプライチェーン強化に向けたセキュリティ対策評価制度（SCS評価制度）」https://www.ipa.go.jp/security/scs/details.html を基に作成", { x: 0.5, y: 4.92, w: 9.0, h: 0.25, fontSize: 8, color: C.accent5 });
  s.addNotes("10大脅威の2位、サプライチェーンや委託先を狙った攻撃に対して、国が用意しているのが SCS評価制度です。委託元が委託先に、満たしてほしい段階を星の数で示し、対策を促して実施状況を確かめる、という使い方を想定しています。委託先にとっては、取引先ごとにばらばらだった要求が一つの物差しにそろうので、負担が減ります。星3つは、広く知られた脆弱性を突く一般的な攻撃を想定した、全ての企業が最低限そなえる段階で、要求事項は26件、有効期間は1年、評価は自己評価を専門家が確認する形です。星4つは、止まると取引先に大きな影響が出る企業が標準的に目指す段階で、要求事項は43件、有効期間は3年、実地審査と脆弱性検査を含む第三者評価です。星5つは検討中です。7つの大分類は NIST のサイバーセキュリティフレームワークの6つの機能に対応しています。受付は2027年3月に始まる予定です。なお、星3つを確認し星4つを評価する専門家の資格要件には、CISSP なども挙がっています。内容は IPA のページを基に、私が要約しています。");

  // ===== 17 OWASP (Web + LLM) =====
  s = content(SEC.fw, "OWASP の観点で見ると：Web と AI の Top 10");
  card(s, 0.5, 1.05, 9.0, 0.38, C.background2, "owasp definition");
  s.addShape(pres.shapes.RECTANGLE, { x: 0.5, y: 1.05, w: 0.06, h: 0.38, fill: { color: C.accent1 }, line: { color: C.accent1 }, objectName: "owasp definition bar" });
  txt(s, [{ text: "OWASP とは　", options: { bold: true, color: C.accent1 } }, { text: "ソフトウェア（特に Web やアプリ）のセキュリティを良くするための非営利の国際コミュニティ（Open Worldwide Application Security Project、旧称 Open Web Application Security Project）。成果は誰でも無料で使え、代表的な弱点をまとめた「Top 10」が広く使われている", options: { color: C.text2 } }], { x: 0.66, y: 1.05, w: 8.8, h: 0.38, fontSize: 8.5, valign: "middle" });
  card(s, 0.5, 1.5, 5.2, 2.66, C.background2, "owasp web card");
  txt(s, "OWASP Top 10:2025（Web アプリ）", { x: 0.68, y: 1.54, w: 4.9, h: 0.34, fontSize: 12, bold: true, color: C.text2, valign: "middle" });
  const web = [
    ["A01", "アクセス制御の不備", "公開 API の認可・管理画面（項目3）"],
    ["A02", "設定の不備", "版の表示・.env・平文の鍵（項目4・6）"],
    ["A03", "供給網の失敗", "古い部品のまま＝パッチの遅れ（項目2）"],
    ["A04", "暗号の失敗", "使い捨てパスワードの平文保存（項目3）"],
    ["A05", "インジェクション", "SQL インジェクションの試行（4枚目）"],
    ["A07", "認証の失敗", "多要素認証を回避される（項目3）"],
    ["A09", "ログとアラートの失敗", "偵察に気づけない → R35・R3（項目5）"],
  ];
  web.forEach(([id, h, b], i) => {
    const y = 1.86 + i * 0.32;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.68, y: y + 0.03, w: 0.62, h: 0.26, fill: { color: C.accent1 }, line: { color: C.accent1 }, rectRadius: 0.08, objectName: "owasp id " + id });
    txt(s, id, { x: 0.68, y: y + 0.03, w: 0.62, h: 0.26, fontSize: 10, bold: true, color: C.background1, align: "center", valign: "middle" });
    txt(s, h, { x: 1.42, y, w: 1.55, h: 0.32, fontSize: 10, bold: true, color: C.text2, valign: "middle" });
    txt(s, b, { x: 2.95, y, w: 2.68, h: 0.32, fontSize: 8.5, color: C.text1, valign: "middle" });
  });
  card(s, 5.9, 1.5, 3.6, 2.66, C.text2, "owasp llm card");
  txt(s, "OWASP Top 10 for LLM 2025（AI）", { x: 6.08, y: 1.54, w: 3.3, h: 0.34, fontSize: 12, bold: true, color: C.accent6, valign: "middle" });
  const llm = [
    ["LLM06", "過剰な権限", "エージェントに渡す権限 G1〜G6（項目6）"],
    ["LLM04", "データとモデルの汚染", "永続メモリへの書き込み R32（項目6）"],
    ["LLM09", "誤った情報", "AI 診断の「問題なし」をうのみにする（項目7）"],
    ["LLM01", "プロンプトインジェクション", "参考：自社の AI を外に出すなら最初に確かめる"],
  ];
  llm.forEach(([id, h, b], i) => {
    const y = 1.88 + i * 0.56;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 6.08, y: y + 0.03, w: 0.78, h: 0.3, fill: { color: "4F7CAC" }, line: { color: "4F7CAC" }, rectRadius: 0.08, objectName: "owasp id " + id });
    txt(s, id, { x: 6.08, y: y + 0.03, w: 0.78, h: 0.3, fontSize: 10.5, bold: true, color: C.background1, align: "center", valign: "middle" });
    txt(s, h, { x: 6.98, y, w: 2.4, h: 0.32, fontSize: 10.5, bold: true, color: C.background1, valign: "middle" });
    txt(s, b, { x: 6.08, y: y + 0.32, w: 3.3, h: 0.22, fontSize: 8.5, color: C.background2, valign: "middle" });
  });
  txt(s, "似ているが別物：どちらも「データのつもりの入力が命令として扱われる」インジェクションの仲間", { x: 0.5, y: 4.19, w: 9.0, h: 0.2, fontSize: 8.5, bold: true, color: C.text2, valign: "middle" });
  [["OS コマンドインジェクション（A05・CWE-78）", "入力がサーバーの OS コマンドに混ざり、サーバー上で命令が動く。相手は機械なので、入力と命令を分けて扱えば確実に防げる"], ["プロンプトインジェクション（LLM01）", "入力や、AI が読んだ Web ページ・資料の文章が AI への指示に混ざる。指示と文章が同じ言葉の中にあるので完全には防ぎにくい。AI が読みに行った先に仕込まれることもある"]].forEach(([h, b], i) => {
    const x = 0.5 + i * 4.55;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 4.41, w: 4.45, h: 0.5, fill: { color: C.background1 }, line: { color: i === 0 ? C.accent1 : "4F7CAC", width: 1 }, rectRadius: 0.06, objectName: "injection compare " + (i + 1) });
    txt(s, [{ text: h + "  ", options: { bold: true, color: i === 0 ? C.accent1 : "4F7CAC" } }, { text: b, options: { color: C.text1 } }], { x: x + 0.1, y: 4.41, w: 4.27, h: 0.5, fontSize: 8, valign: "middle" });
  });
  txt(s, "出典：OWASP（https://owasp.org）、OWASP Top 10（https://owasp.org/www-project-top-ten/）、OWASP Top 10 for LLM Applications 2025。番号と名前は公式、日本語は意訳。対応づけはこの資料の判断。2021 年版と番号が違うものがある（例：インジェクション A03 → A05）", { x: 0.5, y: 4.94, w: 9.0, h: 0.28, fontSize: 7, color: C.accent5 });
  s.addNotes("最初に OWASP とは何かを一言で言うと、ソフトウェアのセキュリティを良くするための非営利の国際コミュニティです。成果は誰でも無料で使えて、その代表が今日使う Top 10 です。Web アプリの弱点の代表的な一覧が OWASP Top 10 で、2025年版が最新です。開発会社や診断会社とも通じる共通の言葉なので、今日の話がこの一覧のどれに当たるかを並べました。公開 API の認可は A01、設定ファイルの露出や版の表示は A02、パッチの遅れは古い部品を使い続けることなので A03、ワンタイムパスワードの平文保存は A04、SQL インジェクションの試行は A05、多要素認証の回避は A07、偵察に気づけないことは A09 です。右は、AI を使うアプリ向けの OWASP Top 10 for LLM です。6番の自社の AI 利用は、権限の渡しすぎの LLM06 と、メモリの汚染の LLM04 に、7番の AI 診断のうのみは誤った情報の LLM09 に当たります。プロンプトインジェクションの LLM01 は今日の7項目には入っていませんが、自社の AI を社外の人に使わせるなら最初に確かめる項目なので参考に載せました。設定ファイルの平文の API キーは、AI 特有というより設定の不備なので、Web 側の A02 の話として扱っています。日本語の名前は私の意訳で、対応づけも公式のものではありません。2021年版とは番号が変わったものがある点にも注意してください。 最後に、プロンプトインジェクションと OS コマンドインジェクションの違いです。どちらも、データのつもりの入力が命令として扱われるインジェクションの仲間ですが、別物として扱います。OS コマンドインジェクションは、相手がサーバーのシェルという機械なので、入力と命令を分けて扱えば確実に防げます。プロンプトインジェクションは、相手が AI で、指示と文章が同じ言葉の中に混ざるため、きれいに分ける仕組みがなく、完全には防ぎにくいものです。しかも、利用者が直接入力しなくても、AI が読みに行った Web ページや資料に仕込まれて成立することがあります。だからこの資料では、A05 と LLM01 を別の項目として扱っています。");

  // ===== 18 CISSP (8 domains, reference) =====
  s = content(SEC.fw, "参考：CISSP の8分野で見ると（セキュリティ担当向け）");
  const IC = { 1: C.accent1, 2: C.accent1, 3: C.accent2, 4: C.accent2, 5: C.accent3, 6: "4F7CAC", 7: "4F7CAC", R35: C.text2 };
  const doms = [
    [1, "セキュリティと\nリスク管理", "何から守り、どの順で直すかを決める", [2, 7]],
    [2, "資産の\nセキュリティ", "何を持ち、どこに置いたかを知る", [1, 4]],
    [3, "アーキテクチャと\nエンジニアリング", "守りやすい形に作る（隔離・AI の組み込み方）", [3, 6]],
    [4, "通信と\nネットワーク", "外から届く経路を絞り、ログを取る", [1, 3, "R35"]],
    [5, "ID と\nアクセス管理", "誰が何をできるか（多要素認証・最小権限）", [3, 6]],
    [6, "評価と\nテスト", "点検し、結果を人が確かめる", [1, 7, "R35"]],
    [7, "セキュリティ\n運用", "パッチ・監視・異常への対応", [2, 5, "R35"]],
    [8, "ソフトウェア\n開発", "コードと設定に秘密や穴を残さない", [4, 6]],
  ];
  doms.forEach(([n, h, b, items], i) => {
    const colN = i % 4, rowN = Math.floor(i / 4);
    const x = 0.5 + colN * 2.3, y = 1.12 + rowN * 1.78;
    card(s, x, y, 2.1, 1.62, C.background2, "cissp domain " + n);
    s.addShape(pres.shapes.OVAL, { x: x + 0.14, y: y + 0.14, w: 0.42, h: 0.42, fill: { color: C.background1 }, line: { color: C.text2, width: 1.25 }, objectName: "domain circle" });
    txt(s, String(n), { x: x + 0.14, y: y + 0.14, w: 0.42, h: 0.42, fontSize: 13, bold: true, color: C.text2, align: "center", valign: "middle" });
    txt(s, h, { x: x + 0.64, y: y + 0.08, w: 1.42, h: 0.54, fontSize: 10.5, bold: true, color: C.text2, valign: "middle" });
    txt(s, b, { x: x + 0.14, y: y + 0.66, w: 1.84, h: 0.5, fontSize: 9.5, color: C.text1 });
    items.forEach((it, j) => {
      const w = it === "R35" ? 0.52 : 0.36, cx = x + 0.14 + j * 0.44 + (j > 0 && items[j - 1] === "R35" ? 0.16 : 0);
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: cx, y: y + 1.2, w, h: 0.3, fill: { color: IC[it] }, line: { color: IC[it] }, rectRadius: 0.1, objectName: "item chip" });
      txt(s, String(it), { x: cx, y: y + 1.2, w, h: 0.3, fontSize: 10, bold: true, color: it === 5 ? C.text2 : C.background1, align: "center", valign: "middle" });
    });
  });
  txt(s, "出典：ISC2「CISSP Certification Exam Outline」（2024-04-15 から、分野名は意訳）。白い丸の数字は CISSP の8分野、色の札は7項目と R35 の番号。1つの対策が複数の分野にまたがる。対応づけはこの資料での整理で、公式の対応表ではない", { x: 0.5, y: 4.72, w: 9.0, h: 0.4, fontSize: 10, color: C.accent5 });
  s.addNotes("これは参考の1枚で、主にセキュリティ担当や CISO の方向けです。セキュリティの資格 CISSP では、守りを8つの分野に分けて考えます。今日の7項目と R35 がどの分野の守りかを並べました。たとえば、パッチを早く当てる2番は、どの順で直すかを決めるリスク管理と、日々のセキュリティ運用の両方に入ります。管理画面の隔離と多要素認証の3番は、ネットワークと、ID とアクセス管理にまたがります。AI 診断をうのみにしない7番は、評価とテストの話です。8分野のどこかが空いていないかを見ると、抜けている対策に気づけます。この対応づけは私の整理で、ISC2 の公式の対応表ではありません。");

  // ===== 19 First week =====
  pres.addSection({ title: SEC.end });
  s = content(SEC.end, "最初の1週間でやること");
  const wk = [
    ["search", "露出を確認する", "netcheck を自社の資産に回す。管理面が外から届いていないか"],
    ["key", "秘密情報を棚卸しする", "gitleaks を履歴ごと回し、見つかった鍵は無効化して作り直す"],
    ["door", "外向き通信を絞る", "サーバー系から LLM API とメッセージングへの通信を既定で遮断"],
    ["lock", "IAM を絞る", "すべてを許す設定を探し、必要な範囲に絞る"],
    ["radar", "検知を入れる", "R1・R4・R2 から、アラートだけで始める"],
    ["patch", "復旧を確かめる", "書き換えられないバックアップから、実際に戻せるか試す"],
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
  [["48.0%", "不正アクセスを受けた中小企業のうち、脆弱性（パッチの未適用など）を突かれた割合。いちばん多い手口"], ["平均5.8日", "被害から復旧までの日数。被害額は平均73万円、取引先に影響が出た企業は約7割"]].forEach(([big, lab], i) => {
    const x = 0.62 + i * 4.5;
    txt(s, big, { x, y: 4.13, w: 1.15, h: 0.52, fontSize: 15, bold: true, color: C.accent2, valign: "middle" });
    txt(s, lab, { x: x + 1.15, y: 4.13, w: 3.2, h: 0.52, fontSize: 9, color: C.background1, valign: "middle" });
  });
  txt(s, "出典：IPA「2024年度 中小企業における情報セキュリティ対策に関する実態調査」報告書（2025年5月）・プレスリリース https://www.ipa.go.jp/pressrelease/2024/press20250214.html、IPA「SECURITY ACTION」https://www.ipa.go.jp/security/security-action/ を基に作成", { x: 0.5, y: 5.0, w: 9.0, h: 0.22, fontSize: 7, color: C.accent5 });
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.5, y: 4.71, w: 9.0, h: 0.27, fill: { color: C.background1 }, line: { color: C.accent3, width: 1 }, rectRadius: 0.06, objectName: "security action" });
  txt(s, [{ text: "次の一歩　", options: { bold: true, color: C.accent3 } }, { text: "6か条と「5分でできる！自社診断」で点検し、IPA の SECURITY ACTION（一つ星・二つ星）で自己宣言。補助金で加点の例も", options: { color: C.text2 } }], { x: 0.62, y: 4.71, w: 8.8, h: 0.27, fontSize: 8.5, valign: "middle" });
  s.addNotes("防御プレイブックの、最初の1週間でやることの優先順です。露出の確認と秘密情報の棚卸しから始め、サーバー系からの外向き通信と IAM を絞り、検知はアラートだけで入れ、最後に実際に復旧できるかを試します。プレイブックのこの節では、検知は足場を取られた後に効く R1・R4・R2 を先に挙げています。今日お話しした R35 と R3 は、7項目の5番として、外から届く面のログを持っている会社なら並行して入れられます。 下の2つの数字は、IPA が全国の中小企業4191社に聞いた2024年度の実態調査からです。不正アクセスを受けた企業の約半分が、パッチを当てていない脆弱性を突かれていました。復旧には平均で5.8日かかり、取引先に影響が出た企業は約7割です。2番目の「早く直す」と、6番目の「戻せるか試す」が、数字の上でも効くところだと言えます。 その先の一歩として、IPA の SECURITY ACTION があります。中小企業が自分で情報セキュリティ対策に取り組むことを宣言する制度で、一つ星と二つ星があります。6か条と5分でできる自社診断で点検してから宣言すると、ロゴマークが使えます。埼玉県の補助金のように、審査で加点になる例もあります。");

  // ===== 20 Summary + limits (dark) =====
  s = pres.addSlide({ sectionTitle: SEC.end });
  s.background = { color: HEX.dk2 };
  txt(s, "まとめ", { x: 0.5, y: 0.35, w: 9.0, h: 0.6, fontSize: 26, bold: true, color: C.background1, valign: "middle" });
  const sum = [
    ["手口は同じ、速さと規模が変わった", "公開直後の脆弱性を、相手を選ばず狙われる前提で"],
    ["減らす・早く直す・気づく", "外から見える面を閉じ、境界から直し、R35・R3 で偵察に気づく"],
    ["自社の AI も守る対象", "設定・メモリ・権限を見直し、AI の判定は人が確かめる"],
  ];
  sum.forEach(([h, b], i) => {
    const y = 1.2 + i * 1.08;
    num(s, i + 1, 0.5, y, 0.55, C.accent1, 18);
    txt(s, h, { x: 1.2, y: y - 0.04, w: 4.3, h: 0.4, fontSize: 15, bold: true, color: C.background1, valign: "middle" });
    txt(s, b, { x: 1.2, y: y + 0.38, w: 4.3, h: 0.5, fontSize: 12, color: C.accent6 });
  });
  card(s, 5.85, 1.15, 3.65, 3.55, "22314F", "limits card");
  txt(s, "この資料の限界", { x: 6.08, y: 1.3, w: 3.2, h: 0.4, fontSize: 14, bold: true, color: C.accent2, valign: "middle" });
  txt(s, bl([
    "7項目の優先順位は推測を含む",
    "レポートの数字はリポジトリでの転記で、独立には確かめていない",
    "R35 の検証は合成ログまで。実機のログでは未確認",
    "IPA・OWASP・CISSP との対応づけはこの資料での整理",
    "攻撃の手順は扱っていない",
  ]), { x: 6.08, y: 1.8, w: 3.2, h: 2.8, fontSize: 11, color: C.background1, paraSpaceAfter: 6 });
  txt(s, "資料の元: github.com/w-index-m/ai-agent-attack-defense（security-scan/defense-playbook.ja.md ほか）", { x: 0.5, y: 4.9, w: 9.0, h: 0.35, fontSize: 10, color: C.background2 });
  s.addNotes("まとめです。手口は同じで、速さと規模が変わった。だから外から見える面を減らし、境界の機器から早く直し、偵察に気づく。そして自社の AI も守る対象で、その判定は人が確かめる。右は、この資料の限界です。優先順位の付け方には推測が入っていること、レポートの数字は独立に確かめていないこと、R35 は実機のログではまだ試していないこと、IPA の10大脅威や OWASP、CISSP との対応づけは私の整理で公式の対応表ではないこと、を明記しておきます。");

  // ===== 21 References =====
  s = content(SEC.end, "出典一覧");
  const refRows = [["資料", "この資料で使った所", "URL"], ["IPA「情報セキュリティ10大脅威 2026」（組織編 解説書を含む）", "16枚目（順位・3位の中身）", "https://www.ipa.go.jp/security/10threats/10threats2026.html"], ["IPA「中小企業の情報セキュリティ対策ガイドライン 第4.0版」", "16枚目（6か条・自社診断）", "https://www.ipa.go.jp/security/guide/sme/about.html"], ["IPA「サプライチェーン強化に向けたセキュリティ対策評価制度（SCS評価制度）」", "17枚目（★3・★4）", "https://www.ipa.go.jp/security/scs/details.html"], ["IPA「2024年度 中小企業における情報セキュリティ対策に関する実態調査」報告書（2025年5月）", "20枚目（48.0%・5.8日など）", "IPA 公式サイト参照"], ["IPA プレスリリース「2024年度中小企業等実態調査結果」速報版（2025-02-14）", "20枚目（同上）", "https://www.ipa.go.jp/pressrelease/2024/press20250214.html"], ["IPA「SECURITY ACTION」（中小企業の自己宣言制度）", "20枚目（次の一歩）", "https://www.ipa.go.jp/security/security-action/"], ["OWASP（団体）と OWASP Top 10:2025", "18枚目", "https://owasp.org ／ https://owasp.org/www-project-top-ten/ ／ https://owasp.org/Top10/2025/"], ["OWASP Top 10 for LLM Applications 2025", "18枚目", "https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/"], ["ISC2「CISSP Certification Exam Outline」（2024-04-15 から）", "19枚目（8分野）", "https://www.isc2.org/Certifications/cissp/Certification-Exam-Outline"], ["Unit 42・GTIG/Mandiant・JPCERT/CC・Macnica・Scutum・NISC の各レポート", "3〜12枚目（各スライドに出典名）", "リポジトリの調査メモ（security-scan/）に URL"], ["ai-agent-attack-defense リポジトリ（防御プレイブック・検知ルール R35 ほか）", "全体", "github.com/w-index-m/ai-agent-attack-defense"]];
  s.addTable(refRows.map((r, i) => i === 0 ? r.map((t) => th(t)) : r.map((t, j) => (i % 2 ? td : tdz)(t, { fontSize: j === 2 ? 7 : 7.5, bold: j === 0, color: C.text2 }))), { x: 0.5, y: 1.0, w: 9.0, colW: [4.25, 1.75, 3.0], rowH: 0.27, border: { type: "solid", pt: 0.5, color: "D5DCE6" }, objectName: "references table" });
  txt(s, "引用は要約・意訳で、原文のままではない（各資料を基に作成）。対応づけ（どの項目に当たるか）はこの資料の判断", { x: 0.5, y: 5.06, w: 9.0, h: 0.18, fontSize: 7.5, color: C.accent5 });
  s.addNotes("この資料で使った出典の一覧です。IPA の資料は、要約や意訳をしているので「を基に作成」としています。OWASP と CISSP は分類と名前だけを使い、どの項目に当たるかは私の判断です。背景のレポートの URL は、リポジトリの security-scan フォルダの調査メモに載せています。");

  await pres.writeFile({ fileName: OUT });
  if (applyTheme) await applyTheme(OUT, THEME);
  console.log("wrote", OUT);
})();
