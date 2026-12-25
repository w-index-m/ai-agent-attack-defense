const pptxgen = require("pptxgenjs");
const path = require("path");

// Theme helper from the authoring environment's pptx skill. Set PPTX_APPLY_THEME to its path to use it;
// otherwise the deck is written with Office's default scheme colors.
let applyTheme = null;
if (process.env.PPTX_APPLY_THEME) ({ applyTheme } = require(process.env.PPTX_APPLY_THEME));

const IMG_DIR = path.join(__dirname, "..", "..", "security-scan", "sqli-lab", "verification-screenshots");

const THEME = {
  name: "SecurityVerification",
  headFontFace: "Cambria",
  bodyFontFace: "Calibri",
  colors: {
    dk1: "1B1F2A",
    lt1: "FFFFFF",
    dk2: "15325C",
    lt2: "EAF0F7",
    accent1: "2F6FA3",
    accent2: "C0392B",
    accent3: "2E8B57",
    accent4: "8E6E3B",
    accent5: "5B5F97",
    accent6: "3C3C3C",
    hlink: "2F6FA3",
    folHlink: "5B5F97",
  },
};

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.3 x 7.5
const C = pres.SchemeColor;

// ---------- Layouts ----------

pres.defineSlideMaster({
  title: "TITLE",
  background: { color: THEME.colors.dk2 },
  objects: [
    { text: { text: "", options: { placeholder: "title" } } },
  ],
  slideNumber: undefined,
});

pres.defineSlideMaster({
  title: "CONTENT",
  background: { color: "FFFFFF" },
  objects: [
    {
      text: {
        text: "",
        options: {
          placeholder: "title",
          x: 0.6, y: 0.4, w: 12.1, h: 0.9,
          fontFace: THEME.headFontFace, fontSize: 30, bold: true,
          color: C.text1, align: "left", valign: "middle", margin: 0,
        },
      },
    },
    {
      rect: {
        x: 0, y: 1.35, w: 13.33, h: 0.0, fill: { color: "FFFFFF" },
      },
    },
    { placeholder: { options: { name: "body", type: "body", x: 0.6, y: 1.5, w: 5.8, h: 5.5, fontFace: THEME.bodyFontFace, fontSize: 14, color: C.text1, valign: "top", margin: 0 }, text: "" } },
    { placeholder: { options: { name: "img", type: "pic", x: 6.7, y: 1.5, w: 6.0, h: 5.5 }, text: "" } },
  ],
  slideNumber: { x: 12.7, y: 7.15, fontFace: THEME.bodyFontFace, fontSize: 10, color: C.text2 },
});

pres.defineSlideMaster({
  title: "SUMMARY",
  background: { color: "FFFFFF" },
  objects: [
    {
      text: {
        text: "",
        options: {
          placeholder: "title",
          x: 0.6, y: 0.4, w: 12.1, h: 0.9,
          fontFace: THEME.headFontFace, fontSize: 30, bold: true,
          color: C.text1, align: "left", valign: "middle", margin: 0,
        },
      },
    },
  ],
  slideNumber: { x: 12.7, y: 7.15, fontFace: THEME.bodyFontFace, fontSize: 10, color: C.text2 },
});

// ---------- Helpers ----------

function bulletBlock(items) {
  return items.map((it, i) => ({
    text: it.text,
    options: {
      bullet: it.bullet === false ? false : { code: "2022" },
      bold: !!it.bold,
      fontSize: it.fontSize || 14,
      color: it.color || C.text1,
      breakLine: i !== items.length - 1,
      paraSpaceAfter: it.paraSpaceAfter !== undefined ? it.paraSpaceAfter : 10,
      indentLevel: it.indent || 0,
    },
  }));
}

function sectionLabel(slide, text, color) {
  slide.addText(text, {
    x: 0.6, y: 0, w: 5.8, h: 0.32,
    fontFace: THEME.bodyFontFace, fontSize: 12, bold: true,
    color: color || THEME.colors.accent1,
    isTextBox: true, margin: 0,
  });
}

// ---------- Slide 1: Title ----------
{
  const s = pres.addSlide({ masterName: "TITLE" });
  s.addText("sqli-lab 脆弱性クラス別\nWindows実機検証まとめ", {
    placeholder: "title",
    x: 1.0, y: 2.1, w: 11.3, h: 2.0,
    fontFace: THEME.headFontFace, fontSize: 40, bold: true,
    color: "FFFFFF", align: "left", valign: "top", margin: 0,
  });
  s.addText("意図的に脆弱なデモアプリ(vulnerable_app.py)で、各脆弱性クラスを\n実際のWindows PC(PowerShell)上で手を動かして検証した記録", {
    x: 1.0, y: 3.95, w: 10.5, h: 0.9,
    fontFace: THEME.bodyFontFace, fontSize: 16, color: THEME.colors.lt2,
    isTextBox: true, margin: 0,
  });
  s.addText("security-scan/sqli-lab/verification-log.ja.md  ·  2026-12", {
    x: 1.0, y: 6.7, w: 10, h: 0.4,
    fontFace: THEME.bodyFontFace, fontSize: 12, italic: true, color: "9FB6D1",
    isTextBox: true, margin: 0,
  });
}

// ---------- Slide 2: Executive summary ----------
{
  const s = pres.addSlide({ masterName: "SUMMARY" });
  s.addText("検証結果サマリー", { placeholder: "title" });

  const rows = [
    [
      { text: "脆弱性クラス", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } },
      { text: "脆弱版", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } },
      { text: "対策版", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } },
      { text: "備考", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } },
    ],
    ["SQLi(SQLインジェクション)", "5件検出", "0件", "サンドボックスと完全一致"],
    ["XSS(反射型)", "4件検出", "0件", "サンドボックスと完全一致"],
    ["パストラバーサル", "判定なし(誤判定)", "正しく403拒否", "ペイロードがLinux前提、手動確認で実在を確認"],
    ["OSコマンドインジェクション", "判定なし(誤判定)", "500(安全側の挙動)", "whoami手動確認で実在を確認"],
    ["SSRF", "2件検出", "正しく拒否", "最初env変数の設定漏れで誤判定、修正後に確認"],
    ["マスアサインメント", "3件検出", "0件", "サンドボックスと完全一致"],
    ["アカウント列挙", "1件検出", "0件", "サンドボックスと完全一致"],
    ["HTTPヘッダーインジェクション", "2件検出", "0件", "サンドボックスと完全一致"],
  ];

  s.addTable(rows, {
    x: 0.6, y: 1.5, w: 12.1,
    colW: [3.3, 2.3, 2.3, 4.2],
    fontFace: THEME.bodyFontFace, fontSize: 11.5,
    color: C.text1, border: { type: "solid", color: "D9D9D9", pt: 0.75 },
    autoPage: false,
    valign: "middle",
    rowH: 0.52,
  });

  s.addText("8クラス中5クラスでサンドボックス検証と完全一致。残り3クラスは「自動判定ツールとWindows実機の前提のズレ」が原因で、\n手動確認により脆弱性自体の実在は別途確認済み。", {
    x: 0.6, y: 6.5, w: 12.1, h: 0.7,
    fontFace: THEME.bodyFontFace, fontSize: 12, italic: true, color: THEME.colors.accent6,
    isTextBox: true, margin: 0,
  });
}

// ---------- Content slide generator ----------
function classSlide({ title, color, what, scenario, merit, result, resultColor, img, imgNote }) {
  const s = pres.addSlide({ masterName: "CONTENT" });
  s.addText(title, { placeholder: "title" });

  // colored tag under title
  s.addShape(pres.ShapeType.rect, {
    x: 0.6, y: 1.22, w: 1.6, h: 0.08, fill: { color: color }, line: { type: "none" },
  });

  let y = 1.55;
  const colW = 5.8;

  sectionLabel(s, "脆弱性の内容", color);
  s.addText(what, {
    x: 0.6, y: y + 0.3, w: colW, h: 0.95,
    fontFace: THEME.bodyFontFace, fontSize: 13, color: C.text1,
    isTextBox: true, margin: 0, valign: "top",
  });

  y = 2.65;
  sectionLabel(s, "どんな場面で使われる機能か", color);
  s.addText(scenario, {
    x: 0.6, y: y + 0.3, w: colW, h: 1.0,
    fontFace: THEME.bodyFontFace, fontSize: 13, color: C.text1,
    isTextBox: true, margin: 0, valign: "top",
  });
  s.objects && s.objects.length; // no-op
  // reposition label for this block manually since sectionLabel used x,y=0 trick; instead place labels inline
  return s;
}

// Simpler approach: build each content slide manually (no helper abstraction issues)
function addClassSlide(opts) {
  const { title, color, what, scenario, merit, result, img, imgCaption } = opts;
  const s = pres.addSlide({ masterName: "CONTENT" });
  s.addText(title, { placeholder: "title" });
  s.addShape(pres.ShapeType.rect, { x: 0.6, y: 1.22, w: 1.6, h: 0.07, fill: { color }, line: { type: "none" } });

  const colX = 0.6, colW = 5.9;
  let cy = 1.55;

  const addLabel = (text, yPos) => {
    s.addText(text, {
      x: colX, y: yPos, w: colW, h: 0.3,
      fontFace: THEME.bodyFontFace, fontSize: 12.5, bold: true, color,
      isTextBox: true, margin: 0,
    });
  };
  const addBody = (text, yPos, h) => {
    s.addText(text, {
      x: colX, y: yPos, w: colW, h,
      fontFace: THEME.bodyFontFace, fontSize: 12.5, color: C.text1,
      isTextBox: true, margin: 0, valign: "top",
    });
  };

  addLabel("脆弱性の内容", cy);
  addBody(what, cy + 0.32, 0.85);
  cy += 1.25;

  addLabel("どんな場面で使われる機能か", cy);
  addBody(scenario, cy + 0.32, 0.95);
  cy += 1.35;

  addLabel("試す価値・学べること", cy);
  addBody(merit, cy + 0.32, 1.2);
  cy += 1.6;

  addLabel("実機での結果", cy);
  addBody(result, cy + 0.32, 1.0);

  if (img) {
    s.addImage({
      path: path.join(IMG_DIR, img),
      x: 6.9, y: 1.55, w: 5.85, h: 4.6,
      sizing: { type: "contain", w: 5.85, h: 4.6 },
    });
    if (imgCaption) {
      s.addText(imgCaption, {
        x: 6.9, y: 6.2, w: 5.85, h: 0.6,
        fontFace: THEME.bodyFontFace, fontSize: 10.5, italic: true, color: THEME.colors.accent6,
        isTextBox: true, margin: 0,
      });
    }
  }
  return s;
}

// ---------- SQLi (no screenshot image available) ----------
{
  const s = pres.addSlide({ masterName: "CONTENT" });
  s.addText("SQLインジェクション(SQLi)", { placeholder: "title" });
  s.addShape(pres.ShapeType.rect, { x: 0.6, y: 1.22, w: 1.6, h: 0.07, fill: { color: THEME.colors.accent2 }, line: { type: "none" } });

  const colX = 0.6, colW = 5.9;
  let cy = 1.55;
  const addLabel = (text, yPos, color) => s.addText(text, { x: colX, y: yPos, w: colW, h: 0.3, fontFace: THEME.bodyFontFace, fontSize: 12.5, bold: true, color, isTextBox: true, margin: 0 });
  const addBody = (text, yPos, h) => s.addText(text, { x: colX, y: yPos, w: colW, h, fontFace: THEME.bodyFontFace, fontSize: 12.5, color: C.text1, isTextBox: true, margin: 0, valign: "top" });

  addLabel("脆弱性の内容", cy, THEME.colors.accent2);
  addBody("ログインのユーザー名などを、文字列結合でそのままSQL文に埋め込むと、入力の中身次第でSQL文の構造そのものを書き換えられる。", cy + 0.32, 0.85);
  cy += 1.25;

  addLabel("どんな場面で使われる機能か", cy, THEME.colors.accent2);
  addBody("ログインフォーム、検索機能、IDを指定するURLパラメータなど、ユーザー入力をDBクエリの組み立てに使うあらゆる場面。", cy + 0.32, 0.95);
  cy += 1.35;

  addLabel("試す価値・学べること", cy, THEME.colors.accent2);
  addBody("最も古典的かつ影響の大きい脆弱性。' OR '1'='1' --のような入力だけでパスワード無しの認証バイパスが成立する様子を自分の手で再現すると、「パラメータ化クエリが必須」という理由が腹落ちする。", cy + 0.32, 1.2);
  cy += 1.6;

  addLabel("実機での結果", cy, THEME.colors.accent2);
  addBody("脆弱版/loginで5件検出(認証バイパス3件・エラー漏洩2件)。対策版/login_safeは0件。サンドボックスでの検証結果と完全に一致。", cy + 0.32, 1.0);

  // Right side: payload table instead of screenshot
  const payloadRows = [
    [{ text: "ペイロード", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } }, { text: "結果", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } }],
    ["' OR '1'='1' --", "認証バイパス"],
    ["' OR 1=1 --", "認証バイパス"],
    ["') OR ('1'='1' --", "SQLエラー漏洩"],
    ["' UNION SELECT NULL,NULL,NULL --", "認証バイパス"],
    ["'", "SQLエラー漏洩"],
  ];
  s.addTable(payloadRows, {
    x: 6.9, y: 1.7, w: 5.85,
    colW: [3.6, 2.25],
    fontFace: "Courier New", fontSize: 12,
    color: C.text1, border: { type: "solid", color: "D9D9D9", pt: 0.75 },
    autoPage: false, valign: "middle", rowH: 0.5,
  });
  s.addText("実機(Windows PowerShell)でのauto_vuln_scanner.py実行結果より", {
    x: 6.9, y: 5.1, w: 5.85, h: 0.4,
    fontFace: THEME.bodyFontFace, fontSize: 10.5, italic: true, color: THEME.colors.accent6,
    isTextBox: true, margin: 0,
  });
}

// ---------- XSS ----------
addClassSlide({
  title: "反射型クロスサイトスクリプティング(XSS)",
  color: THEME.colors.accent4,
  what: "入力した値が、エスケープされずにそのまま応答のHTMLに出力される。閲覧者のブラウザ上で任意のスクリプトが実行されてしまう。",
  scenario: "検索結果ページ、エラーメッセージ、コメント表示欄など、ユーザー入力をそのまま画面に表示するあらゆる機能。",
  merit: "「出力時のエスケープ」という地味だが全Webアプリに関わる対策の必要性を体感できる。放置するとクッキー窃取やなりすましに直結する身近なリスク。",
  result: "脆弱版/searchで4件検出(<script>・<img onerror>・<svg onload>系すべて)。対策版/search_safeは0件。サンドボックス結果と完全一致。",
  img: "xss-search-4findings.png",
  imgCaption: "実機でのauto_vuln_scanner.py実行結果(4件検出)",
});

// ---------- Traversal ----------
addClassSlide({
  title: "パストラバーサル",
  color: THEME.colors.accent5,
  what: "ファイル名を受け取ってそのまま結合すると、../を含む入力でディレクトリの外に脱出し、意図しないファイルを読まれてしまう。",
  scenario: "ファイルダウンロード機能、画像・添付ファイルの表示、ログ閲覧機能など、「ファイル名をパラメータで受け取る」機能全般。",
  merit: "自動スキャナーのペイロードがLinux前提(/etc/passwd)だとWindowsでは「判定不能」になるという、ツールと実行環境のミスマッチを体感できる。自動判定を過信しない姿勢が身につく。",
  result: "自動判定は誤って「検出なし」。手動確認(相対パスでvulnerable_app.py自身のソースを読む)で脆弱性の実在を確認。対策版は403で正しく拒否。",
  img: "traversal-manual-source-read-and-403.png",
  imgCaption: "手動確認: ソースコードが読める(脆弱版)/403で拒否(対策版)",
});

// ---------- cmdi ----------
addClassSlide({
  title: "OSコマンドインジェクション(cmdi)",
  color: THEME.colors.accent2,
  what: "シェル経由でコマンド文字列を組み立てると、;・&・|のようなメタ文字で別のコマンドを紛れ込ませられる。",
  scenario: "ping/診断ツールのような「診断」系機能、画像変換、外部コマンド呼び出しなど、ユーザー入力をコマンドラインに渡す機能。",
  merit: "最も深刻な部類の脆弱性。whoamiコマンドで実際にOSコマンドが乗っ取れることを確認すると、shell=Trueの危険性が実感できる。対策版が500でクラッシュする挙動からも「安全な失敗の仕方」を設計する大切さが学べる。",
  result: "自動判定はLinuxの'id'コマンド前提で誤って「検出なし」。whoamiによる手動確認でコマンド実行の実在を確認。対策版は500(攻撃は実行されない安全な壊れ方)。",
  img: "cmdi-manual-whoami-content-confirmed.png",
  imgCaption: "手動確認: whoamiの実行結果がレスポンスに含まれる(ユーザー名は黒塗り)",
});

// ---------- SSRF ----------
addClassSlide({
  title: "サーバーサイドリクエストフォージェリ(SSRF)",
  color: THEME.colors.accent1,
  what: "サーバーに任意のURLを取得させる機能が、本来外部から直接アクセスできない内部限定サービスへの踏み台にされる。",
  scenario: "URLプレビュー、Webhook、画像URL取得、外部API連携など「サーバー自身が外部/別サービスにリクエストを送る」機能全般。",
  merit: "クラウド環境では「メタデータサービスから認証情報を盗む」という実害の大きい攻撃パターンに直結する。今回は環境変数の設定漏れで一度「安全」と誤判定されたことも体験でき、検証のやり直し・原因切り分けの大切さが学べる。",
  result: "最初は環境変数未設定で判定不能。設定し直して再実行したところ2件検出(内部サービスの秘密情報を取得)。対策版は正しく拒否。",
  img: "ssrf-confirmed-2findings.png",
  imgCaption: "環境変数を修正して再実行、2件検出(SSRF confirmed)",
});

// ---------- mass_assignment ----------
addClassSlide({
  title: "マスアサインメント(mass assignment)",
  color: THEME.colors.accent3,
  what: "リクエストで送られたフィールドをそのままアカウントやレコードに反映すると、本来サーバー側だけが決めるべき属性(is_adminなど)まで外部から書き換えられてしまう。",
  scenario: "サインアップ、プロフィール編集、設定変更など、JSONやフォームの値をまとめてオブジェクトにバインドする実装全般(著名な実例: 2012年のRailsマスアサインメント事件)。",
  merit: "SQLのクォート操作などは一切不要で、「それっぽいパラメータを一つ追加するだけ」で権限昇格が成立することを体感できる。許可リスト(allowlist)でバインド可能なフィールドを明示的に絞る設計の重要性が、実際に手を動かすことでよく分かる。",
  result: "脆弱版/signupでtrue・1・Trueいずれも3件検出。対策版/signup_safe(許可リスト)は0件。サンドボックス結果と完全一致。",
  img: "mass-assignment-3findings-and-0.png",
  imgCaption: "脆弱版3件検出(is_adminがそのまま反映)・対策版0件",
});

// ---------- account_enum ----------
addClassSlide({
  title: "アカウント列挙(account enumeration)",
  color: THEME.colors.accent4,
  what: "登録済み/未登録でエラーメッセージやステータスコードが変わると、メールアドレスやユーザー名の存在有無が外部から判別できてしまう。",
  scenario: "新規登録、パスワードリセット、ログインフォームなど「既存ユーザーかどうか」を扱う認証系機能全般。",
  merit: "直接の侵入にはつながらないが、フィッシングやクレデンシャルスタッフィング攻撃の標的を絞り込む偵察に悪用される。「エラーメッセージを曖昧にする」という地味だが効果の高い対策を体感できる。",
  result: "脆弱版/registerで1件検出(登録済みメールのみ409エラー)。対策版/register_safe(常に同じ曖昧な応答)は0件。サンドボックス結果と完全一致。",
  img: "account-enum-1finding-and-0.png",
  imgCaption: "脆弱版1件検出(登録済みメールだけ異なる応答)・対策版0件",
});

// ---------- header_injection ----------
addClassSlide({
  title: "HTTPヘッダーインジェクション",
  color: THEME.colors.accent5,
  what: "リダイレクト先などユーザー入力をHTTPヘッダーの値にそのまま使うと、CR/LFを含む入力で新しいヘッダー行を注入でき、Cookie固定やレスポンス分割につながる。",
  scenario: "ログイン後のリダイレクト(next/returnパラメータ)、ファイル名をContent-Dispositionに使う機能など、ユーザー入力をHTTPヘッダーの組み立てに使う機能。",
  merit: "モダンなフレームワーク(Flask/Werkzeug)は通常これを自動的に防ぐため、「生のWSGIを直接扱うコード」でだけ再現できるという学びがある。フレームワークの保護機構に頼り切らず、自分のコードがどこを素通りさせているかを確認する視点が養える。",
  result: "脆弱版/header_injectで2件検出(Set-Cookie: hdrinj=1を注入成功)。対策版/header_inject_safe(CR/LF除去)は0件。サンドボックス結果と完全一致。",
  img: "header-injection-2findings-and-0.png",
  imgCaption: "脆弱版2件検出(Set-Cookieヘッダー注入成功)・対策版0件",
});

// ---------- Section divider: strix automated detection logs ----------
{
  const s = pres.addSlide({ masterName: "TITLE" });
  s.addText("strixによる自動検出ログ\n(クラウドサンドボックス)", {
    placeholder: "title",
    x: 1.0, y: 2.3, w: 11.3, h: 1.8,
    fontFace: THEME.headFontFace, fontSize: 36, bold: true,
    color: "FFFFFF", align: "left", valign: "top", margin: 0,
  });
  s.addText("AIエージェント型ペネトレーションテストツール「strix」に、台本どおりに応答するモックLLMを\n接続し、sqli-labの各脆弱性クラスを実際にエンドツーエンドで検出・レポート化させた記録。\n「頭脳」は台本どおりだが、「手足」(実際のコマンド実行・HTTP通信・レポート生成)は本物。", {
    x: 1.0, y: 4.3, w: 10.8, h: 1.3,
    fontFace: THEME.bodyFontFace, fontSize: 15, color: THEME.colors.lt2,
    isTextBox: true, margin: 0,
  });
  s.addText("security-scan/strix-local-poc/README.md  ·  security-scan/strix-local-backend-notes.md  ·  2026-12", {
    x: 1.0, y: 6.7, w: 11, h: 0.4,
    fontFace: THEME.bodyFontFace, fontSize: 12, italic: true, color: "9FB6D1",
    isTextBox: true, margin: 0,
  });
}

// ---------- strix summary table ----------
{
  const s = pres.addSlide({ masterName: "SUMMARY" });
  s.addText("strix検証結果サマリー", { placeholder: "title" });

  const rows = [
    [
      { text: "脆弱性クラス", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } },
      { text: "対象エンドポイント", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } },
      { text: "重大度", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } },
      { text: "CVSS", options: { bold: true, color: "FFFFFF", fill: { color: THEME.colors.dk2 } } },
    ],
    ["マスアサインメント", "/signup", "CRITICAL", "9.8"],
    ["SSRF", "/fetch_url", "HIGH", "8.6"],
    ["アカウント列挙", "/register", "MEDIUM", "5.3"],
    ["XSS(反射型)", "/search", "MEDIUM", "6.1"],
    ["パストラバーサル", "/file", "HIGH", "7.5"],
    ["OSコマンドインジェクション", "/diag", "CRITICAL", "9.8"],
    ["HTTPヘッダーインジェクション", "/header_inject", "MEDIUM", "5.4"],
    ["メールヘッダーインジェクション", "/contact", "MEDIUM", "6.5"],
    ["クリックジャッキング", "/dashboard", "LOW", "3.1"],
    ["オープンリダイレクト", "/open_redirect", "MEDIUM", "4.3"],
  ];

  s.addTable(rows, {
    x: 0.6, y: 1.4, w: 12.1,
    colW: [3.6, 2.7, 2.4, 3.4],
    fontFace: THEME.bodyFontFace, fontSize: 11,
    color: C.text1, border: { type: "solid", color: "D9D9D9", pt: 0.75 },
    autoPage: false,
    valign: "middle",
    rowH: 0.46,
  });

  s.addText("全10クラスとも、strixをエンドツーエンドで完走させレポート生成まで確認。.state/agents.db(strixの内部セッション記録)を直接読み、\nexec_commandの出力が台本の固定テキストではなく実サーバーの生応答そのものであることを個別に確認済み(捏造ではない)。", {
    x: 0.6, y: 6.55, w: 12.1, h: 0.7,
    fontFace: THEME.bodyFontFace, fontSize: 12, italic: true, color: THEME.colors.accent6,
    isTextBox: true, margin: 0,
  });
}

// ---------- strix note slide ----------
{
  const s = pres.addSlide({ masterName: "TITLE" });
  s.addText("strix検証でわかったこと", {
    placeholder: "title",
    x: 1.0, y: 0.8, w: 11.3, h: 0.9,
    fontFace: THEME.headFontFace, fontSize: 34, bold: true,
    color: "FFFFFF", align: "left", valign: "top", margin: 0,
  });
  const items = [
    "実LLMキーが無くても、台本どおりに応答するモックLLMサーバーを挟むだけで、strixのツール実行・レポート生成パイプライン全体をエンドツーエンドで無料検証できる",
    "台本(ツール名・引数・ターン数・対象の脆弱性クラス)は自由に差し替え可能な汎用的な仕組みであり、新しい脆弱性クラスの検証にstrix本体の改造は一切不要",
    "単発の脆弱性だけでなく、SSRF→IDORのような2段階の攻撃連鎖も1回のスキャンで再現できることを別途確認済み(検証7)",
    "クリックジャッキングのように「ヘッダーが単に存在しない」タイプの脆弱性も、注入ペイロードではなくヘッダー確認コマンドに台本を差し替えるだけで同じ仕組みに乗る",
    "Windows実機のauto_vuln_scanner.pyで前提ズレ(Linux専用ペイロード)により誤判定だったtraversal・cmdiも、strix台本はOS非依存の判定(ソース読み取り・whoami/idの実行結果確認)で正しく検出できている",
  ];
  s.addText(bulletBlock(items.map((t) => ({ text: t, fontSize: 15, color: "FFFFFF", paraSpaceAfter: 16 }))), {
    x: 1.0, y: 2.0, w: 11.3, h: 4.8,
    fontFace: THEME.bodyFontFace, valign: "top", margin: 0,
  });
  s.addText("security-scan/strix-local-backend-notes.md に詳細記録あり(English: strix-local-backend-notes.en.md)", {
    x: 1.0, y: 6.9, w: 11, h: 0.4,
    fontFace: THEME.bodyFontFace, fontSize: 12, italic: true, color: "9FB6D1",
    isTextBox: true, margin: 0,
  });
}

// ---------- Conclusion ----------
{
  const s = pres.addSlide({ masterName: "TITLE" });
  s.addText("まとめ", {
    placeholder: "title",
    x: 1.0, y: 0.8, w: 11.3, h: 0.9,
    fontFace: THEME.headFontFace, fontSize: 34, bold: true,
    color: "FFFFFF", align: "left", valign: "top", margin: 0,
  });
  const items = [
    "8クラス中5クラス(SQLi・XSS・マスアサインメント・アカウント列挙・ヘッダーインジェクション)で、サンドボックスとWindows実機の結果が完全一致",
    "残り3クラス(パストラバーサル・cmdi・SSRF)は、自動スキャナーのペイロード/判定ロジックがLinux前提・環境変数前提だったため、Windows実機では一度誤判定になった",
    "いずれも手動確認(whoami・相対パス・環境変数の再設定)により、脆弱性自体は実機でも実在することを個別に確認できた",
    "「自動判定ツールが検出なしを返しても、それが本当に安全という意味とは限らない」という教訓が、実機検証を通じて具体的に得られた",
  ];
  s.addText(bulletBlock(items.map((t) => ({ text: t, fontSize: 16, color: "FFFFFF", paraSpaceAfter: 18 }))), {
    x: 1.0, y: 2.1, w: 11.3, h: 4.6,
    fontFace: THEME.bodyFontFace, valign: "top", margin: 0,
  });
  s.addText("security-scan/sqli-lab/verification-log.ja.md に詳細記録あり", {
    x: 1.0, y: 6.9, w: 10, h: 0.4,
    fontFace: THEME.bodyFontFace, fontSize: 12, italic: true, color: "9FB6D1",
    isTextBox: true, margin: 0,
  });
}

(async () => {
  const outPath = path.join(__dirname, "sqli-lab-windows-verification.pptx");
  await pres.writeFile({ fileName: outPath });
  if (applyTheme) await applyTheme(outPath, THEME);
  console.log("done:", outPath);
})();
