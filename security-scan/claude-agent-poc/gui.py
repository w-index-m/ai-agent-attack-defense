#!/usr/bin/env python3
"""Minimal Flask-based GUI for the Claude-authored pentest agent PoC.

A web GUI (not a desktop toolkit like Tkinter) is used deliberately: it is
viewable and testable the same way in a headless cloud sandbox or on a
desktop, and needs no X server. Run it, then open http://127.0.0.1:5500/ .

Earlier version required the user to separately start the right
mock_llm_server_*.py in another terminal, with nothing in the GUI showing
which one (single-pattern vs 8-pattern) was actually behind the "llm_base"
address -- so two runs against the same-looking address could silently give
very different results. This version removes that ambiguity: the GUI itself
picks a free port and launches the chosen scenario's mock script as a
subprocess for the duration of the run, so selecting "8パターン" and
clicking 実行 is what actually causes 8 patterns to run -- not whatever a
separate terminal happened to have been left running.
"""
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time

from flask import Flask, Response, jsonify, render_template_string, request

from agent_core import run_agent

app = Flask(__name__)

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = threading.Lock()

SCENARIOS = {
    "single": {
        "label": "SQLi 単発(1パターン: admin' --)",
        "label_en": "SQLi single (1 pattern: admin' --)", "stage": "SQLi",
        "script": "mock_llm_server_sqli.py",
        "risk": "コメント化による認証バイパス。パスワードを知らずに管理者としてログインできる。",
        "risk_en": "Comment-based auth bypass: log in as admin without knowing the password.",
        "outcome": "アカウント乗っ取り", "outcome_en": "Account takeover",
        "impact": "パスワード不要で管理者ログイン → 管理機能を悪用 → 全ユーザーデータの閲覧・改ざん → なりすまし。",
        "impact_en": "Log in as admin with no password -> abuse admin features -> read/alter all user data -> impersonation.",
    },
    "8patterns": {
        "label": "SQLi 8パターン", "label_en": "SQLi 8 patterns", "stage": "SQLi",
        "script": "mock_llm_server_sqli_8patterns.py",
        "risk": "認証バイパス・DB全件漏洩・UNIONでの平文パスワード抽出に直結。DB内の全データが危険にさらされる。",
        "risk_en": "Auth bypass, full-table dump, and UNION-based plaintext password extraction. Every row in the DB is exposed.",
        "outcome": "データ全漏洩", "outcome_en": "Full DB compromise",
        "impact": "UNIONで平文パスワード抽出 → 管理者アカウント乗っ取り → DB全データの漏洩・改ざん → 顧客情報流出・なりすまし。DB次第では他システムの認証情報まで芋づる式に。",
        "impact_en": "UNION-extract plaintext passwords -> take over the admin account -> dump/alter the whole DB -> customer-data breach and impersonation. Depending on the DB, credentials for other systems leak too.",
    },
    "cmdi": {
        "label": "cmdi 8パターン(/diag)", "label_en": "cmdi 8 patterns (/diag)", "stage": "cmdi",
        "script": "mock_llm_server_cmdi.py",
        "risk": "サーバー上で任意のOSコマンドを実行可能(whoami→root)。サーバーの乗っ取り・横展開に直結する最上位リスク。",
        "risk_en": "Arbitrary OS command execution on the server (whoami -> root). Top-severity: direct path to full host takeover and lateral movement.",
        "outcome": "サーバー掌握(root)", "outcome_en": "Host takeover (root)",
        "impact": "whoami が root を返す=root権限で任意コマンド実行 → 全ファイル読み書き → 認証情報・秘密鍵の奪取 → 他サーバーへ横展開 → バックドア常駐・ランサム展開 → 実質サーバー完全掌握(=ルートを持っていかれる)。",
        "impact_en": "whoami returns root = arbitrary commands as root -> read/write every file -> steal credentials and private keys -> pivot to other hosts -> plant a backdoor / deploy ransomware -> effectively full host takeover (yes, root is gone).",
    },
    "traversal": {
        "label": "traversal 8パターン(/file)", "label_en": "traversal 8 patterns (/file)",
        "stage": "traversal",
        "script": "mock_llm_server_traversal.py",
        "risk": "公開範囲外の任意ファイル読み取り(/etc/passwd・アプリのソースコード)。認証情報や次の攻撃の偵察情報が漏れる。",
        "risk_en": "Arbitrary file read outside the public dir (/etc/passwd, app source). Leaks credentials and recon for the next attack.",
        "outcome": "情報漏洩", "outcome_en": "Info disclosure",
        "impact": "/etc/passwd・アプリのソース・設定ファイルを読取 → DB接続情報や秘密鍵を発見 → それを使って認証突破や次の攻撃の足がかり(読み取り単体ではroot奪取までは至らないが、得た情報が他の侵害の入口になる)。",
        "impact_en": "Read /etc/passwd, app source and config -> discover DB credentials and private keys -> use them to bypass auth or stage the next attack (read-only alone doesn't grab root, but the leaked info becomes the entry point for further compromise).",
    },
}

ALL_KEY = "all"
ALL_LABEL = "すべて実行(全シナリオ順番に)"
ALL_LABEL_EN = "Run all (every scenario in sequence)"
# "すべて実行" runs these keys in order. The single-pattern SQLi is omitted
# because the 8-pattern SQLi already covers it (and more) -- running both
# would just repeat admin' -- twice.
ALL_SEQUENCE = ["8patterns", "cmdi", "traversal"]

# UI strings for the two supported languages. The agent run log itself
# (turn / tool_call / tool_result) stays as-is in both -- it is technical
# wire output, not UI chrome.
I18N = {
    "ja": {
        "sub": "// 最小ReActペンテストエージェント",
        "tagline": "http_request と report_finding の2ツールだけで駆動する自作エージェント &mdash; モックLLM(オフライン)で検証",
        "target": "TARGET", "scenario": "SCENARIO", "run": "&#9654; 実行",
        "idle": "(未実行) &mdash; シナリオを選んで「実行」を押してください",
        "connecting": "接続中...", "queued": "待機", "running": "実行中...",
        "aborted": "中断", "noFinding": "検知なし",
        "sevCritical": "致命的 / CRITICAL", "sevHigh": "高 / HIGH", "sevMedium": "中 / MEDIUM",
        "riskPrefix": "想定されるリスク", "impactPrefix": "成立したら(影響)",
        "mockLLM": "モックLLM", "turns": "実行ターン数", "port": "port",
        "liveHdr": "&#9679; エージェント実行ログ(ライブ)",
        "logToggle": "エージェント実行ログ(全{n}ターン)を表示",
        "riskTitle": "&#9760; リスクサマリー &mdash; {runs}シナリオ実行 / 検知 {found}件",
        "chipCrit": "致命的 {n}", "chipHigh": "高 {n}", "chipNone": "検知なし {n}",
        "err": "エラー", "connErr": "通信エラー",
        "disconnected": "通信が切断されました。GUI/対象アプリが起動しているか確認してください。",
    },
    "en": {
        "sub": "// minimal ReAct pentest agent",
        "tagline": "A from-scratch agent driven by just two tools, http_request and report_finding &mdash; verified against an offline mock LLM",
        "target": "TARGET", "scenario": "SCENARIO", "run": "&#9654; Run",
        "idle": "(not run) &mdash; pick a scenario and press Run",
        "connecting": "connecting...", "queued": "Queued", "running": "Running...",
        "aborted": "aborted", "noFinding": "No finding",
        "sevCritical": "CRITICAL", "sevHigh": "HIGH", "sevMedium": "MEDIUM",
        "riskPrefix": "Expected risk", "impactPrefix": "If exploited (impact)",
        "mockLLM": "Mock LLM", "turns": "turns", "port": "port",
        "liveHdr": "&#9679; Agent run log (live)",
        "logToggle": "Show agent run log ({n} turns)",
        "riskTitle": "&#9760; Risk summary &mdash; {runs} scenarios run / {found} findings",
        "chipCrit": "CRITICAL {n}", "chipHigh": "HIGH {n}", "chipNone": "No finding {n}",
        "err": "Error", "connErr": "Connection error",
        "disconnected": "Connection lost. Check that the GUI / target app are running.",
    },
}

PAGE = """
<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<title>Claude Agent PoC</title>
<style>
  :root {
    --bg: #05070d; --panel: #0b0f18; --panel2: #0e1420; --line: #1b2636;
    --fg: #cfe7e0; --dim: #6c8296; --green: #00ff9c; --cyan: #35e3ff;
    --crit: #ff3b6b; --high: #ff9d3b; --med: #ffd23b;
  }
  * { box-sizing: border-box; }
  body { font-family: "DejaVu Sans Mono", "Courier New", monospace; background: var(--bg);
         color: var(--fg); max-width: 1000px; margin: 0 auto; padding: 1.5rem; }
  body::before { content: ""; position: fixed; inset: 0; pointer-events: none; z-index: 0;
    background: repeating-linear-gradient(0deg, rgba(0,255,156,0.03) 0, rgba(0,255,156,0.03) 1px, transparent 1px, transparent 3px); }
  .wrap { position: relative; z-index: 1; }
  .langbar { text-align: right; margin-bottom: 0.3rem; }
  .langbar a { color: var(--dim); text-decoration: none; font-size: 12px; padding: 0.1rem 0.4rem;
    border: 1px solid var(--line); border-radius: 3px; margin-left: 0.3rem; }
  .langbar a.on { color: var(--green); border-color: var(--green); }
  h1 { font-size: 1.25rem; letter-spacing: 1px; color: var(--green);
       text-shadow: 0 0 8px rgba(0,255,156,0.5); margin: 0 0 0.2rem; }
  h1 .sub { color: var(--cyan); text-shadow: 0 0 8px rgba(53,227,255,0.4); }
  .tagline { color: var(--dim); font-size: 12px; margin-bottom: 1.2rem; }
  .controls { display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap;
    background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 0.8rem; }
  .controls label { color: var(--cyan); font-size: 12px; }
  input[type=text], select { background: #000; color: var(--green); border: 1px solid var(--line);
    padding: 0.4rem 0.5rem; border-radius: 4px; font-family: inherit; font-size: 13px; }
  input[type=text] { width: 230px; }
  button { padding: 0.45rem 1.3rem; background: transparent; color: var(--green);
    border: 1px solid var(--green); border-radius: 4px; cursor: pointer; font-family: inherit;
    letter-spacing: 1px; text-shadow: 0 0 6px rgba(0,255,156,0.5); }
  button:hover:not(:disabled) { background: rgba(0,255,156,0.12); }
  button:disabled { color: var(--dim); border-color: var(--line); text-shadow: none; cursor: wait; }

  /* pipeline */
  .pipeline { display: flex; align-items: stretch; gap: 0; margin: 1.3rem 0 0.6rem; flex-wrap: wrap; }
  .stage { flex: 1 1 0; min-width: 120px; background: var(--panel2); border: 1px solid var(--line);
    border-radius: 6px; padding: 0.6rem 0.7rem; position: relative; }
  .arrow { display: flex; align-items: center; color: var(--dim); padding: 0 0.5rem; font-size: 1.2rem; }
  .stage .sname { font-size: 13px; color: var(--fg); letter-spacing: 1px; }
  .stage .sstat { font-size: 11px; margin-top: 0.35rem; }
  .stage.queued { opacity: 0.55; }
  .stage.running { border-color: var(--cyan); box-shadow: 0 0 12px rgba(53,227,255,0.35);
    animation: pulse 1s ease-in-out infinite; }
  .stage.running .sstat { color: var(--cyan); }
  @keyframes pulse { 0%,100% { box-shadow: 0 0 6px rgba(53,227,255,0.25); } 50% { box-shadow: 0 0 16px rgba(53,227,255,0.6); } }
  .stage.crit { border-color: var(--crit); box-shadow: 0 0 12px rgba(255,59,107,0.35); }
  .stage.crit .sstat { color: var(--crit); }
  .stage.high { border-color: var(--high); box-shadow: 0 0 10px rgba(255,157,59,0.3); }
  .stage.high .sstat { color: var(--high); }
  .stage.info { border-color: var(--cyan); }
  .stage.info .sstat { color: var(--cyan); }

  /* risk summary */
  .risk-summary { display: flex; gap: 0.8rem; flex-wrap: wrap; margin: 0.8rem 0 0.4rem;
    background: var(--panel); border: 1px solid var(--line); border-left: 3px solid var(--crit);
    border-radius: 6px; padding: 0.8rem 1rem; }
  .risk-summary .rtitle { color: var(--crit); font-size: 13px; letter-spacing: 1px; width: 100%; }
  .chip { font-size: 12px; padding: 0.2rem 0.6rem; border-radius: 12px; border: 1px solid; }
  .chip.crit { color: var(--crit); border-color: var(--crit); }
  .chip.high { color: var(--high); border-color: var(--high); }
  .chip.info { color: var(--cyan); border-color: var(--cyan); }

  /* result card */
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 6px;
    padding: 0.9rem 1rem; margin-top: 0.9rem; }
  .card .chead { display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; }
  .badge { font-size: 11px; font-weight: bold; letter-spacing: 1px; padding: 0.15rem 0.55rem;
    border-radius: 4px; }
  .badge.crit { background: var(--crit); color: #140208; }
  .badge.high { background: var(--high); color: #1a0d00; }
  .badge.info { background: var(--cyan); color: #04141a; }
  .badge.running { background: transparent; color: var(--cyan); border: 1px solid var(--cyan);
    animation: pulse 1s ease-in-out infinite; }
  .card .ctitle { color: var(--fg); font-size: 14px; }
  .outcome { font-size: 11px; font-weight: bold; letter-spacing: 1px; padding: 0.15rem 0.55rem;
    border-radius: 4px; border: 1px solid; }
  .outcome.crit { color: var(--crit); border-color: var(--crit); }
  .outcome.high { color: var(--high); border-color: var(--high); }
  .outcome.info { color: var(--cyan); border-color: var(--cyan); }
  .card .risk { color: var(--high); font-size: 12.5px; margin: 0.6rem 0 0.3rem; line-height: 1.5;
    border-left: 2px solid var(--high); padding-left: 0.7rem; }
  .card .impact { font-size: 12.5px; margin: 0.3rem 0 0.6rem; line-height: 1.6;
    padding-left: 0.7rem; border-left: 2px solid var(--crit); color: #ffb3c4; }
  .card .impact.high { border-left-color: var(--high); color: #ffd0a6; }
  .card .impact.info { border-left-color: var(--cyan); color: #a9ecff; }
  .soutcome { font-size: 10px; margin-top: 0.3rem; color: inherit; opacity: 0.95; }
  .card .cmeta { color: var(--dim); font-size: 11px; margin-bottom: 0.3rem; }
  pre.ev, pre.log { background: #000; border: 1px solid var(--line); border-radius: 4px;
    color: #a7f3d9; font-size: 12px; padding: 0.7rem; margin: 0.4rem 0 0; overflow: auto;
    max-height: 260px; white-space: pre-wrap; word-break: break-all; }
  details { margin-top: 0.5rem; } summary { color: var(--cyan); cursor: pointer; font-size: 12px; }
  .banner { color: var(--dim); font-size: 12px; padding: 0.5rem; }
  .livewrap { margin-top: 0.5rem; }
  .livehdr { color: var(--cyan); font-size: 11px; margin-bottom: 0.2rem; }
  pre.log.live { border-color: var(--cyan); box-shadow: 0 0 8px rgba(53,227,255,0.15); min-height: 48px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="langbar">
    <a href="?lang=ja" class="{{ 'on' if lang == 'ja' else '' }}">JA</a>
    <a href="?lang=en" class="{{ 'on' if lang == 'en' else '' }}">EN</a>
  </div>
  <h1>&#9641; CLAUDE AGENT PoC <span class="sub">{{ t.sub }}</span></h1>
  <div class="tagline">{{ t.tagline | safe }}</div>
  <div class="controls">
    <label>{{ t.target }}</label>
    <input type="text" id="target" value="http://127.0.0.1:5000">
    <label>{{ t.scenario }}</label>
    <select id="scenario">
      {% for key, s in scenarios.items() %}
      <option value="{{ key }}">{{ s.label_en if lang == 'en' else s.label }}</option>
      {% endfor %}
      <option value="{{ all_key }}" selected>{{ all_label }}</option>
    </select>
    <button id="runBtn" onclick="runAgent()">{{ t.run | safe }}</button>
  </div>
  <div id="pipeline"></div>
  <div id="results"><div class="banner">{{ t.idle | safe }}</div></div>
</div>
<script>
const SCEN = {{ scenarios | tojson }};
const ALL_SEQ = {{ all_seq | tojson }};
const ALL_KEY = {{ all_key | tojson }};
const LANG = {{ lang | tojson }};
const T = {{ t | tojson }};

function esc(s) {
  return String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
}
function tfmt(s, vars) {
  return s.replace(/\\{(\\w+)\\}/g, (m, k) => (vars && k in vars) ? vars[k] : m);
}
function scenLabel(key) {
  const s = SCEN[key] || {};
  return (LANG === 'en' ? s.label_en : s.label) || key;
}
function scenRisk(run) {
  return (LANG === 'en' ? run.risk_en : run.risk) || '';
}
function scenImpact(run) {
  return (LANG === 'en' ? run.impact_en : run.impact) || '';
}
function scenOutcome(run) {
  return (LANG === 'en' ? run.outcome_en : run.outcome) || '';
}
function sevClass(finding) {
  if (!finding) return 'info';
  const s = (finding.severity || '').toUpperCase();
  if (s === 'CRITICAL') return 'crit';
  if (s === 'HIGH') return 'high';
  if (s === 'MEDIUM') return 'med';
  return 'info';
}
function sevLabel(finding) {
  if (!finding) return T.noFinding;
  const s = (finding.severity || '').toUpperCase();
  return ({CRITICAL: T.sevCritical, HIGH: T.sevHigh, MEDIUM: T.sevMedium})[s] || s;
}
function plannedKeys(scenario) {
  return scenario === ALL_KEY ? ALL_SEQ.slice() : [scenario];
}
function renderPipeline(keys, states) {
  // states: array aligned with keys, each {cls, text}
  const parts = [];
  keys.forEach((k, i) => {
    const st = states[i] || {cls: 'queued', text: T.queued};
    const name = (SCEN[k] && SCEN[k].stage) || k;
    const outcome = st.outcome
      ? `<div class="soutcome">&#8627; ${esc(st.outcome)}</div>` : '';
    parts.push(`<div class="stage ${st.cls}"><div class="sname">${esc(name)}</div>`
      + `<div class="sstat">${esc(st.text)}</div>${outcome}</div>`);
    if (i < keys.length - 1) parts.push(`<div class="arrow">&#9654;</div>`);
  });
  document.getElementById('pipeline').innerHTML = `<div class="pipeline">${parts.join('')}</div>`;
}
function formatEvent(ev) {
  if (ev.kind === 'tool_call')
    return `[turn ${ev.detail.turn}] tool_call: ${ev.detail.name}(${JSON.stringify(ev.detail.args)})`;
  if (ev.kind === 'tool_result')
    return `[turn ${ev.detail.turn}] tool_result: status=${ev.detail.result.status_code} body=${JSON.stringify(ev.detail.result.body_excerpt).slice(0,200)}`;
  if (ev.kind === 'finding')
    return `[turn ${ev.detail.turn}] FINDING: ${ev.detail.finding.title} (${ev.detail.finding.severity})`;
  if (ev.kind === 'assistant_text')
    return `[turn ${ev.detail.turn}] assistant: ${ev.detail.text}`;
  return '';
}
// --- live state ---
let LIVE = null;  // {keys, states, runs, es}

function stageShell(idx, key) {
  return `<div class="card" id="card-${idx}">`
    + `<div class="chead"><span class="badge info" id="badge-${idx}">${esc(T.queued)}</span>`
    + `<span class="outcome" id="outcome-${idx}" style="display:none"></span>`
    + `<span class="ctitle" id="ctitle-${idx}">${esc(scenLabel(key))}</span></div>`
    + `<div class="risk" id="risk-${idx}" style="display:none"></div>`
    + `<div class="impact" id="impact-${idx}" style="display:none"></div>`
    + `<div class="cmeta" id="cmeta-${idx}"></div>`
    + `<div id="ev-${idx}"></div>`
    + `<div class="livewrap" id="livewrap-${idx}">`
    + `<div class="livehdr" id="livehdr-${idx}">${T.liveHdr}</div>`
    + `<pre class="log live" id="live-${idx}"></pre></div>`
    + `</div>`;
}
function setPipe(idx, cls, text, outcome) {
  LIVE.states[idx] = {cls, text, outcome: outcome || ''};
  renderPipeline(LIVE.keys, LIVE.states);
}
function finalizeCard(idx, run) {
  const cls = sevClass(run.finding);
  document.getElementById('badge-' + idx).className = 'badge ' + cls;
  document.getElementById('badge-' + idx).textContent = sevLabel(run.finding);
  document.getElementById('ctitle-' + idx).textContent =
    run.finding ? run.finding.title : scenLabel(run.scenario_key) + ' : ' + T.noFinding;
  const outcomeText = scenOutcome(run);
  if (outcomeText && run.finding) {
    const o = document.getElementById('outcome-' + idx);
    o.className = 'outcome ' + cls;
    o.innerHTML = '&#8627; ' + esc(outcomeText);
    o.style.display = '';
  }
  const riskText = scenRisk(run);
  if (riskText) {
    const r = document.getElementById('risk-' + idx);
    r.innerHTML = '&#9888; ' + esc(T.riskPrefix) + ': ' + esc(riskText);
    r.style.display = '';
  }
  const impactText = scenImpact(run);
  if (impactText && run.finding) {
    const im = document.getElementById('impact-' + idx);
    im.className = 'impact ' + cls;
    im.innerHTML = '&#9939; ' + esc(T.impactPrefix) + ': ' + esc(impactText);
    im.style.display = '';
  }
  document.getElementById('cmeta-' + idx).textContent =
    `${T.mockLLM}: ${run.mock_script} (${T.port} ${run.mock_port}) / ${T.turns}: ${run.turns}`;
  if (run.finding) {
    document.getElementById('ev-' + idx).innerHTML =
      `<pre class="ev">${esc(run.finding.evidence)}</pre>`;
  }
  // collapse the live log into a details block
  const liveText = document.getElementById('live-' + idx).textContent;
  document.getElementById('livewrap-' + idx).innerHTML =
    `<details><summary>${esc(tfmt(T.logToggle, {n: run.turns}))}</summary>`
    + `<pre class="log">${esc(liveText)}</pre></details>`;
}
function showRiskSummary(runs) {
  const crit = runs.filter(r => sevClass(r.finding) === 'crit').length;
  const high = runs.filter(r => sevClass(r.finding) === 'high').length;
  const none = runs.filter(r => !r.finding).length;
  let chips = '';
  if (crit) chips += `<span class="chip crit">${esc(tfmt(T.chipCrit, {n: crit}))}</span>`;
  if (high) chips += `<span class="chip high">${esc(tfmt(T.chipHigh, {n: high}))}</span>`;
  if (none) chips += `<span class="chip info">${esc(tfmt(T.chipNone, {n: none}))}</span>`;
  const title = tfmt(T.riskTitle, {runs: runs.length, found: runs.length - none});
  const html = `<div class="risk-summary"><div class="rtitle">${title}</div>${chips}</div>`;
  document.getElementById('risk-summary-slot').innerHTML = html;
}
function endRun() {
  if (LIVE && LIVE.es) LIVE.es.close();
  document.getElementById('runBtn').disabled = false;
}
function runAgent() {
  const btn = document.getElementById('runBtn');
  btn.disabled = true;
  const scenario = document.getElementById('scenario').value;
  const target = document.getElementById('target').value;
  const url = '/run_stream?scenario=' + encodeURIComponent(scenario)
    + '&target=' + encodeURIComponent(target);
  const es = new EventSource(url);
  LIVE = {keys: [], states: [], runs: [], es};
  document.getElementById('pipeline').innerHTML = '';
  document.getElementById('results').innerHTML =
    `<div id="risk-summary-slot"></div><div id="cards"><div class="banner">${esc(T.connecting)}</div></div>`;

  es.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.type === 'init') {
      LIVE.keys = m.stages.map(s => s.scenario_key);
      LIVE.states = LIVE.keys.map(() => ({cls: 'queued', text: T.queued}));
      LIVE.runs = new Array(LIVE.keys.length).fill(null);
      renderPipeline(LIVE.keys, LIVE.states);
      document.getElementById('cards').innerHTML =
        LIVE.keys.map((k, i) => stageShell(i, k)).join('');
    } else if (m.type === 'stage_start') {
      setPipe(m.index, 'running', T.running);
      const b = document.getElementById('badge-' + m.index);
      if (b) { b.className = 'badge running'; b.textContent = T.running; }
    } else if (m.type === 'turn') {
      const pre = document.getElementById('live-' + m.index);
      if (pre) {
        pre.textContent += formatEvent(m.event) + '\\n';
        pre.scrollTop = pre.scrollHeight;
      }
    } else if (m.type === 'stage_done') {
      LIVE.runs[m.index] = m.run;
      setPipe(m.index, sevClass(m.run.finding), sevLabel(m.run.finding),
        m.run.finding ? scenOutcome(m.run) : '');
      finalizeCard(m.index, m.run);
    } else if (m.type === 'all_done') {
      showRiskSummary(LIVE.runs.filter(Boolean));
      endRun();
    } else if (m.type === 'error') {
      const slot = document.getElementById('risk-summary-slot');
      if (slot) slot.innerHTML = `<div class="banner">${esc(T.err)}: ${esc(m.error)}</div>`;
      endRun();
    }
  };
  es.onerror = () => {
    // Stream closed. If we already finished (button re-enabled) this is the
    // normal EventSource end; otherwise surface a connection error.
    if (!btn.disabled) return;
    const slot = document.getElementById('risk-summary-slot');
    if (slot && LIVE.runs.every(r => r === null)) {
      slot.innerHTML = `<div class="banner">${esc(T.disconnected)}</div>`;
    }
    endRun();
  };
}
</script>
</body>
</html>
"""


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_for_port(port: int, timeout: float = 5.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


@app.route("/")
def index():
    lang = request.args.get("lang", "ja")
    if lang not in I18N:
        lang = "ja"
    all_label = ALL_LABEL_EN if lang == "en" else ALL_LABEL
    return render_template_string(
        PAGE, scenarios=SCENARIOS, all_key=ALL_KEY, all_label=all_label,
        all_seq=ALL_SEQUENCE, lang=lang, t=I18N[lang],
    )


def _run_one(target: str, scenario_key: str, event_sink=None) -> dict:
    """Runs a single scenario end-to-end (starts its mock, drives the agent,
    stops the mock) and returns a result dict. Raises RuntimeError on failure.

    If event_sink is given, it is called with each {"kind","detail"} record as
    it happens (for live SSE streaming), in addition to being collected."""
    scenario = SCENARIOS[scenario_key]
    script_path = os.path.join(HERE, scenario["script"])
    port = _free_port()

    events_out = []

    def on_event(ev):
        rec = {"kind": ev.kind, "detail": ev.detail}
        events_out.append(rec)
        if event_sink is not None:
            event_sink(rec)

    proc = subprocess.Popen(
        [sys.executable, script_path, str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_for_port(port):
            raise RuntimeError(f"mock LLM server ({scenario['script']}) did not start in time")
        result = run_agent(
            target_base_url=target,
            llm_api_base=f"http://127.0.0.1:{port}/v1",
            on_event=on_event,
        )
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    return {
        "scenario_key": scenario_key,
        "scenario_label": scenario["label"],
        "scenario_label_en": scenario.get("label_en", scenario["label"]),
        "stage": scenario.get("stage", scenario_key),
        "risk": scenario.get("risk", ""),
        "risk_en": scenario.get("risk_en", scenario.get("risk", "")),
        "impact": scenario.get("impact", ""),
        "impact_en": scenario.get("impact_en", scenario.get("impact", "")),
        "outcome": scenario.get("outcome", ""),
        "outcome_en": scenario.get("outcome_en", scenario.get("outcome", "")),
        "mock_script": scenario["script"],
        "mock_port": port,
        "turns": result["turns"],
        "events": events_out,
        "finding": result["finding"],
    }


@app.route("/run", methods=["POST"])
def run():
    body = request.get_json(force=True)
    target = body.get("target", "http://127.0.0.1:5000")
    scenario_key = body.get("scenario", "single")

    if scenario_key == ALL_KEY:
        keys = ALL_SEQUENCE
    elif scenario_key in SCENARIOS:
        keys = [scenario_key]
    else:
        return jsonify({"error": f"unknown scenario: {scenario_key}"}), 400

    runs = []
    # Serialize whole batches so concurrent clicks don't interleave mock ports.
    with LOCK:
        for key in keys:
            try:
                runs.append(_run_one(target, key))
            except RuntimeError as exc:
                return jsonify({"error": str(exc)}), 500

    return jsonify({"runs": runs})


def _resolve_keys(scenario_key):
    if scenario_key == ALL_KEY:
        return ALL_SEQUENCE
    if scenario_key in SCENARIOS:
        return [scenario_key]
    return None


@app.route("/run_stream")
def run_stream():
    """Server-Sent Events variant of /run: streams progress live so the
    pipeline and per-turn log update as each stage actually runs, instead of
    returning everything at the end. EventSource uses GET, hence query args."""
    target = request.args.get("target", "http://127.0.0.1:5000")
    scenario_key = request.args.get("scenario", "single")
    keys = _resolve_keys(scenario_key)

    def sse(obj):
        return f"data: {json.dumps(obj)}\n\n"

    def generate():
        if keys is None:
            yield sse({"type": "error", "error": f"unknown scenario: {scenario_key}"})
            return
        # Announce the planned pipeline up front so the client can lay out nodes.
        yield sse({
            "type": "init",
            "stages": [
                {"scenario_key": k, "stage": SCENARIOS[k].get("stage", k),
                 "label": SCENARIOS[k]["label"]}
                for k in keys
            ],
        })

        q: "queue.Queue" = queue.Queue()
        SENTINEL = object()

        def worker():
            try:
                for idx, key in enumerate(keys):
                    q.put({"type": "stage_start", "index": idx, "scenario_key": key})

                    def sink(rec, _idx=idx):
                        q.put({"type": "turn", "index": _idx, "event": rec})

                    try:
                        run = _run_one(target, key, event_sink=sink)
                    except RuntimeError as exc:
                        q.put({"type": "error", "error": str(exc)})
                        return
                    q.put({"type": "stage_done", "index": idx, "run": run})
                q.put({"type": "all_done"})
            finally:
                q.put(SENTINEL)

        # One batch at a time: hold LOCK for the whole stream so concurrent
        # clicks don't interleave mock-server ports.
        with LOCK:
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            while True:
                item = q.get()
                if item is SENTINEL:
                    break
                yield sse(item)
            t.join(timeout=2)

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


if __name__ == "__main__":
    port = int(os.environ.get("CLAUDE_AGENT_GUI_PORT", "5500"))
    # threaded=True so the long-lived SSE (/run_stream) connection doesn't
    # block the page and static requests.
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
