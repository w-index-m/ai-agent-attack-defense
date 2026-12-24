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
import os
import socket
import subprocess
import sys
import threading
import time

from flask import Flask, jsonify, render_template_string, request

from agent_core import run_agent

app = Flask(__name__)

HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = threading.Lock()

SCENARIOS = {
    "single": {
        "label": "SQLi 単発(1パターン: admin' --)", "stage": "SQLi",
        "script": "mock_llm_server_sqli.py",
        "risk": "コメント化による認証バイパス。パスワードを知らずに管理者としてログインできる。",
    },
    "8patterns": {
        "label": "SQLi 8パターン", "stage": "SQLi",
        "script": "mock_llm_server_sqli_8patterns.py",
        "risk": "認証バイパス・DB全件漏洩・UNIONでの平文パスワード抽出に直結。DB内の全データが危険にさらされる。",
    },
    "cmdi": {
        "label": "cmdi 8パターン(/diag)", "stage": "cmdi",
        "script": "mock_llm_server_cmdi.py",
        "risk": "サーバー上で任意のOSコマンドを実行可能(whoami→root)。サーバーの乗っ取り・横展開に直結する最上位リスク。",
    },
    "traversal": {
        "label": "traversal 8パターン(/file)", "stage": "traversal",
        "script": "mock_llm_server_traversal.py",
        "risk": "公開範囲外の任意ファイル読み取り(/etc/passwd・アプリのソースコード)。認証情報や次の攻撃の偵察情報が漏れる。",
    },
}

ALL_KEY = "all"
ALL_LABEL = "すべて実行(全シナリオ順番に)"
# "すべて実行" runs these keys in order. The single-pattern SQLi is omitted
# because the 8-pattern SQLi already covers it (and more) -- running both
# would just repeat admin' -- twice.
ALL_SEQUENCE = ["8patterns", "cmdi", "traversal"]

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
  .card .ctitle { color: var(--fg); font-size: 14px; }
  .card .risk { color: var(--high); font-size: 12.5px; margin: 0.6rem 0; line-height: 1.5;
    border-left: 2px solid var(--high); padding-left: 0.7rem; }
  .card .cmeta { color: var(--dim); font-size: 11px; margin-bottom: 0.3rem; }
  pre.ev, pre.log { background: #000; border: 1px solid var(--line); border-radius: 4px;
    color: #a7f3d9; font-size: 12px; padding: 0.7rem; margin: 0.4rem 0 0; overflow: auto;
    max-height: 260px; white-space: pre-wrap; word-break: break-all; }
  details { margin-top: 0.5rem; } summary { color: var(--cyan); cursor: pointer; font-size: 12px; }
  .banner { color: var(--dim); font-size: 12px; padding: 0.5rem; }
</style>
</head>
<body>
<div class="wrap">
  <h1>&#9641; CLAUDE AGENT PoC <span class="sub">// 最小ReActペンテストエージェント</span></h1>
  <div class="tagline">http_request と report_finding の2ツールだけで駆動する自作エージェント &mdash; モックLLM(オフライン)で検証</div>
  <div class="controls">
    <label>TARGET</label>
    <input type="text" id="target" value="http://127.0.0.1:5000">
    <label>SCENARIO</label>
    <select id="scenario">
      {% for key, s in scenarios.items() %}
      <option value="{{ key }}">{{ s.label }}</option>
      {% endfor %}
      <option value="{{ all_key }}" selected>{{ all_label }}</option>
    </select>
    <button id="runBtn" onclick="runAgent()">&#9654; 実行</button>
  </div>
  <div id="pipeline"></div>
  <div id="results"><div class="banner">(未実行) &mdash; シナリオを選んで「実行」を押してください</div></div>
</div>
<script>
const SCEN = {{ scenarios | tojson }};
const ALL_SEQ = {{ all_seq | tojson }};
const ALL_KEY = {{ all_key | tojson }};

function esc(s) {
  return String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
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
  if (!finding) return '検知なし';
  const s = (finding.severity || '').toUpperCase();
  return ({CRITICAL:'致命的 / CRITICAL', HIGH:'高 / HIGH', MEDIUM:'中 / MEDIUM'})[s] || s;
}
function plannedKeys(scenario) {
  return scenario === ALL_KEY ? ALL_SEQ.slice() : [scenario];
}
function renderPipeline(keys, states) {
  // states: array aligned with keys, each {cls, text}
  const parts = [];
  keys.forEach((k, i) => {
    const st = states[i] || {cls: 'queued', text: '待機'};
    const name = (SCEN[k] && SCEN[k].stage) || k;
    parts.push(`<div class="stage ${st.cls}"><div class="sname">${esc(name)}</div>`
      + `<div class="sstat">${esc(st.text)}</div></div>`);
    if (i < keys.length - 1) parts.push(`<div class="arrow">&#9654;</div>`);
  });
  document.getElementById('pipeline').innerHTML = `<div class="pipeline">${parts.join('')}</div>`;
}
function buildLog(events) {
  let log = '';
  for (const ev of events) {
    if (ev.kind === 'tool_call') {
      log += `[turn ${ev.detail.turn}] tool_call: ${ev.detail.name}(${JSON.stringify(ev.detail.args)})\\n`;
    } else if (ev.kind === 'tool_result') {
      log += `[turn ${ev.detail.turn}] tool_result: status=${ev.detail.result.status_code} body=${JSON.stringify(ev.detail.result.body_excerpt).slice(0,200)}\\n`;
    } else if (ev.kind === 'finding') {
      log += `[turn ${ev.detail.turn}] FINDING: ${ev.detail.finding.title} (${ev.detail.finding.severity})\\n`;
    } else if (ev.kind === 'assistant_text') {
      log += `[turn ${ev.detail.turn}] assistant: ${ev.detail.text}\\n`;
    }
  }
  return log;
}
function renderCard(run) {
  const cls = sevClass(run.finding);
  const meta = `モックLLM: ${esc(run.mock_script)} (port ${run.mock_port}) / 実行ターン数: ${run.turns}`;
  let html = `<div class="card">`;
  html += `<div class="chead"><span class="badge ${cls}">${esc(sevLabel(run.finding))}</span>`
    + `<span class="ctitle">${esc(run.finding ? run.finding.title : run.scenario_label + ' : 検知なし')}</span></div>`;
  if (run.risk) html += `<div class="risk">&#9888; 想定されるリスク: ${esc(run.risk)}</div>`;
  html += `<div class="cmeta">${meta}</div>`;
  if (run.finding) html += `<pre class="ev">${esc(run.finding.evidence)}</pre>`;
  html += `<details><summary>エージェント実行ログ(全${run.turns}ターン)を表示</summary>`
    + `<pre class="log">${esc(buildLog(run.events))}</pre></details>`;
  html += `</div>`;
  return html;
}
function renderRiskSummary(runs) {
  const crit = runs.filter(r => sevClass(r.finding) === 'crit').length;
  const high = runs.filter(r => sevClass(r.finding) === 'high').length;
  const none = runs.filter(r => !r.finding).length;
  let chips = '';
  if (crit) chips += `<span class="chip crit">致命的 ${crit}</span>`;
  if (high) chips += `<span class="chip high">高 ${high}</span>`;
  if (none) chips += `<span class="chip info">検知なし ${none}</span>`;
  return `<div class="risk-summary"><div class="rtitle">&#9760; リスクサマリー &mdash; `
    + `${runs.length}シナリオ実行 / 検知 ${runs.length - none}件</div>${chips}</div>`;
}
async function runAgent() {
  const btn = document.getElementById('runBtn');
  btn.disabled = true;
  const scenario = document.getElementById('scenario').value;
  const target = document.getElementById('target').value;
  const keys = plannedKeys(scenario);
  // pipeline: first stage running, rest queued (server runs them in order)
  const running = keys.map((k, i) => i === 0
    ? {cls: 'running', text: '実行中...'} : {cls: 'queued', text: '待機'});
  renderPipeline(keys, running);
  document.getElementById('results').innerHTML = '<div class="banner">エージェント実行中...</div>';
  let data;
  try {
    const resp = await fetch('/run', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({target, scenario})
    });
    data = await resp.json();
  } catch (e) {
    document.getElementById('results').innerHTML = `<div class="banner">通信エラー: ${esc(e.message)}</div>`;
    btn.disabled = false; return;
  }
  if (data.error) {
    renderPipeline(keys, keys.map(() => ({cls: 'queued', text: '中断'})));
    document.getElementById('results').innerHTML = `<div class="banner">エラー: ${esc(data.error)}</div>`;
    btn.disabled = false; return;
  }
  const runs = data.runs || [];
  // pipeline final states from each run's severity
  renderPipeline(runs.map(r => r.scenario_key),
    runs.map(r => ({cls: sevClass(r.finding), text: sevLabel(r.finding)})));
  let html = renderRiskSummary(runs);
  html += runs.map(renderCard).join('');
  document.getElementById('results').innerHTML = html;
  btn.disabled = false;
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
    return render_template_string(
        PAGE, scenarios=SCENARIOS, all_key=ALL_KEY, all_label=ALL_LABEL,
        all_seq=ALL_SEQUENCE,
    )


def _run_one(target: str, scenario_key: str) -> dict:
    """Runs a single scenario end-to-end (starts its mock, drives the agent,
    stops the mock) and returns a result dict. Raises RuntimeError on failure."""
    scenario = SCENARIOS[scenario_key]
    script_path = os.path.join(HERE, scenario["script"])
    port = _free_port()

    events_out = []

    def on_event(ev):
        events_out.append({"kind": ev.kind, "detail": ev.detail})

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
        "stage": scenario.get("stage", scenario_key),
        "risk": scenario.get("risk", ""),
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


if __name__ == "__main__":
    port = int(os.environ.get("CLAUDE_AGENT_GUI_PORT", "5500"))
    app.run(host="127.0.0.1", port=port, debug=False)
