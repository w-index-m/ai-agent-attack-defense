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
    "single": {"label": "SQLi 単発(1パターン: admin' --)", "script": "mock_llm_server_sqli.py"},
    "8patterns": {"label": "SQLi 8パターン", "script": "mock_llm_server_sqli_8patterns.py"},
    "cmdi": {"label": "cmdi 8パターン(/diag)", "script": "mock_llm_server_cmdi.py"},
    "traversal": {"label": "traversal 8パターン(/file)", "script": "mock_llm_server_traversal.py"},
}

PAGE = """
<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<title>Claude Agent PoC</title>
<style>
  body { font-family: -apple-system, sans-serif; max-width: 900px; margin: 2rem auto; color: #1e2a3a; }
  h1 { font-size: 1.4rem; }
  .form-row { margin-bottom: 0.8rem; }
  label { display: inline-block; width: 110px; }
  input[type=text] { width: 320px; padding: 0.3rem; }
  select { padding: 0.3rem; }
  button { padding: 0.5rem 1.2rem; background: #0f6e52; color: white; border: none; border-radius: 4px; cursor: pointer; }
  button:disabled { background: #999; }
  #log { background: #1c1c1c; color: #e8e8e8; font-family: "Courier New", monospace; font-size: 13px;
         padding: 1rem; border-radius: 6px; min-height: 200px; white-space: pre-wrap; margin-top: 1rem; }
  .finding { background: #eaf0f6; border-left: 4px solid #0f6e52; padding: 0.8rem; margin-top: 1rem; }
  .meta { color: #5A6B7A; font-size: 12px; margin-top: 0.3rem; }
</style>
</head>
<body>
  <h1>Claude Agent PoC &mdash; 最小ReActペンテストエージェント</h1>
  <div class="form-row"><label>target</label><input type="text" id="target" value="http://127.0.0.1:5000"></div>
  <div class="form-row">
    <label>シナリオ</label>
    <select id="scenario">
      {% for key, s in scenarios.items() %}
      <option value="{{ key }}">{{ s.label }}</option>
      {% endfor %}
    </select>
  </div>
  <button id="runBtn" onclick="runAgent()">実行</button>
  <div id="meta" class="meta"></div>
  <div id="findingBox"></div>
  <div id="log">(未実行)</div>
<script>
async function runAgent() {
  const btn = document.getElementById('runBtn');
  btn.disabled = true;
  document.getElementById('log').textContent = '実行中...';
  document.getElementById('findingBox').innerHTML = '';
  document.getElementById('meta').textContent = '';
  const target = document.getElementById('target').value;
  const scenario = document.getElementById('scenario').value;
  const resp = await fetch('/run', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({target, scenario})
  });
  const data = await resp.json();
  if (data.error) {
    document.getElementById('log').textContent = 'エラー: ' + data.error;
    btn.disabled = false;
    return;
  }
  document.getElementById('meta').textContent =
    `シナリオ: ${data.scenario_label} / モックLLM: ${data.mock_script} (port ${data.mock_port}) / 実行ターン数: ${data.turns}`;
  let log = '';
  for (const ev of data.events) {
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
  document.getElementById('log').textContent = log;
  if (data.finding) {
    document.getElementById('findingBox').innerHTML =
      `<div class="finding"><b>${data.finding.title}</b> (${data.finding.severity})<br>${data.finding.evidence}</div>`;
  }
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
    return render_template_string(PAGE, scenarios=SCENARIOS)


@app.route("/run", methods=["POST"])
def run():
    body = request.get_json(force=True)
    target = body.get("target", "http://127.0.0.1:5000")
    scenario_key = body.get("scenario", "single")
    scenario = SCENARIOS.get(scenario_key)
    if scenario is None:
        return jsonify({"error": f"unknown scenario: {scenario_key}"}), 400

    script_path = os.path.join(HERE, scenario["script"])
    port = _free_port()

    events_out = []

    def on_event(ev):
        events_out.append({"kind": ev.kind, "detail": ev.detail})

    with LOCK:
        proc = subprocess.Popen(
            [sys.executable, script_path, str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            if not _wait_for_port(port):
                return jsonify({"error": "mock LLM server did not start in time"}), 500
            result = run_agent(
                target_base_url=target,
                llm_api_base=f"http://127.0.0.1:{port}/v1",
                on_event=on_event,
            )
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    return jsonify({
        "finding": result["finding"],
        "turns": result["turns"],
        "events": events_out,
        "scenario_label": scenario["label"],
        "mock_script": scenario["script"],
        "mock_port": port,
    })


if __name__ == "__main__":
    port = int(os.environ.get("CLAUDE_AGENT_GUI_PORT", "5500"))
    app.run(host="127.0.0.1", port=port, debug=False)
