#!/usr/bin/env python3
"""Minimal Flask-based GUI for the Claude-authored pentest agent PoC.

A web GUI (not a desktop toolkit like Tkinter) is used deliberately: it is
viewable and testable the same way in a headless cloud sandbox or on a
desktop, and needs no X server. Run it, then open http://127.0.0.1:5500/ .
"""
import os
import threading

from flask import Flask, jsonify, render_template_string, request

from agent_core import run_agent

app = Flask(__name__)

STATE = {"running": False, "events": [], "finding": None, "turns": 0}
LOCK = threading.Lock()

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
  button { padding: 0.5rem 1.2rem; background: #0f6e52; color: white; border: none; border-radius: 4px; cursor: pointer; }
  button:disabled { background: #999; }
  #log { background: #1c1c1c; color: #e8e8e8; font-family: "Courier New", monospace; font-size: 13px;
         padding: 1rem; border-radius: 6px; min-height: 200px; white-space: pre-wrap; margin-top: 1rem; }
  .finding { background: #eaf0f6; border-left: 4px solid #0f6e52; padding: 0.8rem; margin-top: 1rem; }
</style>
</head>
<body>
  <h1>Claude Agent PoC &mdash; 最小ReActペンテストエージェント</h1>
  <div class="form-row"><label>target</label><input type="text" id="target" value="http://127.0.0.1:5000"></div>
  <div class="form-row"><label>llm_base</label><input type="text" id="llm_base" value="http://127.0.0.1:8899/v1"></div>
  <button id="runBtn" onclick="runAgent()">実行</button>
  <div id="findingBox"></div>
  <div id="log">(未実行)</div>
<script>
async function runAgent() {
  const btn = document.getElementById('runBtn');
  btn.disabled = true;
  document.getElementById('log').textContent = '実行中...';
  document.getElementById('findingBox').innerHTML = '';
  const target = document.getElementById('target').value;
  const llm_base = document.getElementById('llm_base').value;
  const resp = await fetch('/run', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({target, llm_base})
  });
  const data = await resp.json();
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


@app.route("/")
def index():
    return render_template_string(PAGE)


@app.route("/run", methods=["POST"])
def run():
    body = request.get_json(force=True)
    target = body.get("target", "http://127.0.0.1:5000")
    llm_base = body.get("llm_base", "http://127.0.0.1:8899/v1")

    events_out = []

    def on_event(ev):
        events_out.append({"kind": ev.kind, "detail": ev.detail})

    with LOCK:
        result = run_agent(target_base_url=target, llm_api_base=llm_base, on_event=on_event)

    return jsonify({
        "finding": result["finding"],
        "turns": result["turns"],
        "events": events_out,
    })


if __name__ == "__main__":
    port = int(os.environ.get("CLAUDE_AGENT_GUI_PORT", "5500"))
    app.run(host="127.0.0.1", port=port, debug=False)
