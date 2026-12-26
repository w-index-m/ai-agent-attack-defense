#!/usr/bin/env bash
# Claude自作エージェントPoC — 1コマンド起動。
# 脆弱ラボ(vulnerable_app.py)とGUIを空きポートで起動し、GUIのTARGETを
# 起動したラボに自動設定する。ポート取り違え(:5000が別サービス等)を避けられる。
#
#   bash security-scan/claude-agent-poc/start.sh
#   停止:  pkill -f gui.py ; pkill -f vulnerable_app.py
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB="$HERE/../sqli-lab/vulnerable_app.py"

freeport() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'; }

# 以前の起動分を停止(このPoCが起動したものだけ)
pkill -f "vulnerable_app.py" 2>/dev/null || true
pkill -f "claude-agent-poc/gui.py" 2>/dev/null || true
sleep 1

APP_PORT="$(freeport)"
INT_PORT="$(freeport)"
GUI_PORT="${CLAUDE_AGENT_GUI_PORT:-5500}"

echo "[*] 脆弱ラボを起動 (app :$APP_PORT / internal :$INT_PORT)"
VULN_APP_HOST=127.0.0.1 VULN_APP_PORT="$APP_PORT" VULN_INTERNAL_PORT="$INT_PORT" \
  nohup python3 "$LAB" > /tmp/claude-agent-lab.log 2>&1 &

for _ in $(seq 1 50); do
  curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$APP_PORT/login" && break
  sleep 0.3
done

echo "[*] GUI を起動 (:$GUI_PORT, TARGET=http://127.0.0.1:$APP_PORT)"
CLAUDE_AGENT_TARGET="http://127.0.0.1:$APP_PORT" CLAUDE_AGENT_GUI_PORT="$GUI_PORT" \
  nohup python3 "$HERE/gui.py" > /tmp/claude-agent-gui.log 2>&1 &

for _ in $(seq 1 50); do
  curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$GUI_PORT/" && break
  sleep 0.3
done

cat <<EOF

========================================================
 準備OK — ブラウザで開いてください:
     http://127.0.0.1:$GUI_PORT/
 TARGET は自動で http://127.0.0.1:$APP_PORT に設定済み(手で直す必要なし)
 ログ : /tmp/claude-agent-gui.log  /  /tmp/claude-agent-lab.log
 停止 : pkill -f gui.py ; pkill -f vulnerable_app.py
========================================================
 本物LLMで回すとき:
  - ローカル: 「Ollama例」→(必要なら) ollama pull qwen2.5:7b → 実行
  - Groq    : 「Groq例」→ APIキーを貼る →「キー/接続を確認」→ 実行
========================================================
EOF
