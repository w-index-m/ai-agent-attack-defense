#!/usr/bin/env python3
"""Self-contained smoke test for the Claude-authored pentest agent PoC.

Starts the vulnerable lab, then exercises the core paths via gui.py helpers:
  1. mock SQLi run against the live lab  -> finding present AND not weak (成立)
  2. mock run against a dead target      -> weak "接続不可" (未成立), no crash
  3. knowledge graph accumulation         -> finding keyed, kill-chain derived
  4. Markdown report builds (JA/EN)       -> contains the finding + evidence

Run:  python3 smoke_test.py      (exits 0 = pass, non-zero = fail)
No pytest needed; uses plain asserts. Intended as a quick regression guard.
"""
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.join(HERE, "..", "sqli-lab", "vulnerable_app.py")


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def main():
    app_port, internal_port = _free_port(), _free_port()
    env = dict(os.environ, VULN_APP_HOST="127.0.0.1",
               VULN_APP_PORT=str(app_port), VULN_INTERNAL_PORT=str(internal_port))
    lab = subprocess.Popen([sys.executable, LAB], env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # fresh memory so assertions are deterministic
    mem = os.path.join(HERE, "agent_memory.json")
    if os.path.exists(mem):
        os.remove(mem)
    try:
        assert _wait(app_port), f"lab did not start on :{app_port}"
        # import after lab is up; importing gui does not start the Flask server
        sys.path.insert(0, HERE)
        import gui

        target = f"http://127.0.0.1:{app_port}"

        # 1) SQLi should actually land against the live lab
        run = gui._run_one(target, "8patterns")
        assert run["finding"], "expected a finding for 8patterns"
        assert not run["weak"], f"8patterns should land (not weak): {run.get('weak_reason')}"
        assert run["finding"].get("severity") == "CRITICAL", "SQLi should be CRITICAL"
        print("[1] mock SQLi vs live lab -> CRITICAL finding, not weak  OK")

        # 2) dead target -> weak (接続不可), must NOT raise
        dead = f"http://127.0.0.1:{_free_port()}"  # nothing listening
        run_dead = gui._run_one(dead, "8patterns")
        assert run_dead["weak"], "dead target should be flagged weak"
        print("[2] mock SQLi vs dead target -> weak (not landed), no crash  OK")

        # 3) knowledge graph + kill-chain from the landed run
        graph = gui._build_and_persist_graph(target, [run])
        keys = {f["key"] for f in graph["findings"]}
        assert "8patterns" in keys, f"graph missing 8patterns finding: {keys}"
        chain_names = {c["name"] for c in graph["killchains"]}
        assert any("データ全漏洩" in n for n in chain_names), f"expected data-breach chain: {chain_names}"
        print(f"[3] graph + kill-chains  OK  (chains: {sorted(chain_names)})")

        # 4) report builds in both languages and cites the finding
        rep_ja = gui._build_report_md(target, "ja")
        rep_en = gui._build_report_md(target, "en")
        assert "SQL injection" in rep_ja and "キルチェーン" in rep_ja, "JA report incomplete"
        assert "SQL injection" in rep_en and "kill-chains" in rep_en, "EN report incomplete"
        print("[4] Markdown report (JA/EN) builds and cites the finding  OK")

        print("\nSMOKE OK — all checks passed")
    finally:
        lab.terminate()
        try:
            lab.wait(timeout=5)
        except subprocess.TimeoutExpired:
            lab.kill()
        if os.path.exists(mem):
            os.remove(mem)


if __name__ == "__main__":
    main()
