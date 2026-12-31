<!--
Suggested GitHub "About" (set in the repo page → About ⚙️):
  Defensive detection pack for autonomous AI-agent attacks — exposure checks,
  triage, and detection rules (R1–R57) mapped to MITRE ATT&CK. Authorized use only.
Suggested Topics:
  defensive-security detection-engineering ai-security blue-team threat-detection
  sigma falco siem llm-security security-tools
-->

# ai-agent-attack-defense

**An open, defensive detection pack for autonomous AI-agent attacks**: exposure checks, triage, and **57 detection rules (R1–R57)** mapped to **MITRE ATT&CK / ATLAS** and **OWASP Top 10 for LLM**, organized as *prevent → detect → respond → recover*. Detection and defense design only.
Use it **only on systems you own or are authorized to test**.

日本語: [README.ja.md](README.ja.md)

## What this repository is

- It started from the Gambit Security report (2026-09-22) on AI agents (Strix / Cairn / Hermes) breaking into online retailers, and grew from there.
- It holds three things: **detection rules** for those attacks and related ones (R1–R57, as Sigma / Falco / Datadog / Elastic), **small check-only scripts** that read your own logs and versions, and **records of running real AI attack agents** in a sandbox to see what they leave behind.
- It contains no attack procedures and no ways around safety controls.

## Two kinds of AI attack agent

![Two kinds of AI attack agent: a from-scratch agent with two tools, and an MCP orchestrator over 150+ existing tools](docs/figures/two-agent-types.en.png)

| | Built from scratch | Orchestrator (MCP) |
|---|---|---|
| Example run here | [Claude-built agent PoC](security-scan/claude-agent-poc/) | [HexStrike AI](security-scan/oss-pentest-agent-hexstrike-investigation.ja.md) (JA) |
| How it works | A ReAct loop with just two tools (send HTTP, report) | The LLM picks from 150+ existing tools over MCP; a server runs them |
| Rules most likely to see it | R3, R35, R1 | R7, R6, R35, R1 |

In both, the LLM only decides what to try next; ordinary programs do the work. That is why the rules watch behaviour in logs rather than "AI" itself. The rule mapping above is a design expectation, not a measured detection.

## Detection rules R1–R57 at a glance

![Detection rules R1–R57: which attack stage each rule watches, plus attacks on AI agents and core services, with R6 correlating them](docs/figures/detection-rules-overview.en.png)

- Every rule with the log it reads, how far it is verified, and the script that checks it: [`docs/detection-rules-overview.en.md`](docs/detection-rules-overview.en.md)
- The same as slides: [`docs/slides/detection-rules-overview_EN.pptx`](docs/slides/detection-rules-overview_EN.pptx)
- The original seven rules in more depth: [R1–R7 figure](r1-r7-overview.png) · explainer video (Japanese): [with narration, 143 s](docs/videos/youtube/2026-12-14-r1-r7-explainer-narrated/r1-r7-explainer-narrated.mp4) · [silent, 90 s](docs/videos/r1-r7-explainer.mp4) (narration voice: VOICEVOX:冥鳴ひまり)

("R" is short for **Rule**; "G" (G1–G6, a separate list) is short for **Governance** event. Formal definitions: [`shared/taxonomy.json`](shared/taxonomy.json).)

## Where to start

| If you want to… | Read this |
|---|---|
| Know what happened, what this repo provides, and what is still unverified | [Security summary](security-scan/security-summary.en.md) |
| See every rule and which log it needs | [`docs/detection-rules-overview.en.md`](docs/detection-rules-overview.en.md) |
| Check your own logs or versions without a SIEM | [`scripts/README.md`](scripts/README.md) (every script: what it reads, network use, exit codes, examples) |
| Triage scanner output in the browser | [`vuln_triage.html`](vuln_triage.html) |
| Defend step by step along the attack chain | [`security-scan/defense-playbook.en.md`](security-scan/defense-playbook.en.md) |
| Look up a term | [`security-scan/glossary.en.md`](security-scan/glossary.en.md) |
| See what was actually tested, and how | [`docs/verification-status.en.md`](docs/verification-status.en.md) |
| Browse everything under `security-scan/` | [`security-scan/README.md`](security-scan/README.md) |

## Big-picture figures

![Attack overview: the AI-agent roles and the seven-step chain (high level, no technique details)](attack-overview.png)

![Defense overview: the seven-step attack chain and the four defense layers (prevent / detect / respond / recover), with the tools for each](defense-overview.png)

Legend: **本リポ** = implemented in this repository · **外部案** = external roadmap idea, evaluated in [`defense-layers-and-roadmap.md`](security-scan/defense-layers-and-roadmap.md) and not yet implemented (the labels are kept in Japanese to match the figure).

![What "AI-agent attack" actually means: the LLM only judges what to try next; an ordinary tool (nmap/ffuf/curl) does the execution; MCP-style wiring is a thin bridge between the two](ai-agent-attack-concept.png)

## Main tools

| Path | What it is |
|---|---|
| [`vuln_triage.html`](vuln_triage.html) | Browser page: drop Semgrep / Trivy / gitleaks / SARIF / netcheck / zgrab2 output, get priority, fixes and a plan. Runs locally, nothing is uploaded. |
| [`netcheck/`](netcheck/) | Confirmation-only checker (ports, banners, headers, TLS, exposed admin/config URLs). Private ranges only by default. `python3 netcheck/netcheck.py` |
| [`scripts/`](scripts/README.md) | Check-only scripts: log detection for the R rules, version/CVE checks, dependency lookups. The full table lives in [`scripts/README.md`](scripts/README.md). |
| [`security-scan/detections/`](security-scan/detections/README.md) | The rule files (Sigma / Falco / Datadog / Elastic) and their verification status. |
| `.github/workflows/security-scan.yml` + `scripts/summarize.py` | CI scan set: Semgrep, Trivy, gitleaks (+ ZAP baseline if `STAGING_URL` is set). See below. |
| [`docs/slides/`](docs/slides/README.md) | JP/EN slide decks (.pptx) and their generator scripts. |

## CI scan
1. Push to this repo; the workflow runs on push to `main`, pull requests, daily (18:17 UTC) and manually (Actions tab > security-scan > Run workflow).
2. Repo variables (Settings > Secrets and variables > Actions > Variables):
   - `FAIL_ON`: `none` (default), `critical`, `high`, `medium`, `low`, `secret`. Secrets always fail the run unless `none`.
   - `STAGING_URL`: a **staging** URL you own. Leave unset to skip ZAP. Never point it at production or third parties.
3. Results: job summary and the `security-scan-results` artifact (JSON). Feed those JSON files into `vuln_triage.html`.
4. Offline test of the summarizer: `python3 scripts/summarize.py <dir-with-json> --fail-on high`.
5. Ship scan results to a SIEM: `--format elastic --out scan.ndjson` (ECS NDJSON) or `--format datadog --out scan.json` (Datadog Logs JSON). This feeds CI findings into the same platform where the detection rules live.

## Verification status

The GitHub Actions workflow (scan and consistency jobs) runs green on `main`. The detailed record of what was tested for real, what only on synthetic logs, and what could not be tested from the sandbox (including the Strix and CAI PoC history) is in [`docs/verification-status.en.md`](docs/verification-status.en.md). Scanner output depends on tool versions; findings are leads, not proof.

## Related guides (Gumroad)

Paid guides (PDF) written from this repository. The repository itself stays free; these add explanation and practice material.

| Guide | What it covers | Price |
|---|---|---|
| [AI-Agent Attack Defense Playbook](https://windexm.gumroad.com/l/bdvisu) | Prevent · Detect · Respond · Verify | $12 |
| [AI Live-Fire](https://windexm.gumroad.com/l/kztyu) | When generative AI runs real security tests itself | $9 |
| [Reading Logs with an LLM](https://windexm.gumroad.com/l/igixpf) | Find signs of an attack in syslog (PDF + 4 practice logs) | $9 |
| [Reading Packets with an LLM](https://windexm.gumroad.com/l/grpqci) | Count first, then ask (PDF + 6 practice captures) | $12 |
| [AI-Security & Agent-Defense Glossary](https://windexm.gumroad.com/l/lomgna) | Plain-language terms | Pay what you want, from $5 |

All guides: https://windexm.gumroad.com
