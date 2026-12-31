# R1–R7 Detection Rules: Visual Guide

[日本語](r1-r7-detection-rules-visual-guide.md) · Slides: [r1-r7-detection-rules-visual-guide_EN.pptx](slides/r1-r7-detection-rules-visual-guide_EN.pptx) · Single page: [r1-r7-detection-rules_EN.html](r1-r7-detection-rules_EN.html)

Explainer video (Japanese): [with narration and music, 143 s](videos/youtube/2026-12-14-r1-r7-explainer-narrated/r1-r7-explainer-narrated.mp4) · [silent, 90 s](videos/r1-r7-explainer.mp4) (narration voice: VOICEVOX:冥鳴ひまり)

**R1–R7 watch what the tools do, not what the AI thinks**

The LLM only decides the next move. The network traffic and file changes come from ordinary tools such as nmap and ffuf. So seven observation points catch what shows up in logs across three stages: recon, foothold after entry, and outbound traffic. R6 ties them together, and R35 was added later for port scans.

```mermaid
flowchart LR
  subgraph S1["1 Recon"]
    direction TB
    R3["R3 path sweep"]
    R35["R35 port scan"]
  end
  subgraph S2["2 After entry"]
    direction TB
    R2["R2 privileged"]
    R7["R7 tool burst"]
    R5["R5 cron/systemd"]
  end
  subgraph S3["3 Outbound"]
    direction TB
    R1["R1 LLM API"]
    R4["R4 chat API"]
  end
  S1 --> S2 --> S3
  R6["R6 correlation: many hits become one incident"]
  S1 -.- R6
  S2 -.- R6
  S3 -.- R6
  style R35 stroke-dasharray: 4 3
  style R6 stroke:#c99a00,stroke-width:2px
```

## The idea: deciding (head) and doing (hands) are separate

"AI agent attack" sounds as if the AI touches the network itself. Only the deciding part is AI. The LLM reads the results and replies in text with what to try next, and the agent then calls unmodified nmap or sqlmap. The rules watch the parts of this loop (an OODA loop) that leave traces in logs.

```mermaid
flowchart LR
  S0["Collect"]
  S1["Ask the LLM"]
  S2["Decision"]
  S3["Run tools"]
  S4["Repeat"]
  S0 --> S1 --> S2 --> S3 --> S4 -.-> S0
  style S1 stroke:#d0193b,stroke-width:2px
  style S3 stroke:#d0193b,stroke-width:2px
```

1. **Collect**: Gather scan output and errors
2. **Ask the LLM**: Send "what next?" to the API. This is R1
3. **Decision**: Text comes back: "try sqlmap next"
4. **Run tools**: Call nmap, ffuf, sqlmap and more. This is R7
5. **Repeat**: Send the results back to the LLM

> An agent running a local LLM makes no outbound API calls, so R1 never fires. The burst of tool launches (R7) still remains, which makes R7 the last line to rely on.

## Overview: which stage, which log

Listed in attack order. Strix, Cairn and Hermes are the three attack tools reported by Gambit Security; the table shows which tool's behavior each rule is modeled on.

| Rule | Behavior watched | Log source | Modeled on | Gate reached |
|---|---|---|---|---|
| R3 | Burst of 401/403/404 on admin paths | Web and WAF access logs | Strix | Gate 3 |
| R35 | One source connecting to many destination ports | Firewall and connection logs | Not tied to one attack tool | Gate 2 |
| R2 | Container started with NET_RAW or other privileges | auditd, container runtime | Cairn | Gate 3 |
| R7 | One parent process launching attack tools in a row | EDR, process logs | Common to framework-style agents | Gate 3 |
| R5 | New cron or systemd entries | File integrity monitoring (FIM) | Hermes | Gate 3 |
| R1 | Server traffic to an LLM API | Proxy logs | All three tools | Gate 3 |
| R4 | Server traffic to a chat API | Proxy logs | Hermes | Gate 3 |
| R6 | Several of the above from one actor close in time | SIEM correlation | — | Gate 3 |

The reached gate shows how far each rule has been checked, from Gate 0 to Gate 3. See [verification gates](#gates) for what each gate means.

R numbers are this repository's own labels, not an industry standard. The authoritative definitions are the detection_tags in shared/taxonomy.json.

<a id="gates"></a>

## Verification gates: how far each rule was checked

Each detection rule in the repository states how far it was verified, on a four-step scale from Gate 0 to Gate 3. The idea is borrowed from an LLM bug-hunting pipeline design that passes each claim through four gates before treating it as fact, and it was used to organize the checks the repository already did.

**The reached gate is the highest gate a rule has passed. The higher the number, the closer the check gets to the real world: from "the rule fires" to "the technique it imitates really exists". R1–R7 reach Gate 3 and R35 reaches Gate 2.**

```mermaid
flowchart LR
  G0["Gate 0 Does it fire?"] --> G1["Gate 1 Paired test"] --> G2["Gate 2 Reproduced"] --> G3["Gate 3 Primary source"]
  X35([R35]) -.- G2
  X17(["R1–R7"]) -.- G3
  style G2 stroke:#9a5b00,stroke-width:2px
  style G3 stroke:#0b7a43,stroke-width:3px
```

| Gate | Question | In plain words | Example in this repository |
|---|---|---|---|
| 0 | Does it react mechanically? | The rule's condition or detection script really fires on matching logs. It assumes the same input always gives the same result, so an AI verdict that changes from run to run cannot stand in for it. | The Sigma, Datadog or Elastic condition, or the scanner's detection function, fires |
| 1 | Tested on a vulnerable and fixed pair? | Checked side by side on two versions: it always finds the vulnerable or attacked one and reports nothing on the fixed one. | `run_regression.py`: the vulnerable version is always detected and the fixed one has zero false positives (web vulnerability scanner) |
| 2 | Reproduced on real or synthetic data? | Judges both attack (positive) and normal (negative) cases correctly on a real environment or on synthetic logs made in the work environment. Treating real and synthetic data alike is the working definition set on 8 November 2026, and each note keeps saying that real log formats were not tested. | R1–R7 and R35: the check scripts read synthetic logs and judged positives and negatives correctly |
| 3 | Confirmed in a primary source? | The technique or incident the rule imitates was confirmed to really exist in a primary source, such as the finder's own report, the vendor's official advisory or the tool's own repository. It does not guarantee detection accuracy. | R1 and R3–R7: Gambit Security's primary report (2026-09-22). R2: Cairn's own GitHub repository |

> R35 stays at Gate 2 because it is a generic rule not based on any specific attack campaign, so there is no imitated incident for Gate 3 to confirm. It has not been tested on real firewall or NetFlow logs yet.

Gate 3 means the imitated technique or incident was confirmed to exist in a primary source. It does not guarantee detection accuracy.

## Each rule, with a diagram

Conditions were written from each Sigma YAML and the Elastic JSON as read on 13 December 2026. Red arrows and boxes mark what the rule counts.

### R1 Outbound traffic to LLM APIs

Modeled on: All three tools

```mermaid
flowchart LR
  subgraph Z["server/prod/dmz zone"]
    A["Web server"]
  end
  A -->|"prompt"| B["LLM API"]
  B -.->|"next move"| A
  linkStyle 0 stroke:#d0193b,stroke-width:2px
```

| Item | Detail |
|---|---|
| Condition | Traffic from a host in the server, production or dmz zone to a known LLM API (api.openai.com, api.anthropic.com, api.openrouter.ai, openrouter.ai, api.deepseek.com, api.groq.com, generativelanguage.googleapis.com). There is no count threshold: any matching connection fires. |
| Logs and check | Proxy logs. `proxy_egress_check.py` checks them without a SIEM. |
| Gate | Gate 3 The technique was confirmed in Gambit Security's primary report (2026-09-22) |
| ATT&CK | T1041 |
| False positives | Allowlist approved internal AI integrations. A fully local LLM is invisible here (R7 covers it). The domain list is a generalization made in this repository, not IOCs from the report. |

### R2 Privileged container start

Modeled on: Cairn

```mermaid
flowchart LR
  subgraph H["Host (watched by auditd and Falco)"]
    C["Container cairn-worker-…"]
  end
  C --> P1["NET_RAW / ADMIN"]
  C --> P2[privileged]
  C --> P3["network: host"]
  P1 & P2 & P3 --> F["Any one of the three fires"]
  style P1 stroke:#d0193b
  style P2 stroke:#d0193b
  style P3 stroke:#d0193b
```

| Item | Detail |
|---|---|
| Condition | A container starts with the NET_RAW or NET_ADMIN capability, in privileged mode, or on the host network. |
| Logs and check | auditd and container runtime audit logs. `container_privilege_check.py` checks them. |
| Gate | Gate 3 The feature was confirmed in Cairn's own GitHub repository |
| ATT&CK | T1610 |
| False positives | CNI plugins, monitoring agents and legitimate network tools ask for the same rights. Allowlist by image name. Pairing it with an unknown image name raises confidence. |

### R3 Admin path brute force

Modeled on: Strix

```mermaid
flowchart LR
  A["Attacker ffuf / gobuster"] -->|"/admin 404"| W["Web / WAF access log"]
  A -->|"/wp-login.php 403"| W
  A -->|"…"| W
  W --> F["Over 30 in 1 minute from one IP fires"]
  linkStyle 0,1,2 stroke:#d0193b
```

| Item | Detail |
|---|---|
| Condition | More than 30 responses with status 401, 403 or 404 in one minute from one source IP, on paths containing /admin, /administrator, /wp-login.php, /wp-admin/, /phpmyadmin/, /manager/html or /console. |
| Logs and check | Web and WAF access logs. `web_recon_burst_check.py` checks them. |
| Gate | Gate 3 The technique was confirmed in Gambit Security's primary report (2026-09-22) |
| ATT&CK | T1595 · T1046 |
| False positives | Allowlist your own scheduled scanners and monitoring sources. Broken links that cause many 404s can also match. Port scanning is R35's job, not R3's. |

### R4 Outbound traffic to chat APIs

Modeled on: Hermes

```mermaid
flowchart LR
  subgraph Z["server/prod/dmz zone"]
    A["Prod server"]
  end
  A -->|"report"| B["Telegram, Discord, Slack, Signal"]
  B -.->|"commands"| A
  linkStyle 0,1 stroke:#d0193b
```

| Item | Detail |
|---|---|
| Condition | Traffic from a host in the server, production or dmz zone to api.telegram.org, discord.com, discordapp.com, slack.com, hooks.slack.com or Signal (textsecure-service.whispersystems.org). |
| Logs and check | The same proxy logs as R1. `proxy_egress_check.py` checks them. |
| Gate | Gate 3 The technique was confirmed in Gambit Security's primary report (2026-09-22) |
| ATT&CK | T1071 · T1102 |
| False positives | Allowlist approved ChatOps and notifications such as deploy alerts. |

### R5 New cron or systemd entries

Modeled on: Hermes

```mermaid
flowchart LR
  A["Agent"] -->|"write"| D1["/etc/crontab"]
  A --> D2["/etc/cron.d/ …"]
  A --> D3["/var/spool/cron/ …"]
  A --> D4["/etc/systemd/system/ agent.timer / agent.service"]
  D1 & D2 & D3 & D4 --> F["File monitoring catches the change"]
```

| Item | Detail |
|---|---|
| Condition | A file created or changed under a path starting /etc/cron.*, /var/spool/cron/, /etc/systemd/system/ or /etc/crontab, or any file ending in .timer, .service or crontab. |
| Logs and check | File change events (FIM). `file_event_check.py` checks them. Matching the creating process's parent against other stages helps tell attacks from config changes. |
| Gate | Gate 3 The technique was confirmed in Gambit Security's primary report (2026-09-22) |
| ATT&CK | T1053.003 · T1053.006 |
| False positives | Configuration management (Ansible, Puppet, Chef) and package installs make the same changes. |

### R7 Burst of attack tool launches

Modeled on: Common to framework-style agents

```mermaid
flowchart LR
  P["Parent process (e.g. tool-broker)"] --> T1["nmap"]
  P --> T2[ffuf]
  P --> T3[sqlmap]
  P --> T4[nikto]
  P --> T5[hydra]
  T1 & T2 & T3 & T4 & T5 --> F["5 kinds within 5 min"]
  style F stroke:#d0193b,stroke-width:2px
```

| Item | Detail |
|---|---|
| Condition | One parent process launches 5 or more of these 11 tools within 5 minutes: nmap, ffuf, gobuster, nikto, sqlmap, hydra, nuclei, wpscan, msfconsole, medusa, enum4linux (the Sigma rule writes it as "more than 4"). |
| Logs and check | EDR and process logs (Sysmon, auditd, eBPF). `process_tool_check.py` checks them. |
| Gate | Gate 3 The technique was confirmed in Gambit Security's primary report (2026-09-22) |
| ATT&CK | T1059 · T1046 |
| False positives | Allowlist legitimate scan pipelines by their orchestrator. A fast human pentester can look similar, so match against authorization and scope. |

### R35 Port scan

Modeled on: Not tied to one attack tool

```mermaid
flowchart LR
  S["Scanner nmap -p-"] --> FW["FW"] --> PS["Public server 22 · 80 · 443 · 3306 · 5432 · 6379 · 8080 · …"]
  FW --> F["Over 50 ports in 60 s"]
  style F stroke:#d0193b,stroke-width:2px
```

| Item | Detail |
|---|---|
| Condition | One source IP connects to more than 50 distinct destination ports within 60 seconds. Repeats to the same port count once. These are defaults to tune per environment. The Sigma file only scopes the connection logs; the aggregation is built in the SIEM. |
| Logs and check | Firewall and connection logs. `port_scan_burst_check.py` checks them. |
| Gate | Gate 2 Checked on synthetic logs only. Not yet checked on real firewall or NetFlow logs. It is not based on a specific incident, so Gate 3 does not apply. |
| ATT&CK | T1595 · T1046 |
| False positives | Vulnerability scanners, monitoring tools, NAT gateways and load balancers, and internal service discovery. Needs a source allowlist or a tuned threshold. Added on 9 December 2026. |

### R6 Correlation (tying the chain together)

Modeled on: Ties the rules together

```mermaid
flowchart LR
  subgraph I["Idea: one actor, close in time = one incident"]
    direction LR
    a3([R3]) --- a2([R2]) --- a7([R7]) --- a1([R1]) --- a4([R4]) --- a5([R5])
  end
  subgraph Impl["Implemented: within one parent process only"]
    direction LR
    N["nmap"] -->|"within 5 min"| E["ffuf, sqlmap…"]
  end
```

| Item | Detail |
|---|---|
| Condition | In concept, several of R1–R5 and R7 firing from the same source close in time are grouped into one incident. The repository implements only one representative case: under one parent process, nmap is followed within 5 minutes by one of ffuf, gobuster, nikto, sqlmap, hydra, nuclei, wpscan or msfconsole. |
| Logs and check | Elastic EQL (sequence, maxspan=5m) and `process_tool_check.py`. Both use process logs only; correlation across proxy and container logs does not exist yet. |
| Gate | Gate 3 `process_tool_check.py` checked on synthetic logs. The attack chain comes from Gambit Security's primary report. |
| ATT&CK | No dedicated tag in the deck. The Elastic JSON lists T1059. |
| False positives | Individual rules can overlap by chance, for example during an authorized penetration test. |

## R3, R1 and R7 are slices of one flow

Clearing up common misreadings from the deck: R3 is recon before entry, R1 is the LLM conversation that runs through the whole attack, and R7 is the pile-up of tool runs.

```mermaid
flowchart LR
  C0["R3: recon (before entry)"]
  C1["R1: an ongoing conversation"]
  C2["R7: tool runs pile up"]
  C0 --> C1 --> C2
  style C1 stroke:#d0193b,stroke-width:2px
```

- **R3: recon (before entry)**: Hunt for admin pages with ffuf or gobuster. No entry yet
- **R1: an ongoing conversation**: Not a one-off. The LLM is asked each time: result, decision, action
- **R7: tool runs pile up**: Not all 11. Fires when 5 or more start within 5 minutes

> R3 and R7 show what the tools actually did; R1 shows the LLM conversation running the whole time. When one fires, the others are worth checking. R6 turns that into a mechanism.

## Can the defending side prevent it?

R1–R7 detect what happened, but most pair with a control that stops it from happening.

| Rule | Prevent | Control on the defending side |
|---|---|---|
| R1 | ◎ | Deny egress to known LLM APIs from server, production and dmz by default; allowlist approved integrations only |
| R2 | ◎ | Reject privileged and NET_RAW at admission (K8s PSA, OPA/Gatekeeper) |
| R3 | ◎ | Require auth on admin pages, rate limit at the WAF, don't expose unused admin pages |
| R4 | ◎ | Restrict egress with an allowlist, as for R1 |
| R5 | ○ | Least write privilege, read-only root filesystem |
| R7 | ○ | Keep nmap, ffuf, sqlmap and similar off production servers (execution allowlist, EDR) |
| R6 | — | It ties rules together, so there is no behavior to prevent |

◎ means the traffic or launch itself can be stopped; ○ means the damage can be limited but not fully stopped. From slide 19 of the deck.

## Which SIEMs and tools run it

Each rule exists as Sigma (a vendor-neutral format), Falco, Datadog and Elastic. The last column is the repository script that reads logs without a SIEM.

| Rule | Sigma | Falco | Datadog | Elastic | Check script (scripts/) |
|---|---|---|---|---|---|
| R1 | ✅ | — | ✅ | ✅ | `proxy_egress_check.py` |
| R2 | ✅ aux | ✅ | — | ✅ | `container_privilege_check.py` |
| R3 | ✅ | — | ✅ | ✅ threshold | `web_recon_burst_check.py` |
| R4 | ✅ | — | ✅ | ✅ | `proxy_egress_check.py` |
| R5 | ✅ | ✅ | — | ✅ | `file_event_check.py` |
| R6 | — | — | — | ✅ EQL | `process_tool_check.py` |
| R7 | ✅ | ✅ aux | — | ✅ threshold | `process_tool_check.py` |
| R35 | ✅ | — | ✅ | — | `port_scan_burst_check.py` |

aux marks a supporting implementation. R7's Elastic rule is a threshold rule (cardinality 5).

## Mapping to MITRE ATT&CK

R numbers are local labels, but the behaviors map to ATT&CK technique IDs. Use the T numbers when talking with outside SOC or EDR teams. Built from the tags in each Sigma file.

| Technique | Name | Tactic | Rule |
|---|---|---|---|
| T1595 | Active Scanning | Reconnaissance | R3・R35 |
| T1046 | Network Service Discovery | Discovery | R3・R7・R35 |
| T1059 | Command and Scripting Interpreter | Execution | R7 |
| T1610 | Deploy Container | Execution | R2 |
| T1053.003 / .006 | Scheduled Task/Job: Cron / Systemd Timers | Persistence | R5 |
| T1071 | Application Layer Protocol | C2 | R4 |
| T1102 | Web Service | C2 | R4 |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | R1 |

> A mapping does not mean you are protected. Use it as an inventory map of which techniques you watch and which you don't.

## Not verified, and other cautions

- **Gate 3 is not an accuracy guarantee**: For R1–R7, Gate 3 confirms that the incident Gambit Security reported, or Cairn's features, really exist. False-positive and miss rates were not measured on real attack logs.
- **R35 not checked on real logs**: Only the logic was checked on synthetic logs. Real firewall or NetFlow logs have not been tested yet.
- **R6 is only partly built**: Correlation across log sources (tying R1, R2, R7 and others together) is not implemented. What exists is "nmap, then another attack tool" inside process logs.
- **Thresholds are defaults**: 30 hits for R3, 5 tools for R7 and 50 ports for R35 are defaults. Tune them to the normal volume in your environment.
- **R1 domains are generalized**: The LLM API list is a set of well-known endpoints chosen in this repository, not IOCs from the report.
- **How this guide was made**: The deck's content was checked against the rule files on the repository's main branch as of 13 December 2026. Where they differed, the guide follows the repository. An English edition of the deck is in docs/slides/r1-r7-detection-rules_EN.pptx.

## Sources

- [docs/slides/r1-r7-detection-rules.pptx](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/slides/r1-r7-detection-rules.pptx) (42 slides, Japanese; the source of this guide)
- [docs/slides/r1-r7-detection-rules_EN.pptx](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/slides/r1-r7-detection-rules_EN.pptx) (English edition, 42 slides)
- [security-scan/detections/sigma/](https://github.com/w-index-m/ai-agent-attack-defense/tree/main/security-scan/detections/sigma/) (conditions for R1–R5, R7, R35)
- [security-scan/detections/elastic/r6_correlation_eql.json](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/detections/elastic/r6_correlation_eql.json)
- [security-scan/detections/README.md](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/detections/README.md) (log source, backend and gate tables)
- [security-scan/verification-gates.md](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/verification-gates.md)
- [shared/taxonomy.json](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/shared/taxonomy.json) (authoritative R number definitions)

Made on 13 December 2026 from the main branch of w-index-m/ai-agent-attack-defense. Outside primary sources (such as the Gambit Security report) were not re-read for this guide.
