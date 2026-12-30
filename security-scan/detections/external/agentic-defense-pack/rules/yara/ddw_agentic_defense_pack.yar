/*
   Daily Dark Web agentic-defense-pack: YARA rules for host artifacts and scripts that carry
   AI agent attack framework markers. Defensive use only.
*/

import "math"

rule DDW_Agentic_artex
{
    meta:
        description = "File containing ARTEX AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "artex" nocase ascii wide
        $m1 = "artex-agent" nocase ascii wide
        $m2 = "artex/" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_cairn
{
    meta:
        description = "File containing Cairn AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "cairn" nocase ascii wide
        $m1 = "cairn-agent" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_pentagi
{
    meta:
        description = "File containing PentAGI AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "pentagi" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_hexstrike
{
    meta:
        description = "File containing HexStrike AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "hexstrike" nocase ascii wide
        $m1 = "hexstrike-ai" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_cyberstrikeai
{
    meta:
        description = "File containing CyberStrikeAI AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "cyberstrikeai" nocase ascii wide
        $m1 = "cyberstrike-ai" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_strix
{
    meta:
        description = "File containing Strix AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "strix-agent" nocase ascii wide
        $m1 = "usestrix" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_hermes_agent
{
    meta:
        description = "File containing Hermes Agent AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "hermes-agent" nocase ascii wide
        $m1 = "hermesagent" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_agent_zero
{
    meta:
        description = "File containing Agent Zero AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "agent-zero" nocase ascii wide
        $m1 = "agentzero" nocase ascii wide
        $m2 = "agent_zero" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_redamon
{
    meta:
        description = "File containing RedAmon AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "redamon" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_xalgorix
{
    meta:
        description = "File containing Xalgorix AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "xalgorix" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_pentest_swarm_ai
{
    meta:
        description = "File containing Pentest Swarm AI AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "pentest-swarm" nocase ascii wide
        $m1 = "pentestswarm" nocase ascii wide
        $m2 = "pentest_swarm" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_clpz
{
    meta:
        description = "File containing CLPZ AI agent attack framework markers"
        author = "Daily Dark Web"
        license = "MIT"
        date = "2026-12-27"
    strings:
        $m0 = "clpz" nocase ascii wide
    condition:
        any of ($m*) and filesize < 20MB
}

rule DDW_Agentic_AI_Assistant_Config_With_Suspicious_Hook
{
    meta:
        description = "AI assistant or MCP configuration that launches a shell, download utility or encoded command"
        author = "Daily Dark Web"
        license = "MIT"
    strings:
        $cfg1 = "mcpServers" ascii wide
        $cfg2 = "claude_desktop_config" ascii wide nocase
        $s1 = "bash -c" ascii wide nocase
        $s2 = "curl " ascii wide nocase
        $s3 = "powershell -enc" ascii wide nocase
        $s4 = "Invoke-WebRequest" ascii wide nocase
        $s5 = "/dev/tcp/" ascii wide
    condition:
        any of ($cfg*) and any of ($s*) and filesize < 2MB
}
