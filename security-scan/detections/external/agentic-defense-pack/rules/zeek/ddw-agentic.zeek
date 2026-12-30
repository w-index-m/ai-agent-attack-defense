##! Frameworks covered: ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI, Strix, Hermes Agent, Agent Zero, RedAmon, Xalgorix, Pentest Swarm AI, CLPZ.
##! Daily Dark Web agentic-defense-pack: Zeek notices for AI agent attack framework markers.
##! Defensive use only.

module DDWAgentic;

export {
	redef enum Notice::Type += {
		Framework_User_Agent,
		Framework_User_Agent_Burst,
		AI_Config_Probe,
		Metadata_SSRF_Probe,
		Encoded_Path_Traversal,
	};

	const framework_markers: set[string] = {
		"artex",
		"artex-agent",
		"artex/",
		"cairn",
		"cairn-agent",
		"pentagi",
		"hexstrike",
		"hexstrike-ai",
		"cyberstrikeai",
		"cyberstrike-ai",
		"strix-agent",
		"usestrix",
		"hermes-agent",
		"hermesagent",
		"agent-zero",
		"agentzero",
		"agent_zero",
		"redamon",
		"xalgorix",
		"pentest-swarm",
		"pentestswarm",
		"pentest_swarm",
		"clpz",
	} &redef;

	const burst_threshold: count = 20 &redef;
	const burst_window: interval = 5min &redef;
}

global burst_counts: table[addr] of count &default=0 &create_expire=burst_window;

event http_request(c: connection, method: string, original_URI: string, unescaped_URI: string, version: string)
	{
	local ua = to_lower(c$http$user_agent);
	local uri = to_lower(original_URI);
	for ( marker in framework_markers )
		{
		if ( marker in ua )
			{
			NOTICE([$note=Framework_User_Agent, $conn=c, $msg=fmt("AI agent framework marker %s in User-Agent", marker), $sub=c$http$user_agent]);
			++burst_counts[c$id$orig_h];
			if ( burst_counts[c$id$orig_h] == burst_threshold )
				NOTICE([$note=Framework_User_Agent_Burst, $conn=c, $msg=fmt("Burst of %d AI agent framework requests from %s", burst_threshold, c$id$orig_h)]);
			break;
			}
		}
	if ( "/.claude/" in uri || "/.cursor/mcp.json" in uri || "/mcp.json" in uri || "/.mcp/" in uri )
		NOTICE([$note=AI_Config_Probe, $conn=c, $msg="Probe for AI assistant or MCP configuration file", $sub=original_URI]);
	if ( "169.254.169.254" in uri || "metadata.google.internal" in uri )
		NOTICE([$note=Metadata_SSRF_Probe, $conn=c, $msg="Cloud metadata address in request URI", $sub=original_URI]);
	if ( "%252e%252e" in uri || "..%5c" in uri )
		NOTICE([$note=Encoded_Path_Traversal, $conn=c, $msg="Double-encoded or backslash path traversal", $sub=original_URI]);
	}
