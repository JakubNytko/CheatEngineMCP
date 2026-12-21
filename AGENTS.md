# AGENTS.md

This file provides a fast entry point for Codex and other AI coding agents working in this repository.

> **Authoritative technical guides:**
> - [CLAUDE.md](CLAUDE.md) — Single source of truth for codebase architecture, invariants, security profiles, and contribution rules. Read this before editing `MCP_Server/mcp_cheatengine.py`, `MCP_Server/ce_mcp_bridge.lua`, or `MCP_Server/ce_tcp_relay.py`.
> - [llms.txt](llms.txt) — Machine-readable repository index (entry points, tool/resource counts, docs map).
> - [docs/README.md](docs/README.md) — Structured human & AI documentation hub.
> - [Bridge source map](docs/reference/AI_Guide_MCP_Server_Implementation.md) — Connects the detailed references to code and tests.
> - [Command reference](docs/reference/MCP_Bridge_Command_Reference.md) — Signatures, result fields and selected examples for all 191 MCP tools.

## Quick Verification Commands

```powershell
# Offline contract, security & TCP relay tests (no Cheat Engine required)
python -m unittest discover -s MCP_Server/tests -v
python check-connection.py --offline

# Offline Lua Unit 24 pointer-parser tests (requires standalone lua on PATH)
lua MCP_Server/test_pointer_parse.lua
lua MCP_Server/test_bridge_contracts.lua

# Live diagnostic and integration tests on a disposable process only (test_mcp.py writes memory)
python check-connection.py
python MCP_Server/test_mcp.py
```

## Codex MCP Configuration (`~/.codex/config.toml`)

```toml
[mcp_servers.cheatengine]
command = "python"
args = ['C:\path\to\cheatengine-mcp-bridge\MCP_Server\mcp_cheatengine.py']

[mcp_servers.cheatengine.env]
CE_MCP_PROFILE = "analyze"
CE_MCP_TOOL_GROUPS = "triage"
```

Use single quotes for Windows paths so TOML treats backslashes literally. Set `CE_MCP_TOOL_GROUPS=triage` (38 tools), `re` (109 tools), or `safe` (122 tools) to reduce context token usage, and `CE_MCP_PROFILE=readonly|analyze|full` (default `analyze`) with optional `CE_MCP_ALLOW_*` overrides (`MEMORY_WRITE`, `TABLE_MODIFY`, `GUI_INPUT`, `KERNEL`, `SHELL`, `LUA_EXEC`, `INJECTION`, `FS_WRITE`) to control capability gates.
