[Demo](https://github.com/user-attachments/assets/a184a006-f569-4b55-858a-ed80a7139035)

# Cheat Engine MCP Bridge

**Let AI agents inspect, scan, disassemble, and debug Windows process memory through Cheat Engine.**

[![Version](https://img.shields.io/badge/version-12.0.0-blue.svg)](#) [![Python](https://img.shields.io/badge/python-3.11%2B-green.svg)](https://python.org) [![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

> [!NOTE]
> Thanks everyone for the stars and contributions!
> Special thanks to [@libangli218](https://github.com/libangli218), [@lauralex](https://github.com/lauralex), [@iamtyroon](https://github.com/iamtyroon), [@HachiroSan](https://github.com/HachiroSan), and [@Attacktive](https://github.com/Attacktive).

---

## Overview

For MCP 2026-07-28, reload the matching Lua bridge and pass the returned `scan_id` to each refinement and results request. See the [migration guide and compliance reassessment](docs/mcp-compliance.md) for rate limits, preset changes and legacy compatibility.

Cheat Engine MCP Bridge connects any Model Context Protocol (MCP) client (Claude Desktop, Cursor, Codex, VS Code, etc.) to Cheat Engine via a fast, three-tier bridge:

- **191 MCP Tools** (`189` Cheat Engine Lua-backed tools + `2` offline Python knowledge tools) with MCP `ToolAnnotations`, **3 `@mcp.prompt()` workflow templates**, and optional `CE_MCP_TOOL_GROUPS` filtering (including the compact `triage` preset).
- **Built-In Knowledge Registry** (`MCP_Server/knowledge/`) exposing **10** Cheat Engine & Windows memory/debugging topics via MCP Resources (`ce://knowledge/*`) and local search tools (`search_knowledge`, `get_knowledge_topic`).
- **Dual-Sided Security Profiles** (`readonly`, `analyze` default, `full`) with 8 fine-grained capability flags (`allow_memory_write`, `allow_table_modify`, `allow_gui_input`, `allow_kernel`, `allow_shell`, `allow_lua_exec`, `allow_injection`, `allow_fs_write`) enforced independently in both Python and Lua.
- **Native Windows Named Pipe & Cross-Platform TCP Relay** (`MCP_Server/ce_tcp_relay.py`, with optional TLS and `--token-file`) so the MCP server can run on Windows, WSL, Linux, macOS, containers, or remote hosts.
- **Universal 32/64-bit Support** plus hardware breakpoints (DR0–DR3) and Ring -1 DBVM watches.

```mermaid
flowchart LR
    AI["AI Client\n(Claude / Cursor / Codex)"] <-->|"MCP JSON-RPC\n(stdio)"| MCP["mcp_cheatengine.py\n(Python MCP Server)"]
    MCP <-->|"Named Pipe (default)\nor TCP Relay"| LUA["ce_mcp_bridge.lua\n(Cheat Engine)"]
    LUA -->|"CE API / HW BP / DBVM"| TARGET["Target .exe"]
```

---

## Critical Prerequisite (BSOD Prevention)

> [!CAUTION]
> **You MUST disable:** Cheat Engine -> **Edit -> Settings -> Extra -> "Query memory region routines"**
>
> Leaving this enabled can trigger `CLOCK_WATCHDOG_TIMEOUT` BSODs when scanning protected pages under DBVM or anti-cheat drivers.

---

## Quick Start

Use Python 3.11+ and one trusted operator per Cheat Engine instance. The bridge shares the attached process and scan state. The default `analyze` profile permits memory writes and table edits. Choose [profiles and tool groups](docs/configuration.md) separately.

From the repository root on Windows, install the dependencies and check the server before starting Cheat Engine.

```powershell
python -m pip install -r MCP_Server/requirements.txt
python check-connection.py --offline
```

With the full catalog, expect 191 tools, 11 resources and an empty `missing_tools` list. For an existing SDK 1.x installation, follow the [upgrade guide](docs/getting-started.md#upgrading-from-sdk-1x). For a client outside Windows, see [TCP relay setup](docs/workflows.md#5-using-the-tcp-relay-wsl-containers-remote-hosts).

1. In Cheat Engine, press **`Ctrl + Alt + L`** (or click **Table -> Show Cheat Table Lua Script**), paste `dofile([[C:\path\to\cheatengine-mcp-bridge\MCP_Server\ce_mcp_bridge.lua]])`, and click **Execute script**. [Getting started](docs/getting-started.md) also covers editable installs and alternative setups.
2. [Configure your MCP client](docs/getting-started.md#step-3-configure-your-mcp-client) to run [mcp_cheatengine.py](MCP_Server/mcp_cheatengine.py) with the same Python environment. Restart the client.
3. Call `ping` from your client. For a separate local check, run `python check-connection.py` or open `bridge-panel.cmd`. Check `security_policy_match` as well as connectivity. A process ID of zero means no target is attached.

---

## Documentation

Use the [documentation hub](docs/README.md) for setup, configuration, architecture and troubleshooting.

- Browse the [tool catalog, prompts and resources](docs/tools-and-resources.md) or look up a [tool signature and result fields](docs/reference/MCP_Bridge_Command_Reference.md).
- Follow the [workflows](docs/workflows.md) or [development and testing guide](docs/development.md). The live suite modifies the attached process and requires a disposable test target.
- Agent guidance lives in [llms.txt](llms.txt), [AGENTS.md](AGENTS.md) and [CLAUDE.md](CLAUDE.md).

---

## License & Disclaimer

Licensed under the [MIT License](LICENSE).

> [!WARNING]
> **Educational Disclaimer:** This project is intended for educational, reverse-engineering, and software research purposes only. Do not use these tools for malicious activity, cheating in multiplayer games, or violating Terms of Service.
