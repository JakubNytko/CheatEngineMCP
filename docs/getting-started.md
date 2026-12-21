# Getting Started

This guide walks you through installing the Python MCP server, loading the Lua bridge inside Cheat Engine, configuring an MCP client, and verifying the end-to-end connection.

---

## Prerequisites

| Component | Requirement | Notes |
|---|---|---|
| **Operating System** | Windows (for Cheat Engine and native Named Pipe mode) | `mcp_cheatengine.py` can also run on Linux, macOS, WSL, or inside a container using [TCP Relay mode](workflows.md#5-using-the-tcp-relay-wsl-containers-remote-hosts). |
| **Cheat Engine** | Windows installation with Lua support | Required to host `MCP_Server/ce_mcp_bridge.lua`. DBVM is optional unless you use Ring -1 watch/kernel tools. |
| **Python** | Python 3.11+ | Needed for `MCP_Server/mcp_cheatengine.py` and `MCP_Server/ce_tcp_relay.py`. |
| **Python Packages** | `mcp>=2.4,<3`, `anyio>=4.9` and, on the Windows host, `pywin32>=306` | The SDK handles discovery, legacy initialization and Windows framing. TCP-only clients use `requirements-tcp.txt`. |

> [!CAUTION]
> **Mandatory Cheat Engine BSOD Prevention Setting**
> Before scanning protected or DBVM-monitored processes, open Cheat Engine and disable:
> **Edit -> Settings -> Extra -> "Query memory region routines"**
>
> Leaving this enabled can trigger `CLOCK_WATCHDOG_TIMEOUT` BSODs when scanning protected pages under DBVM or anti-cheat drivers.

---

## Step 1: Install Python Dependencies

### Native Windows Named Pipe Mode (Recommended on Windows)

From the repository root:

```powershell
python -m pip install -r MCP_Server/requirements.txt
# Or install via pyproject.toml (ce-mcp-server, ce-mcp-check, ce-tcp-relay):
python -m pip install -e ".[windows]"
```

This installs `mcp>=2.4,<3` and the required Windows bindings.

> [!TIP]
> If you use a local virtual environment (`.venv`) in this workspace, you can rebuild or repair it at any time with:
> ```powershell
> powershell -ExecutionPolicy Bypass -File .\repair-environment.ps1
> ```
> Back up any environment you need before using this command. The script auto-detects Python 3.11+ from `.venv\pyvenv.cfg`, `py -3`, or `PATH` and recreates `.venv` cleanly (`--clear`). Pass `-PythonPath <path-to-python.exe>` to target a specific interpreter.

### Upgrading from SDK 1.x

Keep the previous source tree, interpreter, environment, client command and arguments together for rollback. Use a separate source directory and a fresh Python 3.11+ environment. On Windows, the qualified Python 3.12 dependency snapshot is `installed-dependencies.txt`.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r installed-dependencies.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe check-connection.py --offline
```

Expect `protocol_version` to be `2026-07-28`, `protocol_era` to be `modern`, and `server_name` and `server_version` to identify `cheatengine` `12.0.0`. With no group filter, expect 191 tools and 11 resources. Point the client at the new interpreter and server script together, then restart its MCP connection. To roll back, restore both previous paths, restart the connection and repeat the offline check. The CE pipe name and Lua script are unchanged. The repair script clears the selected workspace's `.venv`, so preserve your previous environment before running it.

### Cross-Platform TCP Client Mode (WSL, Linux, macOS, Containers)

Install the TCP client dependencies without `pywin32` in the client environment.

```bash
python3 -m pip install -r MCP_Server/requirements-tcp.txt
# Or via pyproject.toml:
python3 -m pip install -e .
```

See [Using the TCP Relay](workflows.md#5-using-the-tcp-relay-wsl-containers-remote-hosts) for the full relay setup.

---

## Step 2: Load the Lua Bridge in Cheat Engine

1. Launch **Cheat Engine**. (Enable DBVM in Cheat Engine settings if you plan to use DBVM tools.)
2. Load `MCP_Server/ce_mcp_bridge.lua` using one of the following methods:
   - **Preferred:** `File` -> `Execute Script` -> select `MCP_Server/ce_mcp_bridge.lua` -> `Execute`.
   - **Alternative (if `File -> Execute Script` is unavailable):** Open `Table` -> `Show Cheat Table Lua Script`, paste the single line below, and click `Execute script`:

```lua
dofile([[C:\path\to\cheatengine-mcp-bridge\MCP_Server\ce_mcp_bridge.lua]])
```

> [!IMPORTANT]
> Always load `ce_mcp_bridge.lua` from disk via `File -> Execute Script` or `dofile(...)`. Do **not** paste the entire file into a Cheat Table script, or Cheat Engine may fail with a Lua local-variable limit error.

3. Confirm the Lua Engine output prints:

```text
[MCP v12.0.0] MCP Server Listening on: CE_MCP_Bridge_v99
```

Reloading resets bridge state. The top of `ce_mcp_bridge.lua` invokes `_G.__CE_MCP_BRIDGE_STOP` / `StopMCPBridge` to cleanly tear down prior worker threads, named pipes, hardware breakpoints, DBVM watches, scan objects, and kernel MDL handles before starting a fresh instance. If cleanup is pending, wait for the drain to finish and retry. Restart the isolated CE session if it fails.

---

## Step 3: Configure Your MCP Client

Restart your IDE or AI client after updating its MCP configuration.

### Claude Desktop / Cursor / Generic JSON MCP Config

Add the server entry to your client's MCP configuration file (e.g., `claude_desktop_config.json` or `mcp_config.json`):

```json
{
  "mcpServers": {
    "cheatengine": {
      "command": "python",
      "args": ["C:/path/to/cheatengine-mcp-bridge/MCP_Server/mcp_cheatengine.py"],
      "env": {
        "CE_MCP_PROFILE": "analyze",
        "CE_MCP_TOOL_GROUPS": "triage"
      }
    }
  }
}
```

> [!NOTE]
> Some clients (such as VS Code's `mcp.json`) use `"servers"` instead of `"mcpServers"` as the top-level key. Check your client's schema. If you use the repository's `.venv`, point `"command"` to `C:/path/to/cheatengine-mcp-bridge/.venv/Scripts/python.exe`.

### Codex CLI (`~/.codex/config.toml`)

Codex uses TOML, not JSON. Use single-quoted strings for Windows paths so backslashes are treated literally:

```toml
[mcp_servers.cheatengine]
command = "python"
args = ['C:\path\to\cheatengine-mcp-bridge\MCP_Server\mcp_cheatengine.py']

[mcp_servers.cheatengine.env]
CE_MCP_PROFILE = "analyze"
CE_MCP_TOOL_GROUPS = "triage"
```

---

## Step 4: Verify the Connection

### Option A: Ask Your AI Client to Call `ping`

Prompt your AI assistant to run the `ping` tool. A healthy response looks like:

```json
{
  "success": true,
  "version": "12.0.0",
  "timestamp": 1733540000,
  "process_id": 0,
  "message": "CE MCP Bridge v12.0.0 alive",
  "security_policy": {
    "profile": "analyze",
    "allow_memory_write": true,
    "allow_table_modify": true,
    "allow_gui_input": false,
    "allow_kernel": false,
    "allow_shell": false,
    "allow_lua_exec": false,
    "allow_injection": false,
    "allow_fs_write": false
  }
}
```

`process_id: 0` is normal until Cheat Engine attaches to a target process (either through the CE GUI or via `open_process`).

### Option B: Run the Local CLI Diagnostic (`check-connection.py`)

From the repository root:

```powershell
# Verify MCP server startup, tool registration, and resources (no Cheat Engine needed)
python check-connection.py --offline

# Full check: also sends a read-only ping to Cheat Engine (respects CE_MCP_TRANSPORT=pipe|tcp)
# and compares Python vs Lua security_policy flags
python check-connection.py
python check-connection.py --transport tcp --host 127.0.0.1 --port 9876
```

Exit code `0` means the requested connectivity checks passed. A live policy mismatch can still return `0`, so check `security_policy_match` and `security_policy_diffs` separately. On exit code `1`, inspect `missing_tools`, `error` or `next_step`. The diagnostic defaults to a five-second command timeout if `CE_MCP_TIMEOUT` is unset and a 25-second overall check.

### Option C: Launch the Desktop Control Panel (`bridge-panel.cmd`)

Double-click `bridge-panel.cmd` (uses `.venv\Scripts\python.exe` or falls back to `py -3`/`python`) to open a local Tkinter diagnostics UI showing transport, profile, tool groups, and Python-vs-Lua security policy sync with one-click buttons for:

- **Check connection** — Runs `check-connection.py` (MCP handshake + CE `ping`).
- **Check server only** — Runs `check-connection.py --offline`.
- **Copy Lua reload command** — Copies `dofile([[...\MCP_Server\ce_mcp_bridge.lua]])` to the clipboard.
- **Copy report** — Copies the JSON diagnostic report to the clipboard.

---

## Next Steps

- Try common reverse-engineering tasks in [Common Workflows](workflows.md).
- Tune security profiles and token usage in [Configuration Reference](configuration.md).
- Browse all 191 tools and built-in knowledge resources in [Tools & Resources Reference](tools-and-resources.md).
