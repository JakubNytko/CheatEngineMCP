# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this project is

A three-tier bridge that lets AI agents (via MCP) drive Cheat Engine to inspect and manipulate a running Windows process. See [README.md](README.md) and [docs/README.md](docs/README.md) for user-facing docs, and [llms.txt](llms.txt) for a concise AI index. The application version is `12.0.0` and the pipe suffix is `_v99`. The bridge exposes **191 MCP tools** (**189** Lua-backed Cheat Engine tools + **2** local Python knowledge tools: `search_knowledge`, `get_knowledge_topic`), **3 `@mcp.prompt()` workflow templates** (`workflow_find_and_trace_value`, `workflow_pointer_walkback`, `workflow_author_cheat_table`), **198** Lua `commandHandlers` entries (189 tools + 9 wire aliases), and a built-in **MCP Knowledge Resource Registry** (`ce://knowledge/index`, `ce://knowledge/topic/{topic_id}`, `ce://knowledge/category/{category}`, `ce://knowledge/tool/{tool_name}`, plus 10 static topic resources). Packaging is defined in `pyproject.toml` and CI runs via `.github/workflows/ci.yml`.

## Commands

```bash
# Install Python deps (Windows native pipe; uses pywin32)
pip install -r MCP_Server/requirements.txt

# Offline contract, security, and TCP relay unit tests (no Cheat Engine required)
python -m unittest discover -s MCP_Server/tests -v
python check-connection.py --offline

# Live suite writes memory. Use a disposable target with CE running and the Lua bridge loaded.
python MCP_Server/test_mcp.py
```

Loading the Lua side in Cheat Engine: press `Ctrl + Alt + L` (or `Table -> Show Cheat Table Lua Script`), paste `dofile([[C:\path\to\cheatengine-mcp-bridge\MCP_Server\ce_mcp_bridge.lua]])`, and click **Execute script** (do not paste the full bridge into the editor). On builds that expose a standalone script loader, `File -> Execute Script` inside the Lua script window also works. Success log: `[MCP v12.0.0] MCP Server Listening on: CE_MCP_Bridge_v99`. Re-executing the script invokes `_G.__CE_MCP_BRIDGE_STOP` / `StopMCPBridge` at the top of the file before allocating fresh `serverState`, so reloading waits for cleanup of previous worker threads, breakpoints, DBVM watches, scans, and MDL handles.

Offline contract tests live in `MCP_Server/tests/` (Python `unittest`, compatible with `pytest`) and `MCP_Server/test_pointer_parse.lua`. `test_mcp.py` is the live end-to-end integration script talking to the Named Pipe.

The MCP server is normally spawned by the AI client over stdio, but can be launched directly with `python MCP_Server/mcp_cheatengine.py` for debugging (it blocks waiting for stdio JSON-RPC).

## Architecture

Three processes, two IPC layers:

```
AI client ──(MCP / JSON-RPC over stdio)──▶ mcp_cheatengine.py
                                                  │
                                                  ▼ (length-prefixed JSON-RPC)
                                         \\.\pipe\CE_MCP_Bridge_v99
                                                  │
                                                  ▼
                                          ce_mcp_bridge.lua (inside Cheat Engine)
                                                  │
                                                  ▼ (CE Lua API / DBVM)
                                            Target process memory
```

### Python side: `MCP_Server/mcp_cheatengine.py`

`CEMCPServer` wrapper (subclass of `MCPServer`) initialized with `MCP_SERVER_INSTRUCTIONS`. Python policy defaults and override parsing live in `MCP_Server/bridge_policy.py`, shared with `check_connection.py`. Every `@mcp.tool()` is wrapped into an `async def` handler that enforces centralized `CE_MCP_PROFILE` / `CE_MCP_ALLOW_*` security gates, attaches MCP `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), offloads blocking IPC via `anyio.to_thread.run_sync`, and normalizes transport/timeout/protocol exceptions into structured JSON error envelopes (`BRIDGE_UNAVAILABLE`, `TIMEOUT`, `BRIDGE_PROTOCOL_ERROR`). `CEBridgeClient.send_command` writes a 4-byte little-endian length prefix + UTF-8 JSON-RPC body over Named Pipe (chunked overlapped Win32 I/O) or TCP relay (`ce_tcp_relay.py`), caps responses at **32 MB**, maps JSON-RPC error objects to structured `error_code`s, and only retries pre-write failures or explicitly idempotent read-only commands. Built-in Cheat Engine & Windows memory knowledge lives in `MCP_Server/knowledge/` (modular JSON files under `topics/`).

**MCP protocol:** Python 3.11+ and MCP SDK 2.4+ within major version 2. Keep the input preflight in `MCP_Server/mcp_contract.py` and let the SDK own stdout framing, discovery, per-request version checks, cache metadata and legacy initialization. Keep imports and logs off stdout. Preserve `content[0].text` and `structuredContent.result`, including the original application error envelope with `isError=true`. The `CEFastMCP` alias exists for source compatibility.

Review the public catalog fixture and run the complete offline suite for SDK or schema changes. The raw subprocess suite covers all five protocol revisions. One CE instance serves a single trusted operator. Cancellation may suppress a reply while CE finishes an already dispatched operation.

### Lua side: `MCP_Server/ce_mcp_bridge.lua`

One self-contained script with its own pure-Lua JSON codec, loaded inside Cheat Engine. Key pieces:

- **Worker-thread pipe I/O** (`PipeWorker`): a dedicated thread owns the blocking `pipe.acceptConnection()` / `pipe.readBytes()` calls outside the GUI thread. Long handlers can still block the GUI. The worker decodes requests, runs handlers via `thread.synchronize` and encodes responses. Keep connection logging synchronized with the worker. **All CE Lua API calls must run on the main thread**; your `cmd_*` handler is already on it when invoked, so just don't spawn new threads that touch CE APIs directly.
- **Command dispatcher** (`commandHandlers`): a plain table mapping JSON-RPC method name → `cmd_*` function. Several methods have aliases (`read_memory`/`read_bytes`, `find_what_writes_safe` → `cmd_start_dbvm_watch`, etc.).
- **Zombie cleanup** (`cleanupZombieState`): `StartMCPBridge` always calls `StopMCPBridge` first, which tears down any hardware breakpoints, DBVM watches, and scan objects tracked in `serverState`. This is load-bearing: reloading the script while a HW breakpoint is live otherwise leaves orphaned DR slots and can freeze the target. Any new long-lived resource you add should get a cleanup entry here.
- **Universal 32/64-bit handling** (`getArchInfo`, `captureRegisters`, `captureStack`): always branch on `targetIs64Bit()` and use `readPointer()` instead of `readInteger()`/`readQword()` when you mean "pointer-sized." Hardcoding register names or pointer size will silently break on the other architecture.

### Adding a new MCP tool

Two files are the source of truth (there's no codegen), so you must edit both:

1. In `ce_mcp_bridge.lua`: write `function cmd_foo(params) ... return { success = true, ... } end` and register it in the `commandHandlers` table inside the appropriate unit sub-block (see **Conventions -> Section markers** below). Command handlers are intentionally not top-level locals because Cheat Engine can fail to compile the full bridge once a Lua chunk exceeds 200 local variables. The handler name must match the snake_case verb-first convention (`cmd_<name>`).
2. In `mcp_cheatengine.py`: add `@mcp.tool() def foo(...): return format_result(ce_client.send_command("foo", {...}))`.
3. Follow the **Conventions** section below for return shape, address encoding, and naming.
4. Reload the Lua script in CE. Restart the Python MCP server after Python changes so the client discovers the new registration.

The pipe worker owns pipe destruction. Stop wakes an idle accept with an empty connection. Disconnect clients and stop any relay before reload. A connected worker, pending native scan or failed resource release prevents a replacement worker from starting. Retry after drain or restart the isolated CE session. The main-thread timer owns deferred jobs and manual debugger expiry. Run `lua MCP_Server/test_bridge_contracts.lua` alongside the pointer-parser tests.

## Environment & safety constraints

- **Windows host + optional TCP relay.** Cheat Engine and `ce_mcp_bridge.lua` run on Windows. Native pipe mode requires Windows (`pywin32`), while `CE_MCP_TRANSPORT=tcp` + `MCP_Server/ce_tcp_relay.py` allows `mcp_cheatengine.py` to run from WSL, containers, Linux, or another host using `MCP_Server/requirements-tcp.txt`.
- **Cheat Engine prerequisite**: CE → Settings → Extra → **disable "Query memory region routines"**. With it enabled, memory scans on DBVM-protected pages trigger `CLOCK_WATCHDOG_TIMEOUT` BSODs. This is documented as a hard requirement in both `README.md` and `docs/reference/AI_Guide_MCP_Server_Implementation.md`; don't weaken the assumption without testing.
- **Pipe name** `\\.\pipe\CE_MCP_Bridge_v99` is defined in `MCP_Server/bridge_protocol.py` (shared by `mcp_cheatengine.py` and `ce_tcp_relay.py`) and `MCP_Server/ce_mcp_bridge.lua`. Keep them in sync if you ever rename it. The `_v99` suffix is the wire-protocol version and is independent of the bridge version (`12.0.0`).
- **Codex config:** use TOML, not JSON. Add `[mcp_servers.cheatengine]`, `command = "python"`, and `args = ['C:\path\to\MCP_Server\mcp_cheatengine.py']`. Use TOML single-quoted strings for Windows paths so backslashes are literal, then restart Codex and verify with the `ping` tool.
- **Debugging:** Use hardware DR0–DR3 breakpoints on authorized test processes. The existing `cmd_set_breakpoint` already uses `debug_setBreakpoint` (hardware); keep new debugging tools on that path.
- **Security profiles & env vars:** `CE_MCP_PROFILE` defaults to `analyze` (`readonly` | `analyze` | `full`), enforced on both Python and Lua sides (active Lua flags appear in `ping().security_policy`). Individual overrides: `CE_MCP_ALLOW_MEMORY_WRITE`, `CE_MCP_ALLOW_TABLE_MODIFY`, `CE_MCP_ALLOW_GUI_INPUT`, `CE_MCP_ALLOW_KERNEL`, `CE_MCP_ALLOW_SHELL`, `CE_MCP_ALLOW_LUA_EXEC`, `CE_MCP_ALLOW_INJECTION`, `CE_MCP_ALLOW_FS_WRITE`. Other env vars: `CE_MCP_TIMEOUT` (default 30s), `CE_MCP_TOOL_GROUPS` (supports `triage`, `re`, `safe`, `readonly`, or group names), `CE_MCP_TRANSPORT`, `CE_MCP_HOST`, `CE_MCP_PORT`, `CE_MCP_TCP_TOKEN`, `CE_MCP_TCP_TLS`, `CE_MCP_TCP_CA` (relay also supports `--tls-cert`, `--tls-key`, `--token-file`).

## Conventions (v12 overhaul)

### Return shape
- **Success:** `{ success: true, <fields> }`
- **Error:** `{ success: false, error: "<human msg>", error_code: "<UPPER_SNAKE>" }`
- **Error code enum:** `NO_PROCESS`, `INVALID_ADDRESS`, `INVALID_PARAMS`, `CE_API_UNAVAILABLE`, `CE_API_ERROR`, `DBVM_NOT_LOADED`, `DBK_NOT_LOADED`, `PERMISSION_DENIED`, `NOT_FOUND`, `OUT_OF_RESOURCES`, `SCAN_ERROR`, `INTERNAL_ERROR`.

### Addresses
Output: always hex string via `toHex()` (e.g. `"0x140001000"`). Input: accept string or integer (use `parseHexOrInt()` for hex/handle strings; never `tonumber(s, 16)` on `"0x..."` strings).

### Naming
Python tool name == Lua dispatcher key == `cmd_<name>` minus prefix. Snake_case, verb-first.

### Section markers for contributions
New handlers are appended with unit markers (e.g. `-- >>> BEGIN UNIT-NN <Title> <<<`) to keep parallel contributions mergeable. New dispatcher entries go inside the `commandHandlers` table in unit sub-blocks.

### Pagination
List-returning commands (scan results, memory regions, modules, threads, disassembly, references, BP hits) support `offset` / `limit` params with a standard `{ total, offset, limit, returned, <key>: [...] }` return shape.

## Documentation and implementation references

- `docs/`: Documentation hub and guides ([getting-started.md](docs/getting-started.md), [architecture.md](docs/architecture.md), [configuration.md](docs/configuration.md), [tools-and-resources.md](docs/tools-and-resources.md), [workflows.md](docs/workflows.md), [development.md](docs/development.md), [troubleshooting-and-security.md](docs/troubleshooting-and-security.md)).
- [Command reference](docs/reference/MCP_Bridge_Command_Reference.md): Exhaustive **191-tool** signature reference with result fields and selected examples. Consult this when working on a specific tool instead of grepping the Lua file.
- [Cheat Engine Lua API](docs/reference/CE_LUA_Documentation.md): Offline copy of the Cheat Engine 7.7 Lua API reference. Check runtime support for optional bindings.
- [Pointer tools design](docs/reference/Pointer_Tools_Design.md): operand parsing, one-level scans and pointer chain validation.
- [Bridge source map](docs/reference/AI_Guide_MCP_Server_Implementation.md): source map for registration, dispatch, CE bindings and contract tests.
