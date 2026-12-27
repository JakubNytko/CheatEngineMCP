# Troubleshooting, Limitations & Security Considerations

---

## Critical Safety Rules

### 1. Mandatory BSOD Prevention Setting
> [!CAUTION]
> **Disable:** Cheat Engine -> **Edit -> Settings -> Extra -> "Query memory region routines"**
>
> Leaving this option enabled can cause `CLOCK_WATCHDOG_TIMEOUT` BSODs when scanning protected pages under DBVM or kernel anti-cheat drivers.

### 2. Debugging on a disposable target
- Check the attached process and any existing breakpoints before starting.
- Prefer **Hardware Breakpoints** (`set_breakpoint`, `set_data_breakpoint` using CPU debug registers DR0–DR3) over software (`0xCC`) breakpoints.
- CPU debug registers are limited to **4 hardware breakpoint slots**; remove your own breakpoints by ID when finished. `clear_all_breakpoints()` clears shared state.

---

## Security Model

### Dual-Sided Policy Enforcement
Security gates are enforced independently on **both** `MCP_Server/mcp_cheatengine.py` and `MCP_Server/ce_mcp_bridge.lua`:
- Default profile is `CE_MCP_PROFILE=analyze`: target memory writes (`allow_memory_write`), table/structure/symbol edits (`allow_table_modify`), and pure-ASM AutoAssembler are allowed, while host shell (`allow_shell`), Lua execution (`allow_lua_exec`), code injection/compilation & injection AA directives (`allow_injection`: `{$c}`, `{$ccode}`, `loadlibrary(`, `createthread(`, `createthreadandwait(`, `loadbinary(`), host GUI/input synthesis (`allow_gui_input`), kernel/section mapping (`allow_kernel`), and filesystem writes (`allow_fs_write`) are **blocked** (`PERMISSION_DENIED`).
- Under `CE_MCP_PROFILE=readonly`, all 8 capability flags default to `false` (including `allow_memory_write`, `allow_table_modify`, `allow_gui_input`, `allow_kernel`). Note that read-only host clipboard and filesystem metadata tools (`read_clipboard`, `file_exists`, `get_file_list`, `get_directory_list`, `get_file_version`, `md5_file`) remain ungated; use `CE_MCP_TOOL_GROUPS=re` or `CE_MCP_TOOL_GROUPS=triage` to hide the `fs` and `gui` tool groups when not needed.
- `load_table` inspects `.CT` XML before calling `loadTable()` whenever `allow_lua_exec` or `allow_injection` is disabled: tables containing non-empty `<LuaScript>` blocks, unclosed `<LuaScript` tags, embedded `{$lua}`/`{$c}`/`{$ccode}`/`LoadLibrary`/`CreateThread`/`LoadBinary` directives inside `<AssemblerScript>`, or `.cetrainer` files are blocked with `PERMISSION_DENIED`.
- To enable any blocked capability, you must opt in on **both** the MCP server environment and Cheat Engine (via environment variables or the Lua global `CE_MCP_SECURITY` table before loading `ce_mcp_bridge.lua`).
- Inspect active Lua-side flags at any time via `ping().security_policy`, or run `python check-connection.py` to compare Python-side and Lua-side policies automatically.

### Restricted Lua Sandbox (`makeRestrictedLuaEnv`)
When `allow_lua_exec = true` and `allow_shell = false`, `ce_mcp_bridge.lua` executes `evaluate_lua` inside a strict **allowlist** Lua environment (`makeRestrictedLuaEnv`) with no `_G` fallback and local-only `__newindex`:
- Exposes only safe Lua stdlib primitives (`assert`, `error`, `ipairs`, `next`, `pairs`, `pcall`, `select`, `tonumber`, `tostring`, `type`, `xpcall`, `math`, `string`, `table`, `utf8`, `bit32`, and safe `os` time functions `clock`/`date`/`difftime`/`time`) plus safe read-only Cheat Engine helpers (`readBytes`, `readInteger`, `readQword`, `readFloat`, `readDouble`, `readString`, `readPointer`, `getAddress`, `getAddressSafe`, `getNameFromAddress`, `targetIs64Bit`, `getOpenedProcessID`, `toHex`).
- Blocks `_G`, `io`, `package`/`require`, `debug`, `load`/`dofile`/`loadfile`, host shell/file APIs, `autoAssemble*`, `getAddressList`, and VCL streams.

> [!WARNING]
> Treat `makeRestrictedLuaEnv` as defense-in-depth, not a hardened security boundary. Only enable `CE_MCP_ALLOW_LUA_EXEC=1` or `CE_MCP_PROFILE=full` with trusted clients and prompts.

### TCP Relay Network Security
- `MCP_Server/ce_tcp_relay.py` supports optional **TLS** (`--tls-cert` / `--tls-key` on the relay; `CE_MCP_TCP_TLS=1` and optional `CE_MCP_TCP_CA` on the client) as well as `--token-file` (preferred over `--token` to avoid exposing secrets in process listings) and failed-auth rate limiting.
- The relay refuses a non-loopback bind without a token unless `--allow-unauthenticated` is explicitly passed. This override is unsafe. Loopback still permits a client without a token if authentication is left unconfigured. A blank `--token` or empty `--token-file` stops startup.
- When using TLS, set `CE_MCP_HOST` to a name or address listed on the server certificate. Use `CE_MCP_TCP_CA` for a private CA. A token alone leaves traffic in plaintext.
- Keep the relay bound to loopback (`127.0.0.1` / `::1`) and use TLS or an SSH/WireGuard tunnel whenever crossing untrusted networks.

---

## Known Limitations

- **Pipe shutdown pending** means a worker still owns the pipe. Close direct MCP clients and stop the relay, which keeps its pipe open even after the last TCP client disconnects. Retry `StopMCPBridge()` once the worker exits. The bridge wakes an idle listener with an empty connection and waits briefly for the worker to release the pipe. A `false` return blocks replacement until cleanup succeeds.
- **Relay contention:** Requests share one pipe. A request that waits five seconds for the relay lock receives `-32000` (`BRIDGE_BUSY`). Check for a long-running operation before retrying.
- **32 MiB wire frame cap:** Individual request or response frames larger than 32 MiB (`MAX_FRAME_SIZE_BYTES`) fail with `BRIDGE_PROTOCOL_ERROR`. Use pagination (`offset`/`limit`) or smaller `read_memory` sizes (for reads > 4096 bytes, `include_bytes` defaults to `false` to avoid serialization stalls).
- **Shared CE state.** Use a single trusted operator per CE instance. Avoid interleaving workflows that change the target or scans. A timeout or cancelled request can leave a command running. Check state before retrying.
- **Configuration.** Tool-group filtering controls visibility. An entirely unknown group selection exposes all registrations. An invalid profile falls back to `analyze`, which allows memory writes and table changes. Review both policies in the live diagnostic and restrict access to trusted clients.

- **`pointer_rescan` GUI limitation:** Cheat Engine's `pointer_rescan` opens CE's GUI window rather than returning programmatic results. Use the Unit 24 pointer walk-back tools (`analyze_pointer_access` + `validate_pointer_chains`) instead.
- **Standalone Lua tests:** CI uses Lua 5.3 and loads only Unit 24. Running the full bridge requires Cheat Engine APIs.
- **Windows-only Cheat Engine host:** Cheat Engine and `ce_mcp_bridge.lua` require Windows. Native pipe transport also requires Windows (`pywin32`); non-Windows MCP clients must use `CE_MCP_TRANSPORT=tcp`.

---

## Troubleshooting

### Cheat Engine says `"too many local variables"`
Load the script from disk using `Table -> Show Cheat Table Lua Script` (`Ctrl + Alt + L`) and `dofile([[...\MCP_Server\ce_mcp_bridge.lua]])` -> **Execute script** instead of pasting the entire file into a Cheat Table script.

### MCP client cannot connect (`BRIDGE_UNAVAILABLE`)
Check these in order:
1. Cheat Engine is running and its Lua Engine printed `[MCP v12.0.0] MCP Server Listening on: CE_MCP_Bridge_v99`.
2. You restarted your MCP client after editing its config file.
3. The configured path to `MCP_Server/mcp_cheatengine.py` exists (and uses single quotes in Codex's TOML config so Windows backslashes are literal).
4. Dependencies are installed (`pip install -r MCP_Server/requirements.txt`, or `requirements-tcp.txt` for TCP mode).
5. Run `python check-connection.py --offline` (tests MCP server startup) and `python check-connection.py` (tests live CE pipe `ping`).

### `"invalid trailing data at the end of stream"` on Windows
Verify the configured Python environment has `mcp>=2.4,<3`. SDK 2.4 handles LF framing on Windows. Send diagnostics to stderr and check `test_stdio_protocol.py` for framing failures.

### Tool returns `PERMISSION_DENIED`
The tool is blocked by `CE_MCP_PROFILE` or a `CE_MCP_ALLOW_*` flag. Check `ping().security_policy` to verify Cheat Engine's active flags, and ensure the required flag (e.g., `CE_MCP_ALLOW_FS_WRITE=1`) is enabled in **both** the MCP server config and Cheat Engine.

### Tool returns `TIMEOUT`
The command exceeded `CE_MCP_TIMEOUT` (default `30` seconds). Timed-out commands are **never** auto-retried because Cheat Engine may still be executing them. Increase `CE_MCP_TIMEOUT` (e.g., `60` or `0` to disable) or narrow the scan/disassembly scope.

### Broken `.venv` environment
Back up the environment first. The repair script runs `venv --clear` on the repository’s `.venv` and reinstalls the Windows requirements. Run it from the repository root.

```powershell
powershell -ExecutionPolicy Bypass -File .\repair-environment.ps1
```
