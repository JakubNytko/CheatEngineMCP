# Common Workflows

Practical step-by-step recipes for reverse engineering, cheat table authoring, and cross-environment TCP relay usage.

> [!TIP]
> The MCP server also exposes built-in `@mcp.prompt()` workflow templates that MCP clients can invoke directly:
> - `workflow_find_and_trace_value`
> - `workflow_pointer_walkback`
> - `workflow_author_cheat_table`

---

## 1. Find a Value & Trace What Writes to It

Use `CE_MCP_PROFILE=analyze` on both sides and `CE_MCP_TOOL_GROUPS=triage` in the client. The profile permits memory writes and table editing. Use only a disposable authorized target. Disable **Edit → Settings → Extra → Query memory region routines** before live scans. Match CE environment variables or `CE_MCP_SECURITY` overrides to Python. Restart the client after changing groups.

1. Check `ping()` for the PID, name, architecture, watch counts and policy. Resolve a detached PID with `get_process_list()` and `open_process(process_id_or_name=str(pid))`. Use `get_process_info()` for module details.
2. Run `start_scan(value="100", type="dword")`. Poll `poll_scan(scan_id=job["scan_id"])` with the returned job until completed or failed. Keep the ID with this workflow. `ping()` shows shared state. A running scan expires after 120 seconds. Use `scan_all` for one final reply. Both accept one module or inclusive `start_address` and `stop_address` bounds. Natural alignment misses packed values, so pass `alignment="1"` to search every byte. For floats pass `scan_option="between"` with `value` and `value2`.
3. After the test value changes, save the reply from `next_scan(scan_id=job["scan_id"], value="95", scan_type="exact")` as `refined`. Use `get_scan_results(scan_id=refined["scan_id"], limit=20)`. Each refinement replaces the ID. If the ID expires, start again. An unknown first scan requires refinement before enumeration. If CE rounds an unknown scan beyond its requested range, the bridge returns `CE_API_UNAVAILABLE`. Retry with page-aligned bounds inside the authorized range. For enumerable scans the bridge trims the result list to complete values within the requested bounds, including after refinement. When the async API is unavailable, the legacy synchronous path can block CE.
4. Build `entries` from the returned rows using each `address` and the numeric `type`. Compare `batch_read(entries=entries)` with `sample_addresses(entries=entries)`. A changing value alone does not establish its role.
5. For a four-byte aligned range use `trace_access_once(address=address, mode="w")`. An active DBK/DBVM backend or a free hardware slot with a running debugger is required. Prefer an already configured VEH debugger for hardware tests. Verify the access site before interpreting a reported IP, which can follow the instruction. Read watches also capture writes.
6. For manual observation, use `re` to access individual breakpoint removal. Read `get_breakpoint_hits(id=bp_id)` and remove that ID with `remove_breakpoint` in cleanup. For an existing DBVM watch use `poll_dbvm_watch` and `stop_dbvm_watch`. Manual resources expire after 60 seconds by default. Choose `timeout_ms` from 1,000 through 600,000 before starting. Expiry discards logs and polling does not extend it. CE can keep a retired address in its native list. The bridge returns `BRIDGE_BUSY` for overlaps while that entry remains. Check `list_breakpoints()` for an owned `release_error`. If cleanup cannot be verified, close the isolated CE session and restart it before reuse.

---

## 2. Pointer Chain Walk-Back (Unit 24)

Use `analyze_pointer_access` and `validate_pointer_chains` to walk from a dynamic address back to a static module base:

1. Capture a memory access hit (`poll_dbvm_watch` or `get_breakpoint_hits`) containing an instruction (e.g., `mov [rcx+14], eax`) and register snapshot.
2. Extract the base struct address and next pointer scan target:
   ```text
   analyze_pointer_access(
       instruction="mov [rcx+14], eax",
       registers={"RCX": "0x000001F2A0"},
       is_64bit=True
   )
   ```
   CE writes hex digits without a `0x` prefix in this operand. This returns `displacement` (20), `struct_base`, and `next_scan_value`.
3. Run `scan_pointers_to(target=next_scan_value)` using the returned base. The isolated scan preserves the default scan. Each page rescans memory. The row offset means target minus stored pointer. The page offset counts rows.
4. For a dynamic row, use its storage address as the next target. Stop on a module-backed storage address, use its module-relative offset for the base and order chain offsets from the base down. Exclude unreadable or changed candidates.

5. Validate candidate chains across a target process restart:
   ```text
   validate_pointer_chains(
       chains=[
           {"base": "game.exe+0x1A2B30", "offsets": [0x10, 0x20, 0x14]},
           {"base": "game.exe+0x1A2B38", "offsets": [0x08, 0x14]}
       ],
       target="0x000002B8C4"
   )
   ```
   After a restart, find the new target address and repeat with the original module-relative bases. A match verifies only the tested session.

---

## 3. One-Shot Address Triage & Instance Diffing

### Quick Triage (`inspect_address`)
Combine symbol/module lookup, page protection, RTTI class name, and typed value previews in a single IPC round-trip:

```text
inspect_address(address="0x12345678")
```

### Comparing Two Objects (`diff_instances`)
When reversing a shared function (e.g., player vs. enemy struct), highlight every aligned field that differs:

```text
diff_instances(addr_a="0x12340000", addr_b="0x12348000", size=512, stride=4)
```

Follow up with `dissect_structure(address="0x12340000", size=512)` or `get_rtti_classname(address="0x12340000")` for full field typing.

---

## 4. Authoring a Cheat Table Programmatically

Build an organized `.CT` hierarchy using the v12 table tools:

1. Create a collapsible section header:
   ```text
   create_group_header(description="Player Stats")
   ```
2. Add a multi-level pointer entry nested under the group. Replace the illustrative `parent_id` with the ID from step 1.
   ```text
   create_pointer_record(
       description="Health",
       base="game.exe+0x1A2B30",
       offsets=[0x10, 0x20, 0x14],
       var_type="float",
       parent_id=1
   )
   ```
3. Select `safe` for table operations and `safe,injection` for syntax checks. On x64, `prepare_hook(address=address)` reviews a known instruction start. A returned skeleton is a non-patching syntax fixture. Near allocation is a preference. Treat unresolved relocation and ambiguity as reasons to stop.
4. Only use reviewed scripts on a disposable process. Call `auto_assemble_check(script, enable=True)` and repeat with `enable=False`. Embedded Lua needs `CE_MCP_ALLOW_LUA_EXEC` and restricted injection directives need `CE_MCP_ALLOW_INJECTION` on both sides even during validation. Enable individual capabilities only for authorized sessions.
5. For a reviewed `create_script_record` entry, capture the original bytes, call `set_memory_record_active(id, True)`, verify behavior and always disable with `set_memory_record_active(id, False)` in cleanup. Compare the exact original bytes before saving. Discard the isolated session on mismatch.
6. `export_table_xml()` returns the full sensitive table in memory, up to 1 MiB. Both analyze and readonly permit it. Store the XML separately on the client only when authorized. `save_table(filename=...)` still needs filesystem permission in both processes.

### Optional startup loader

Before reloading, disconnect clients, stop any relay holding the shared pipe and call `StopMCPBridge()` in CE. A false result means cleanup is incomplete. Wait for draining to finish and retry. Restart the isolated CE session if the bridge reports unconfirmed scan destruction.

After reload testing, use a trusted checkout and writable CE `autorun` directory. Keep only one verified loader. If none exists, create `ce_mcp_bridge_loader.lua` with this one line, replacing the example path with your checkout location. Otherwise use manual execution. Remove only the new loader to revert.

```lua
dofile([[C:\path\to\CheatEngineMCP\MCP_Server\ce_mcp_bridge.lua]])
```

---

## 5. Using the TCP Relay (WSL, Containers, Remote Hosts)

Cheat Engine and `ce_mcp_bridge.lua` always run on Windows, but `mcp_cheatengine.py` can run on WSL, Linux, macOS, inside a container, or on another machine by connecting through `MCP_Server/ce_tcp_relay.py`.

### On Windows (Cheat Engine Host)

1. Load `MCP_Server/ce_mcp_bridge.lua` in Cheat Engine as usual.
2. Start the relay (keep `--host 127.0.0.1` for local/WSL/tunneled use):

```powershell
python C:\path\to\cheatengine-mcp-bridge\MCP_Server\ce_tcp_relay.py --host 127.0.0.1 --port 9876
```

For non-loopback binds (e.g., LAN/VM bridge), supply a shared token (preferably via `CE_MCP_TCP_TOKEN` or `--token-file` instead of `--token` so it does not appear in process listings) and enable TLS (`--tls-cert` + `--tls-key`) or tunnel over SSH/WireGuard:

```powershell
python C:\path\to\cheatengine-mcp-bridge\MCP_Server\ce_tcp_relay.py --host 0.0.0.0 --port 9876 --token-file C:\secrets\ce-token.txt --tls-cert server.crt --tls-key server.key
```

### In the MCP Client Environment (WSL / Linux / Container / Remote)

1. Install the TCP dependencies (`mcp` and `anyio`):
   ```bash
   python3 -m pip install -r MCP_Server/requirements-tcp.txt
   ```
2. For the loopback example, set only the transport, host and port. The JSON below assumes the TLS and token configuration above. Match the host to the certificate and use the same token as the relay.
   ```json
   {
     "mcpServers": {
       "cheatengine": {
         "command": "python3",
         "args": ["/path/to/cheatengine-mcp-bridge/MCP_Server/mcp_cheatengine.py"],
         "env": {
           "CE_MCP_TRANSPORT": "tcp",
           "CE_MCP_HOST": "127.0.0.1",
           "CE_MCP_PORT": "9876",
           "CE_MCP_TCP_TOKEN": "replace-with-strong-secret",
           "CE_MCP_TCP_TLS": "1",
           "CE_MCP_TCP_CA": "/path/to/ca-or-server.crt"
         }
       }
     }
   }
   ```

> [!NOTE]
> The relay serializes pipe exchanges. A request waiting more than five seconds for the lock receives `-32000` (`BRIDGE_BUSY`). Keep one trusted operator per CE instance because clients share target and scan state.
