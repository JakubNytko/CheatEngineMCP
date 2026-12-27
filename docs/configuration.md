# Configuration Reference

All runtime behavior of the Python MCP server (`MCP_Server/mcp_cheatengine.py`), the Cheat Engine Lua bridge (`MCP_Server/ce_mcp_bridge.lua`), and the TCP relay (`MCP_Server/ce_tcp_relay.py`) is controlled through environment variables, optional Lua globals, and relay CLI flags.

---

## Environment Variables

Boolean environment variables accept `1`/`true`/`yes` (enabled) and `0`/`false`/`no` (disabled), case-insensitively.

| Variable | Default | Applies To | Description |
|---|---|---|---|
| `CE_MCP_PROFILE` | `analyze` | Python + Lua | Security profile: `readonly`, `analyze`, or `full`. Unknown values fall back to `analyze`. |
| `CE_MCP_ALLOW_MEMORY_WRITE` | *from profile* (`1` in `analyze`) | Python + Lua | Override target memory writes, allocations, protection changes, AutoAssembler, debugger pause/break (`pause_process`, `debug_break_thread`), and record value/active toggles. |
| `CE_MCP_ALLOW_TABLE_MODIFY` | *from profile* (`1` in `analyze`) | Python + Lua | Override Cheat Table, structure, symbol-table, and Lua global mutations (`load_table`, `create_*_record`, `delete_memory_record`, `create_structure`, `add_element_to_structure`, `delete_structure`, `register_symbol`, `unregister_symbol`, `delete_all_registered_symbols`, `set_global_variable`). |
| `CE_MCP_ALLOW_GUI_INPUT` | *from profile* (`0` in `analyze`) | Python + Lua | Override host mouse/keyboard synthesis, window messaging, clipboard writes, and modal CE dialogs (`set_mouse_pos`, `key_down`, `key_up`, `do_key_press`, `send_window_message`, `write_clipboard`, `show_message`, `input_query`, `show_selection_list`). |
| `CE_MCP_ALLOW_KERNEL` | *from profile* (`0` in `analyze`) | Python + Lua | Override kernel/section mapping primitives (`map_memory`, `unmap_memory`, `create_section`). |
| `CE_MCP_ALLOW_SHELL` | *from profile* (`0` in `analyze`) | Python + Lua | Override host `run_command`, `shell_execute`, and `create_process`. |
| `CE_MCP_ALLOW_LUA_EXEC` | *from profile* (`0` in `analyze`) | Python + Lua | Override `evaluate_lua`, `create_thread`, `queue_to_main_thread`, and embedded `{$lua}` / `LuaCall(` inside `auto_assemble`, `auto_assemble_check`, `create_script_record` and `set_memory_record_active`. |
| `CE_MCP_ALLOW_INJECTION` | *from profile* (`0` in `analyze`) | Python + Lua | Override `inject_dll`, `inject_dotnet_dll`, `execute_code*`, `execute_method`, `compile_c_code`, `compile_cs_code`, and injection AutoAssembler directives (`{$c}`, `{$ccode}`, `loadlibrary(`, `createthread(`, `createthreadandwait(`, `loadbinary(`). |
| `CE_MCP_ALLOW_FS_WRITE` | *from profile* (`0` in `analyze`) | Python + Lua | Override `delete_file`, `write_region_to_file`, and `save_table`. |
| `CE_MCP_TOOL_GROUPS` | *all* (191 tools) | Python | Comma-separated list of presets (`triage`, `re`, `safe`, `readonly`) and/or group names to filter registered MCP tools and reduce LLM context tokens. |
| `CE_MCP_TOOL_RATE` | `16` | Python + Lua | Sustained calls per second, integer from 1 through 10000. |
| `CE_MCP_TOOL_BURST` | `32` | Python + Lua | Maximum accumulated calls and initial allowance, integer from 1 through 10000. |
| `CE_MCP_LOG_LEVEL` | `INFO` | Python | Server logging level on stderr, for example `DEBUG` or `WARNING`. |
| `CE_MCP_TLS_CERT` | *unset* | Relay | Default PEM certificate path for `--tls-cert`. |
| `CE_MCP_TLS_KEY` | *unset* | Relay | Default PEM key path for `--tls-key`. |
| `CE_MCP_TIMEOUT` | `30` | Python | Per-command round-trip timeout in seconds (float). Values `<= 0` disable the timeout. |
| `CE_MCP_TRANSPORT` | `pipe` | Python | Bridge transport: `pipe` (aliases: `named_pipe`, `named-pipe`, `np`) or `tcp` (alias: `socket`). |
| `CE_MCP_HOST` | `127.0.0.1` | Python | TCP relay host when `CE_MCP_TRANSPORT=tcp`. |
| `CE_MCP_PORT` | `9876` | Python | TCP relay port (`1..65535`) when `CE_MCP_TRANSPORT=tcp`. |
| `CE_MCP_TCP_TOKEN` | *unset* | Python + Relay | Shared authentication token sent during the TCP relay handshake. |
| `CE_MCP_TCP_TLS` | `0` | Python | Enable TLS when connecting to `ce_tcp_relay.py` over TCP (`1`/`true`/`yes`). |
| `CE_MCP_TCP_CA` | *unset* | Python | Optional path to a CA bundle or self-signed server certificate PEM file for verifying the TCP relay TLS certificate. |

---

## Tool rate limits

Each MCP server shares one allowance across its tools, including local knowledge queries. Cheat Engine independently applies a second allowance to bridge commands across clients and reconnects. Set the environment in both processes before launch to tune both limits. Each allowance refills continuously up to its burst. Excess calls return `RATE_LIMITED` immediately. Wait at least one refill interval (1 / rate seconds) before retrying and back off if other calls are active. Discovery, resources, prompts and cancellation do not spend this allowance.

## Security Profiles

Security policies are enforced on **both** the Python MCP server and the Cheat Engine Lua bridge. To enable a gated capability, it must be permitted on **both** sides. Call `ping()` to inspect the active Lua-side flags in `security_policy`.

| Profile | `allow_memory_write` | `allow_table_modify` | `allow_gui_input` | `allow_kernel` | `allow_shell` | `allow_lua_exec` | `allow_injection` | `allow_fs_write` | Intended Use |
|---|---|---|---|---|---|---|---|---|---|
| `readonly` | `false` | `false` | `false` | `false` | `false` | `false` | `false` | `false` | Disables the eight gated capabilities by default. Ungated tools can still change the attachment, scans or debugger state. |
| `analyze` *(default)* | `true` | `true` | `false` | `false` | `false` | `false` | `false` | `false` | Reverse engineering, patching, table/structure editing, and pure-ASM AutoAssembler; host-escaping, GUI input, and kernel mapping remain blocked. |
| `full` | `true` | `true` | `true` | `true` | `true` | `true` | `true` | `true` | Enables all capabilities. Use only with fully trusted clients and prompts. |

### Capability Gate Mapping (63 Gated Tools + Embedded AA Directive Checks)

| Capability Flag | Environment Variable | Gated Tools |
|---|---|---|
| `allow_memory_write` | `CE_MCP_ALLOW_MEMORY_WRITE` | `allocate_kernel_memory`, `allocate_memory`, `allocate_shared_memory`, `auto_assemble`, `copy_memory`, `dbk_writes_ignore_write_protection`, `debug_break_thread`, `debug_set_context`, `free_memory`, `full_access`, `map_view_of_section`, `pause_process`, `read_region_from_file`, `set_memory_protection`, `set_memory_record_active`, `set_memory_record_value`, `write_integer`, `write_memory`, `write_process_memory_cr3`, `write_string` (20 tools) |
| `allow_table_modify` | `CE_MCP_ALLOW_TABLE_MODIFY` | `add_element_to_structure`, `create_group_header`, `create_memory_record`, `create_pointer_record`, `create_script_record`, `create_structure`, `delete_all_registered_symbols`, `delete_memory_record`, `delete_structure`, `load_table`, `register_symbol`, `set_global_variable`, `unregister_symbol` (13 tools) |
| `allow_gui_input` | `CE_MCP_ALLOW_GUI_INPUT` | `do_key_press`, `input_query`, `key_down`, `key_up`, `send_window_message`, `set_mouse_pos`, `show_message`, `show_selection_list`, `write_clipboard` (9 tools) |
| `allow_kernel` | `CE_MCP_ALLOW_KERNEL` | `create_section`, `map_memory`, `unmap_memory` (3 tools) |
| `allow_shell` | `CE_MCP_ALLOW_SHELL` | `create_process`, `run_command`, `shell_execute` (3 tools) |
| `allow_lua_exec` | `CE_MCP_ALLOW_LUA_EXEC` | `create_thread`, `evaluate_lua`, `queue_to_main_thread` (3 tools), plus `{$lua}` / `LuaCall(` blocks inside `auto_assemble`, `auto_assemble_check`, `create_script_record` and `set_memory_record_active` |
| `allow_injection` | `CE_MCP_ALLOW_INJECTION` | `compile_c_code`, `compile_cs_code`, `execute_code`, `execute_code_ex`, `execute_code_local`, `execute_code_local_ex`, `execute_method`, `inject_dll`, `inject_dotnet_dll` (9 tools), plus `{$c}`, `{$ccode}`, `loadlibrary(`, `createthread(`, `createthreadandwait(`, `loadbinary(` inside `auto_assemble`, `auto_assemble_check`, `create_script_record` and `set_memory_record_active` |
| `allow_fs_write` | `CE_MCP_ALLOW_FS_WRITE` | `delete_file`, `save_table`, `write_region_to_file` (3 tools) |

### Configuring Security on the Cheat Engine Lua Side

Cheat Engine inherits environment variables from its parent process, or you can override flags in Lua **before** loading `ce_mcp_bridge.lua` by defining the global `CE_MCP_SECURITY` table:

```lua
CE_MCP_SECURITY = {
    profile = "analyze",
    allow_fs_write = true,     -- Allow save_table / write_region_to_file
    allow_lua_exec = false,
}
dofile([[C:\path\to\cheatengine-mcp-bridge\MCP_Server\ce_mcp_bridge.lua]])
```

Supported keys in `CE_MCP_SECURITY`: `profile`, `allow_memory_write`, `allow_table_modify`, `allow_gui_input`, `allow_kernel`, `allow_shell`, `allow_lua_exec`, `allow_injection`, `allow_fs_write`. Keys set in `CE_MCP_SECURITY` take precedence over environment variables.

---

## Tool Group Filtering (`CE_MCP_TOOL_GROUPS`)

For daily work set `CE_MCP_TOOL_GROUPS=triage` and restart the client. The `readonly` group includes `export_table_xml`. Both the `readonly` and `analyze` profiles permit reading the full, potentially sensitive table. Tool groups control visibility. They leave the security policy unchanged. For example, `safe` includes memory writes, and the `readonly` tool preset differs from the `readonly` security profile. Set `CE_MCP_TOOL_GROUPS` to register only the subsets you need.

- `ping`, `search_knowledge`, and `get_knowledge_topic` are **always kept** whenever any valid group/preset matches.
- Passing `all` or leaving `CE_MCP_TOOL_GROUPS` unset registers all **191** tools.
- Unknown group names are logged to `stderr` and ignored; if no valid groups match, all tools remain registered.

### Built-In Presets

| Preset | Included Groups / Scope | Active Tool Count |
|---|---|---|
| `triage` | Compact RE starter set (process, read/write, scan, disasm, inspect/diff, HW BP, DBVM watch, pointer walk-back, knowledge) | **38** |
| `re` | `core`, `scan`, `analysis`, `debug`, `dbvm`, `knowledge` | **109** |
| `safe` | `core`, `scan`, `analysis`, `debug`, `dbvm`, `table`, `knowledge` | **122** |
| `readonly` | Read-only tools including `ping` and `knowledge`. Excludes `get_breakpoint_hits` and `poll_dbvm_watch`, which can clear events. | **92** |

### Individual Groups

| Group | Tool Count | Focus Area |
|---|---|---|
| `core` | 25 | Process info/attach, modules, threads, symbols, RTTI, memory read/write, pointers, memory regions |
| `scan` | 18 | Value scanning, AOB scanning, string search, persistent scans, async jobs and pointer walk-back |
| `analysis` | 28 | Disassembly, function analysis, cross-references, structure dissection/CRUD, signatures, symbol management |
| `debug` | 22 | Hardware breakpoints, debugger control, pause/unpause, thread contexts, LBR |
| `dbvm` | 14 | Ring -1 DBVM watches, physical addresses, CR0/CR3/CR4, CR3 memory R/W, kernel mapping |
| `injection` | 25 | Auto Assembler, C/C# compilation, DLL/.NET injection, remote/local execution, memory alloc/protect, `create_process` |
| `table` | 13 | Load/save `.CT` tables, address list, memory/pointer/script/group records, active toggles |
| `scripting` | 7 | `evaluate_lua`, Lua threads, global variables, main-thread synchronization |
| `gui` | 23 | Pointer rescan, window discovery/messages, dialogs, pixel/mouse/keyboard automation, audio/taskbar feedback |
| `fs` | 12 | File queries/deletion, clipboard R/W, memory-region file dump/load, MD5 hashing |
| `shell` | 2 | `run_command`, `shell_execute` |
| `knowledge` | 2 | `search_knowledge`, `get_knowledge_topic` |

Example combining presets and groups:

```bash
export CE_MCP_TOOL_GROUPS=re,table
```

---

## TCP Relay CLI Flags (`MCP_Server/ce_tcp_relay.py`)

List options on Windows with the following command. See [relay setup](workflows.md#5-using-the-tcp-relay-wsl-containers-remote-hosts) to start the relay.

```powershell
python MCP_Server/ce_tcp_relay.py --help
```

| Flag | Default | Description |
|---|---|---|
| `--host` | `127.0.0.1` | TCP bind address (IPv4 or IPv6, e.g. `127.0.0.1`, `::1`, `0.0.0.0`). |
| `--port` | `9876` | TCP bind port (`1..65535`). |
| `--pipe` | `\\.\pipe\CE_MCP_Bridge_v99` | Target Windows named pipe path. |
| `--token` | `$env:CE_MCP_TCP_TOKEN` (empty) | An explicit blank `--token` is rejected before binding. When configured, clients must send a matching token. The relay uses `--token` first, then `--token-file`, then the environment. Prefer `CE_MCP_TCP_TOKEN` or `--token-file` to avoid exposing secrets in process listings. |
| `--token-file` | *unset* | UTF-8 token file with optional BOM. The relay trims whitespace and rejects an empty, unreadable or invalid file before binding. |
| `--tls-cert` | `CE_MCP_TLS_CERT` | Path to a PEM certificate file to enable TLS on the TCP listener (must be paired with `--tls-key`). |
| `--tls-key` | `CE_MCP_TLS_KEY` | Path to the PEM private key file matching `--tls-cert`. |
| `--pipe-timeout` | `60` | Finite, nonnegative seconds allowed for a pipe exchange. Use `0` to disable this deadline. |
| `--idle-timeout` | `120` | Finite, nonnegative seconds before disconnecting an idle TCP client (`0` disables idle timeout). |
| `--allow-unauthenticated` | `false` | Explicitly allow binding to a non-loopback address without `--token` / `--token-file` (**unsafe**). |
