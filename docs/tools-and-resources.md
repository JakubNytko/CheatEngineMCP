# Tools & Resources Reference

Cheat Engine MCP Bridge (`v12.0.0`) exposes **191 MCP tools** (**189** Cheat Engine Lua-backed tools + **2** local Python knowledge tools) and a **built-in MCP Knowledge Resource Registry** with **10** reference topics.

For tool signatures, result fields and selected JSON examples, see [the command reference](reference/MCP_Bridge_Command_Reference.md).

---

## MCP Tool Annotations

Every registered tool carries MCP `ToolAnnotations` automatically computed in `MCP_Server/mcp_cheatengine.py`:

- **Read-only tools (`readOnlyHint=true`):** **92** tools (88 retryable reads and four queries without post-write retry).
- **Idempotent tools (`idempotentHint=true`):** **88** tools (safe to retry once on a transport drop even after request write).
- **Destructive tools (`destructiveHint=true`):** **64** tools (scan replacement, event clearing, memory writes, allocations, injection, Lua/shell execution, deletions, GUI/input synthesis).
- **Open-world tools (`openWorldHint=true`):** **4** tools (`run_command`, `shell_execute`, `create_process`, `enable_windows_symbols`).

---

## Complete Tool Catalog (191 Tools)

Tools are grouped by their `CE_MCP_TOOL_GROUPS` category. See the [capability mapping](configuration.md#security-profiles) for conditional checks, including validation of embedded directives by `auto_assemble_check`. Tools with a direct gate are annotated with their required capability flag (`[mem]`, `[table]`, `[gui]`, `[kern]`, `[shell]`, `[lua]`, `[inj]`, `[fs]`).

### `core` (25 tools)
Process attachment, module/thread/symbol/RTTI inspection, memory read/write, pointer chains, and memory regions.

- **Connectivity & Process:** `ping`, `open_process`, `get_process_list`, `get_process_info`, `get_processid_from_name`, `get_foreground_process`, `get_opened_process_id`, `get_opened_process_handle`
- **Modules, Threads & Symbols:** `enum_modules`, `get_thread_list`, `get_symbol_address`, `get_address_info`, `get_rtti_classname`
- **Memory Read & Pointers:** `read_memory`, `read_integer`, `read_string`, `read_pointer`, `read_pointer_chain`, `batch_read`, `sample_addresses`
- **Memory Write:** `write_memory` `[mem]`, `write_integer` `[mem]`, `write_string` `[mem]`
- **Memory Map:** `get_memory_regions`, `enum_memory_regions_full`

### `scan` (18 tools)
Value scanning, AOB/string scanning, persistent multi-step scans, and pointer walk-back.

- **Standard Scans:** `start_scan`, `poll_scan`, `scan_all`, `next_scan`, `get_scan_results`
- **Pattern & String Scans:** `aob_scan`, `aob_scan_unique`, `aob_scan_module`, `aob_scan_module_unique`, `search_string`
- **Persistent Scans:** `create_persistent_scan`, `persistent_scan_first_scan`, `persistent_scan_next_scan`, `persistent_scan_get_results`, `persistent_scan_destroy`
- **Pointer Analysis:** `scan_pointers_to`, `analyze_pointer_access`, `validate_pointer_chains`

### `analysis` (28 tools)
Disassembly, function/cross-reference analysis, address triage, instance diffing, signatures, structures, and symbols.

- **Disassembly & Xrefs:** `prepare_hook`, `disassemble`, `get_instruction_info`, `find_function_boundaries`, `analyze_function`, `find_references`, `find_call_references`
- **High-Level Triage & Integrity:** `inspect_address`, `diff_instances`, `dissect_structure`, `checksum_memory`, `generate_signature`
- **CE Structures:** `create_structure` `[table]`, `get_structure_by_name`, `add_element_to_structure` `[table]`, `get_structure_elements`, `export_structure_to_xml`, `delete_structure` `[table]`
- **Symbol Handler:** `register_symbol` `[table]`, `unregister_symbol` `[table]`, `enum_registered_symbols`, `delete_all_registered_symbols` `[table]`, `enable_windows_symbols`, `enable_kernel_symbols`, `get_symbol_info`, `get_module_size`, `load_new_symbols`, `reinitialize_symbol_handler`

### `debug` (22 tools)
Hardware breakpoints (DR0–DR3), debugger lifecycle, execution control, thread contexts, and Last Branch Recording.

- **Hardware Breakpoints:** `trace_access_once`, `set_breakpoint`, `set_data_breakpoint`, `remove_breakpoint`, `list_breakpoints`, `clear_all_breakpoints`, `get_breakpoint_hits`
- **Debugger Lifecycle:** `debug_process`, `debug_is_debugging`, `debug_get_current_debugger_interface`, `debug_break_thread` `[mem]`, `debug_continue`, `debug_detach`, `pause_process` `[mem]`, `unpause_process`
- **Thread Context & Per-Thread BPs:** `debug_get_context`, `debug_set_context` `[mem]`, `debug_get_xmm_pointer`, `debug_set_last_branch_recording`, `debug_get_last_branch_record`, `debug_set_breakpoint_for_thread`, `debug_remove_breakpoint_for_thread`

### `dbvm` (14 tools)
DBVM watches and DBK kernel-mode memory/register inspection.

- **DBVM Watches:** `start_dbvm_watch`, `poll_dbvm_watch`, `stop_dbvm_watch`
- **Physical & Kernel Memory:** `get_physical_address`, `get_physical_address_cr3`, `dbk_get_cr0`, `dbk_get_cr3`, `dbk_get_cr4`, `read_process_memory_cr3`, `write_process_memory_cr3` `[mem]`, `map_memory` `[kern]`, `unmap_memory` `[kern]`, `dbk_writes_ignore_write_protection` `[mem]`, `allocate_kernel_memory` `[mem]`

### `injection` (25 tools)
Auto Assembler, instruction assembly, C/C# compilation, DLL/.NET injection, code execution, memory allocation, and process launch.

- **Assembly & Codegen:** `auto_assemble` `[mem]` (`[lua]` if `{$lua}`/`LuaCall(` present), `assemble_instruction`, `auto_assemble_check`, `generate_api_hook_script`, `generate_code_injection_script`
- **Compilation & Injection:** `compile_c_code` `[inj]`, `compile_cs_code` `[inj]`, `inject_dll` `[inj]`, `inject_dotnet_dll` `[inj]`, `execute_code` `[inj]`, `execute_code_ex` `[inj]`, `execute_method` `[inj]`, `execute_code_local` `[inj]`, `execute_code_local_ex` `[inj]`
- **Memory Allocation & Sections:** `allocate_memory` `[mem]`, `free_memory` `[mem]`, `allocate_shared_memory` `[mem]`, `get_memory_protection`, `set_memory_protection` `[mem]`, `full_access` `[mem]`, `copy_memory` `[mem]`, `compare_memory`, `create_section` `[kern]`, `map_view_of_section` `[mem]`
- **Process Creation:** `create_process` `[shell]`

### `table` (13 tools)
Cheat Table (`.CT`) management, pointer/script/group authoring, and active toggles.

- `export_table_xml`, `load_table` `[table]`, `save_table` `[fs]`, `get_address_list`, `get_memory_record`, `create_memory_record` `[table]`, `create_pointer_record` `[table]`, `create_script_record` `[table]` (`[lua]`/`[inj]` if embedded directives present), `create_group_header` `[table]`, `delete_memory_record` `[table]`, `get_memory_record_value`, `set_memory_record_value` `[mem]`, `set_memory_record_active` `[mem]` (`[lua]`/`[inj]` if embedded directives present)

### `scripting` (7 tools)
Lua evaluation, Lua threads, CE global variables, and main-thread synchronization.

- `evaluate_lua` `[lua]`, `create_thread` `[lua]`, `queue_to_main_thread` `[lua]`, `get_global_variable`, `set_global_variable` `[table]`, `check_synchronize`, `in_main_thread`

### `gui` (23 tools)
Window inspection/messaging, CE dialogs, pixel/mouse/keyboard automation, and multimedia/taskbar feedback.

- **Windows & Dialogs:** `pointer_rescan` (can block CE), `find_window`, `get_window_caption`, `get_window_class_name`, `get_window_process_id`, `send_window_message` `[gui]`, `show_message` `[gui]`, `input_query` `[gui]`, `show_selection_list` `[gui]`
- **Input & Screen:** `get_pixel`, `get_mouse_pos`, `set_mouse_pos` `[gui]`, `is_key_pressed`, `key_down` `[gui]`, `key_up` `[gui]`, `do_key_press` `[gui]`, `get_screen_info`
- **Output & Progress:** `output_debug_string`, `speak_text`, `play_sound`, `beep`, `set_progress_state`, `set_progress_value`

### `fs` (12 tools)
Host filesystem queries/deletion, clipboard access, memory-region file dump/load, and MD5 hashing.

- `file_exists`, `delete_file` `[fs]`, `get_file_list`, `get_directory_list`, `get_temp_folder`, `get_file_version`, `read_clipboard`, `write_clipboard` `[gui]`, `write_region_to_file` `[fs]`, `read_region_from_file` `[mem]`, `md5_memory`, `md5_file`

### `shell` (2 tools)
Host command execution (disabled by default under `readonly` and `analyze`).

- `run_command` `[shell]`, `shell_execute` `[shell]`

### `knowledge` (2 local Python tools; no CE pipe required)
Offline-capable search and retrieval over the built-in Cheat Engine & Windows reference topics.

- `search_knowledge` (`query`, `category?`, `tool_name?`, `limit?`)
- `get_knowledge_topic` (`topic_id`, `section_id?`)

---

## Built-In MCP Workflow Prompts (`@mcp.prompt()`)

The server exposes three prompt templates. The first argument is required and the second is optional.

| Prompt Name | Purpose |
|---|---|
| `workflow_find_and_trace_value(target_description, value_type)` | Guides initial/next value scanning, narrowing candidates, DBVM/hardware breakpoint tracing, and signature generation. |
| `workflow_pointer_walkback(target_address, max_depth)` | Guides Unit 24 pointer walk-back (`analyze_pointer_access` -> pointer scan -> `get_address_info` -> `validate_pointer_chains`). |
| `workflow_author_cheat_table(feature_name, target_process)` | Guides building a structured `.CT` hierarchy (`create_group_header`, `create_pointer_record`, `create_script_record`, `set_memory_record_active`, `save_table`). |

---

## Lua-Side Command Aliases (9 Entries)

`MCP_Server/ce_mcp_bridge.lua` registers **198** entries in `commandHandlers`: the **189** Lua-backed MCP tools above plus **7** compatibility aliases and **2** private methods that require a scan ID. An older Lua script rejects these methods, so reload the updated bridge before using modern scans.

| Wire Alias | Dispatches To | Equivalent MCP Tool |
|---|---|---|
| `next_scan_by_id` | `cmd_next_scan` | `next_scan` |
| `get_scan_results_by_id` | `cmd_get_scan_results` | `get_scan_results` |
| `read_bytes` | `cmd_read_memory` | `read_memory` |
| `pattern_scan` | `cmd_aob_scan` | `aob_scan` |
| `set_write_breakpoint` | `cmd_set_data_breakpoint` | `set_data_breakpoint` |
| `set_execution_breakpoint` | `cmd_set_breakpoint` | `set_breakpoint` |
| `find_what_writes_safe` | `cmd_start_dbvm_watch` | `start_dbvm_watch` |
| `find_what_accesses_safe` | `cmd_start_dbvm_watch` | `start_dbvm_watch` |
| `get_watch_results` | `cmd_stop_dbvm_watch` | `stop_dbvm_watch` |

---

## Built-In MCP Knowledge Resources

The server exposes structured Cheat Engine and Windows memory documentation without requiring a live Cheat Engine connection.

### Resource URIs & Templates

| URI / Template | MIME Type | Description |
|---|---|---|
| `ce://knowledge/index` | `application/json` | Catalog of all categories, topics, and resource templates. |
| `ce://knowledge/topic/{topic_id}` | `text/markdown` | Full topic rendered as Markdown with source attribution, workflows, pitfalls, and related MCP tools. |
| `ce://knowledge/category/{category}` | `application/json` | Topics filtered by category (`cheat-engine`, `windows-memory`, `windows-debugging`). |
| `ce://knowledge/tool/{tool_name}` | `application/json` | Contextual knowledge topics relevant to a given MCP tool name (direct lookup + token fallback). |

All 10 topics are also registered as concrete `ce://knowledge/topic/<id>` static resources so MCP clients discover them directly via `resources/list`.

### Built-In Topics (`MCP_Server/knowledge/topics/`)

| Topic ID | Category | Source File |
|---|---|---|
| `ce-auto-assembler` | `cheat-engine` | `ce_auto_assembler.json` |
| `ce-break-and-trace` | `cheat-engine` | `ce_break_and_trace.json` |
| `ce-dissect-structures` | `cheat-engine` | `ce_dissect_structures.json` |
| `ce-lua-scripting` | `cheat-engine` | `ce_lua_scripting.json` |
| `ce-memory-scanning` | `cheat-engine` | `ce_memory_scanning.json` |
| `ce-pointer-scanning` | `cheat-engine` | `ce_pointer_scanning.json` |
| `ce-tutorial-x64` | `cheat-engine` | `ce_tutorial_x64.json` |
| `win-debugging-process-functions` | `windows-debugging` | `win_debugging_process_functions.json` |
| `win-virtual-address-spaces` | `windows-memory` | `win_virtual_address_spaces.json` |
| `win-working-with-pages` | `windows-memory` | `win_working_with_pages.json` |

---

## Conventions: Return Shapes, Pagination & Error Codes

### Standard Response Envelopes

For bridge results, `content[0].text` and `structuredContent.result` carry the same JSON string. Read `isError` first. A bridge failure sets it to `true` and preserves fields such as `error_code` and any recovery details. The Lua dispatcher normalizes failures with a nonempty `error` and uppercase `error_code`. Read `hint` for recovery on detached targets or missing debugger prerequisites. Invalid arguments for a known tool return `INVALID_PARAMS` in the same envelope. Omit `arguments` or pass an object. Explicit null and arrays produce a protocol error. Internal exceptions use sanitized messages.

An unknown tool or malformed call produces a JSON-RPC error. Missing knowledge topics and categories return `-32602` on all supported revisions, following SDK 2.4 behavior. Legacy clients expecting `-32002` should accept both codes. An unexpected registry failure returns `-32603`. Tool-to-knowledge lookup falls back to a keyword search and can succeed with zero matches.

- **Success:** `{"success": true, ...}`
- **Error:** `{"success": false, "error": "<human-readable message>", "error_code": "<UPPER_SNAKE>"}` (plus `"rpc_code": <int>` when translated from a JSON-RPC error object)

### Pagination Convention

List-returning tools (`enum_modules`, `get_thread_list`, `enum_memory_regions_full`, `get_scan_results`, `persistent_scan_get_results`, `find_references`, `find_call_references`, etc.) accept `offset` (default `0`) and `limit` (usually `100`, `50` for `find_references`, capped at `10000`) and return:

```json
{
  "success": true,
  "total": 0,
  "offset": 0,
  "limit": 100,
  "returned": 0,
  "results": []
}
```

Use the array key for the specific tool, such as `modules`, `threads` or `results`. An unknown initial scan can return `enumerable=false` with a nonzero total and zero rows. Refine the scan before paging.

### Error Code Enum

#### Lua Bridge & Application Error Codes
| `error_code` | Meaning |
|---|---|
| `NO_PROCESS` | No target process is attached in Cheat Engine. |
| `INVALID_ADDRESS` | Address string/symbol could not be resolved or is null. |
| `INVALID_PARAMS` | Missing, out-of-range, or malformed tool parameters. |
| `CE_API_UNAVAILABLE` | Required Cheat Engine Lua API function is unavailable in this CE build. |
| `CE_API_ERROR` | Cheat Engine API call failed (e.g., unreadable/unwritable page). |
| `DBVM_NOT_LOADED` | DBVM hypervisor is not active. |
| `DBK_NOT_LOADED` | DBK kernel driver is not loaded. |
| `PERMISSION_DENIED` | Blocked by `CE_MCP_PROFILE` or `CE_MCP_ALLOW_*` security gate (Python or Lua side). |
| `NOT_FOUND` | Requested symbol, record, structure, scan, or knowledge topic/section was not found. |
| `OUT_OF_RESOURCES` | Resource limit reached (e.g., all 4 hardware debug registers DR0–DR3 in use). |
| `SCAN_ERROR` | Memory scan initialization or execution failed. |
| `INTERNAL_ERROR` | Unhandled Lua/Python error during command execution. |

#### Python Transport & JSON-RPC Error Codes
| `error_code` | Origin | Meaning |
|---|---|---|
| `TIMEOUT` | Python `CEMCPServer` | Command exceeded `CE_MCP_TIMEOUT` seconds (never auto-retried). |
| `BRIDGE_UNAVAILABLE` | Python `CEMCPServer` | Named pipe or TCP relay is unreachable or dropped during a non-idempotent call. |
| `BRIDGE_PROTOCOL_ERROR` | Python `CEMCPServer` | Invalid UTF-8, malformed JSON, frame > 32 MiB, or JSON-RPC `id` mismatch. |
| `PARSE_ERROR` | JSON-RPC `-32700` | Lua bridge could not parse JSON request. |
| `INVALID_REQUEST` | JSON-RPC `-32600` | Request object did not conform to JSON-RPC 2.0. |
| `METHOD_NOT_FOUND` | JSON-RPC `-32601` | Unknown command name in `commandHandlers`. |
| `RATE_LIMITED` | Tool error | Pause before retrying. See [rate limits](configuration.md#tool-rate-limits). |
| `UNAUTHORIZED` | JSON-RPC `-32001` | Relay authentication failed or the client was rate limited. |
| `BRIDGE_BUSY` | Python lock timeout or relay `-32000` | A command waited too long for the bridge lock or the relay waited five seconds for another pipe exchange to finish. |
