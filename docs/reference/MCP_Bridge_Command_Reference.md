# MCP Bridge Command Reference (v12.0.0)

The [server](../../MCP_Server/mcp_cheatengine.py) publishes 191 MCP tools with full discovery. The [source map](AI_Guide_MCP_Server_Implementation.md) connects these contracts to their implementations and the [CE 7.7 Lua reference](CE_LUA_Documentation.md). The two knowledge tools in [section 33](#33-composite-analysis-cheat-table-authoring--local-knowledge-tools) run locally. All other tools use the [Lua bridge](../../MCP_Server/ce_mcp_bridge.lua). See the [catalog](../tools-and-resources.md) for tool groups, gates, aliases and prompts.

Signatures use Python notation. Arguments without defaults are required. MCP 2026-07-28 also requires a nonempty `scan_id` for `next_scan` and `get_scan_results`. Their empty Python defaults support legacy calls. Pass named arguments through MCP and use JSON types on the wire. Examples use synthetic data. Each `method` and `params` pair abbreviates a bridge request. For MCP `tools/call`, use the public tool name as `name` and its argument object as `arguments`. Example results show selected fields. Each successful result includes `success`. Other fields depend on the input and what CE can read. Check [error handling](#31-error-codes--handling) before using a result.

## Table of Contents

1. [Basic & Utility](#1-basic--utility)
2. [Process & Modules](#2-process--modules)
3. [Memory Read](#3-memory-read)
4. [Memory Write](#4-memory-write)
5. [Pattern Scanning](#5-pattern-scanning)
6. [Disassembly & Analysis](#6-disassembly--analysis)
7. [Breakpoints (Hardware Debug Registers)](#7-breakpoints-hardware-debug-registers)
8. [Memory Regions](#8-memory-regions)
9. [Lua Evaluation & Scripting](#9-lua-evaluation--scripting)
10. [High-Level Analysis Tools](#10-high-level-analysis-tools)
11. [DBVM Hypervisor Tools (Ring -1)](#11-dbvm-hypervisor-tools-ring--1)
12. [Process Lifecycle (Unit 7)](#12-process-lifecycle-unit-7)
13. [Memory Allocation (Unit 8)](#13-memory-allocation-unit-8)
14. [Code Injection (Unit 9)](#14-code-injection-unit-9)
15. [Debugger Control (Unit 10)](#15-debugger-control-unit-10)
16. [Context & Thread Breakpoints (Unit 11)](#16-context--thread-breakpoints-unit-11)
17. [Symbol Management (Unit 12)](#17-symbol-management-unit-12)
18. [Assembly & Code Generation (Unit 13)](#18-assembly--code-generation-unit-13)
19. [Advanced Memory Operations (Unit 14)](#19-advanced-memory-operations-unit-14)
20. [Advanced Scanning (Unit 15)](#20-advanced-scanning-unit-15)
21. [Window & GUI (Unit 16)](#21-window--gui-unit-16)
22. [Input & Display (Unit 17)](#22-input--display-unit-17)
23. [Cheat Tables (Unit 18)](#23-cheat-tables-unit-18)
24. [Structures (Unit 19)](#24-structures-unit-19)
25. [File, Clipboard & Shell (Units 20a-20b)](#25-file-clipboard--shell-units-20a-20b)
26. [Kernel & DBVM Extended (Unit 21)](#26-kernel--dbvm-extended-unit-21)
27. [Threading & Synchronization (Unit 22)](#27-threading--synchronization-unit-22)
28. [Debug Output & Multimedia (Unit 23)](#28-debug-output--multimedia-unit-23)
29. [Pagination Convention](#29-pagination-convention)
30. [Environment Variables](#30-environment-variables)
31. [Error Codes & Handling](#31-error-codes--handling)
32. [Pointer Analysis (Unit 24)](#32-pointer-analysis-unit-24)
33. [Composite Analysis, Cheat Table Authoring & Local Knowledge Tools](#33-composite-analysis-cheat-table-authoring--local-knowledge-tools)

---

## 1. Basic & Utility

### `ping`

`ping()`

Check connectivity. Counts `active_breakpoints` and `active_dbvm_watches` cover owned resources. Optional fields include `process_name`, `is_64bit`, `dbk_loaded`, `dbvm_loaded`, `query_memory_region_routines`, `last_scan_count` and the latest async `scan_id`.

Result fields include `version`, `timestamp`, `process_id`, `message`, `security_policy`.

The Lua policy includes the profile and all eight flags. A process ID of zero means no target is attached.

```json
{"method": "ping", "params": {}}
```

```json
{
  "success": true,
  "version": "12.0.0",
  "timestamp": 1733540000,
  "process_id": 0,
  "active_breakpoints": 0,
  "active_dbvm_watches": 0,
  "message": "CE MCP Bridge v12.0.0 alive",
  "security_policy": {
    "profile": "analyze",
    "allow_memory_write": true,
    "allow_shell": false,
    "allow_lua_exec": false,
    "allow_injection": false,
    "allow_fs_write": false,
    "allow_table_modify": true,
    "allow_gui_input": false,
    "allow_kernel": false
  }
}
```

## 2. Process & Modules

### `get_process_info`

`get_process_info(refresh_symbols: bool=False)`

Get the attached process ID, name, architecture and a module summary. The native enumeration path includes at most 50 modules. `module_count` counts the returned list. Use `enum_modules` for pagination.

Result fields include `process_id`, `process_name`, `is_64bit`, `arch`, `pointer_size`, `module_count`, `modules`, `used_aob_fallback`.

```json
{"method": "get_process_info", "params": {}}
```

```json
{"success": true, "process_name": "game.exe", "process_id": 12345, "module_count": 1, "used_aob_fallback": false, "modules": [{"name": "game.exe", "address": "0x00400000", "size": 1234567}]}
```

### `enum_modules`

`enum_modules(offset: int=0, limit: int=100)`

List all loaded modules (DLLs) with their base addresses and sizes.

Result fields include `total`, `offset`, `limit`, `returned`, `modules`, `fallback_used`.

```json
{"method": "enum_modules", "params": {"offset": 0, "limit": 50}}
```

```json
{"success": true, "total": 1, "offset": 0, "limit": 50, "returned": 1, "fallback_used": false, "modules": [{"name": "kernel32.dll", "address": "0x76000000", "size": 1234567, "is_64bit": true, "path": "C:\\Windows\\System32\\kernel32.dll"}]}
```

### `get_thread_list`

`get_thread_list(offset: int=0, limit: int=100)`

Get list of threads in the attached process.

Result fields include `total`, `offset`, `limit`, `returned`, `threads`.

```json
{"method": "get_thread_list", "params": {"offset": 0, "limit": 25}}
```

```json
{"success": true, "total": 2, "offset": 0, "limit": 25, "returned": 2, "threads": [{"id_hex": "000004D2", "id_int": 1234}, {"id_hex": "0000162E", "id_int": 5678}]}
```

### `get_symbol_address`

`get_symbol_address(symbol: str)`

Resolve a symbol name (e.g., 'Engine.GameEngine') to an address.

Result fields include `symbol`, `address`, `value`.

```json
{"method": "get_symbol_address", "params": {"symbol": "kernel32.GetProcAddress"}}
```

```json
{"success": true, "symbol": "kernel32.GetProcAddress", "address": "0x76001234"}
```

### `get_address_info`

`get_address_info(address: str, include_modules: bool=True, include_symbols: bool=True, include_sections: bool=False)`

Look up the symbolic name and module membership of an address.

Result fields include `address`, `symbolic_name`, `is_in_module`, `options_used`.

```json
{"method": "get_address_info", "params": {"address": "0x00401000"}}
```

```json
{"success": true, "address": "0x00401000", "symbolic_name": "game.exe+1000", "is_in_module": true}
```

### `get_rtti_classname`

`get_rtti_classname(address: str)`

Try to identify the class name of an object at address using Run-Time Type Information.

Result fields include `address`, `class_name`, `found`, `note`.

```json
{"method": "get_rtti_classname", "params": {"address": "0x12345678"}}
```

```json
{"success": true, "address": "0x12345678", "class_name": "CPlayer", "found": true}
```

## 3. Memory Read

### `read_memory`

`read_memory(address: str, size: int=256, include_bytes: bool | None=None)`

Read raw bytes from memory. Lua clamps the request to 1–1,048,576 bytes. The returned `size` counts bytes actually read.

Result fields include `address`, `size`, `data`, `bytes`.

By default the integer array accompanies the hex data only for reads up to 4096 bytes.

```json
{"method": "read_memory", "params": {"address": "0x00400000", "size": 8}}
```

```json
{"success": true, "address": "0x00400000", "size": 8, "data": "4D 5A 90 00 03 00 00 00", "bytes": [77, 90, 144, 0, 3, 0, 0, 0]}
```

### `batch_read`

`batch_read(entries: list[dict])`

Read 1–100 ordered numeric `{address, type}` entries with the types accepted by `read_integer`. Returns `returned` and `results` with zero-based `index`, `type`, resolved `address` and a `value` or row error. Each entry requires exactly two strings, `address` and `type`. Qwords are decimal strings. Duplicates are retained. Check each row’s `success` even when the batch succeeds.

### `sample_addresses`

`sample_addresses(entries: list[dict], duration_ms: int=1000, interval_ms: int=100)`

Sample 1–20 batch entries for 50–10,000 ms. Use a minimum interval of 50 ms, at most the duration, and up to 101 observations including time zero. Each row contains `values`, `changes` and `missed`. Observations include `elapsed_ms` and either a value or an error. Successful rows include `min` and `max`. The timer skips missed observations. Only consecutive successful scheduled reads contribute to `changes`. Rows without a successful read retain their history and omit extrema. Qword values and extrema are decimal strings.

### `read_integer`

`read_integer(address: str, type: str='dword')`

Read a number from memory.

Result fields include `address`, `value`, `type`, `hex`.

Supported types are `byte`, `word`, `dword`, `qword`, `float` and `double`. Only integer results include `hex`.

```json
{"method": "read_integer", "params": {"address": "0x00400000", "type": "dword"}}
```

```json
{"success": true, "address": "0x00400000", "value": 905992781, "hex": "0x36005A4D"}
```

### `read_string`

`read_string(address: str, max_length: int=256, wide: bool=False, encoding: str='utf8')`

Read a string from memory.

Result fields include `address`, `value`, `encoding`, `wide`, `length`, `raw_length`.

Supported encodings are `ascii`, `utf8`, `utf16le` and `raw`. Setting `wide=True` selects `utf16le`.

```json
{"method": "read_string", "params": {"address": "0x00400000", "max_length": 64, "wide": false}}
```

```json
{"success": true, "address": "0x00400000", "value": "Hello World", "wide": false}
```

### `read_pointer`

`read_pointer(address: str, offsets: list[int] | None=None)`

Read a pointer chain.

Result fields include `base`, `offsets`, `final_address`, `final_value`, `chain`.

The MCP wrapper calls `read_pointer_chain` with `base=address` and uses `[0]` if offsets are empty or omitted. Direct Lua dispatch of `read_pointer` is a separate legacy contract returning `base`, `final_address`, `value` and `path`.

### `read_pointer_chain`

`read_pointer_chain(base: str, offsets: list[int])`

Follow a multi-level pointer chain and return analysis of every step.

Result fields include `base`, `offsets`, `final_address`, `final_value`, `chain`.

Each step dereferences the current address before adding the offset. Failures can include `partial_chain` and `failed_at_address`.

### `checksum_memory`

`checksum_memory(address: str, size: int)`

Calculate the MD5 checksum of a memory region to detect changes. This example assumes a buffer of 256 zero bytes.

Result fields include `address`, `size`, `md5_hash`.

```json
{"method": "checksum_memory", "params": {"address": "0x00400000", "size": 256}}
```

```json
{"success": true, "address": "0x00400000", "size": 256, "md5_hash": "348a9791dc41b89796ec3808b5b5262f"}
```

## 4. Memory Write

> **Caution**: Writing to memory can crash the target process. Ensure the address is writable and the data is valid.

### `write_integer`

`write_integer(address: str, value: int | float, type: str='dword')`

Write a number to memory.

Result fields include `address`, `value`, `type`.

### `write_memory`

`write_memory(address: str, bytes: list[int])`

Write raw bytes to memory.

Result fields include `address`, `bytes_written`.

### `write_string`

`write_string(address: str, value: str, wide: bool=False)`

Write a string to memory (ASCII or Wide/UTF-16).

Result fields include `address`, `length`, `wide`.

## 5. Pattern Scanning

### `scan_all`

`scan_all(value: str | None=None, type: str='dword', protection: str='+W-C', scan_option: str='exact', value2: str | None=None, alignment: str | None=None, start_address: str | None=None, stop_address: str | None=None, module: str | None=None)`

Begin a value scan. Use one module or inclusive address bounds. Default alignment is `"1"` for byte and string, `"2"` for word, `"4"` for dword and float, and `"8"` for qword and double. Only `"1"` is valid for strings. Supply `alignment="1"` for packed data. Refine unknown scans with `next_scan`. Legacy builds may block the GUI.

Result fields include `count` and `scan_id`. Keep this opaque ID with the result. Modern IDs expire one hour after issuance. A new successful scan, a refinement, a target change or a bridge restart invalidates the previous ID sooner. Using an expired ID returns `NOT_FOUND`.

A successful first scan replaces the default results. A failed first scan preserves the previous completed scan on the same target. If CE cannot enforce a requested scope, the bridge can return `CE_API_UNAVAILABLE`. The first scan accepts `exact`, `unknown`, `between`, `bigger` and `smaller`. Omit the value for `unknown`. For `between`, supply `value` and `value2` or use `min,max` or `min..max` in `value`.

```json
{"method": "scan_all", "params": {"value": "100", "type": "dword"}}
```

```json
{"method": "scan_all", "params": {"value": "0", "value2": "1", "type": "dword", "scan_option": "between"}}
```

```json
{"success": true, "count": 1234, "scan_id": "example-A"}
```

### `get_scan_results`

`get_scan_results(offset: int=0, limit: int=100, max: int | None=None, scan_id: str='')`

Pass the scan ID to page the completed default scan after `scan_all`, `start_scan` or `next_scan`. An occupied scan slot returns `BRIDGE_BUSY`.

Result fields include `total`, `offset`, `limit`, `returned`, `results`, `enumerable`, `unknown_initial_value`, `note`.

Use `limit` from 1 to 10,000 and a zero-based `offset`. Lua consults the legacy `max` only when `limit` is absent. The MCP wrapper always supplies `limit`. An unknown initial scan can have a nonzero total with `enumerable=false` and no rows.

```json
{"method": "get_scan_results", "params": {"scan_id": "example-A", "offset": 0, "limit": 50}}
```

```json
{"success": true, "scan_id": "example-A", "total": 1, "offset": 0, "limit": 50, "returned": 1, "results": [{"address": "0x12345678", "value": "100"}]}
```

### `start_scan`

`start_scan(value: str | None=None, type: str='dword', protection: str='+W-C', scan_option: str='exact', value2: str | None=None, alignment: str | None=None, start_address: str | None=None, stop_address: str | None=None, module: str | None=None)`

Use `scan_all` arguments to start one asynchronous first scan. Returns `scan_id` and `status`. Poll before refinement. The default scan, `scan_pointers_to` and `prepare_hook` share one slot. Contention returns `BRIDGE_BUSY`. The asynchronous deadline is 120 seconds. Use the ID from the start reply. `ping` reports shared status and may refer to another workflow.

### `poll_scan`

`poll_scan(scan_id: str)`

Returns `scan_id` with `status` of `running`, `completed` with `count`, or `failed` with a structured error. The latest status persists until a new default scan or refinement starts, the target changes or the bridge stops. Unknown IDs return `NOT_FOUND`.

### `next_scan`

`next_scan(value: str | None=None, scan_type: str='exact', value2: str | None=None, scan_id: str='')`

Refine the default scan in place. `unknown` is only valid on the first scan. If native refinement fails, start a new scan.

Result fields include `count` and a replacement `scan_id`. Use the replacement for every subsequent page or refinement.

Use `scan_type` here. Named scans use `scan_option`. Use `exact`, `between`, `bigger`, `smaller`, `increased`, `decreased`, `increased_by`, `decreased_by`, `changed` or `unchanged`.

```json
{"method": "next_scan", "params": {"scan_id": "example-A", "value": "95", "scan_type": "exact"}}
```

```json
{"success": true, "count": 3, "scan_id": "example-B"}
```

### `aob_scan`

`aob_scan(pattern: str, protection: str='+X', limit: int=100)`

Scan for an Array of Bytes (AOB) pattern.

Result fields include `count`, `addresses`, `pattern`.

### `search_string`

`search_string(string: str, wide: bool=False, limit: int=100)`

Search for a nonempty string. `wide=True` inserts a zero byte after each input byte, so use ASCII input for this mode. `count` counts the returned address and preview pairs.

Result fields include `count`, `addresses`.

```json
{"method": "search_string", "params": {"string": "Player", "wide": false, "limit": 20}}
```

```json
{"success": true, "count": 2, "addresses": [{"address": "0x12345678", "preview": "Player"}, {"address": "0x23456789", "preview": "PlayerName"}]}
```

### `generate_signature`

`generate_signature(address: str)`

Generate a candidate byte signature for an address.

Result fields include `address`, `signature`, `offset_from_start`, `byte_count`, `usage_hint`.

## 6. Disassembly & Analysis

### `prepare_hook`

`prepare_hook(address: str, min_bytes: int=5)`

Analyze a known x64 instruction start with `min_bytes` of 5–32. Returns `address`, `covered_bytes`, `original_bytes`, `instructions`, `warnings`, `unique` and `validated`. The optional `signature` and syntax-checked, non-patching `skeleton` are for review only.

### `disassemble`

`disassemble(address: str, count: int=20, offset: int=0, limit: int=100)`

Disassemble instructions starting at an address.

Result fields include `start_address`, `total`, `offset`, `limit`, `returned`, `instructions`.

### `get_instruction_info`

`get_instruction_info(address: str)`

Read the instruction and its bytes. The optional `previous_instruction` field holds the preceding instruction’s address.

Result fields include `address`, `instruction`, `size`, `bytes`, `previous_instruction`.

### `find_function_boundaries`

`find_function_boundaries(address: str, max_search: int=4096)`

Attempt to find the start and end of a function containing the address.

Result fields include `found`, `query_address`, `function_start`, `function_end`, `function_size`, `prologue_type`, `arch`, `note`.

### `analyze_function`

`analyze_function(address: str)`

List calls found within the function.

Result fields include `function_start`, `function_end`, `prologue_type`, `arch`, `call_count`, `calls`.

### `find_references`

`find_references(address: str, offset: int=0, limit: int=50)`

Search executable memory for the literal little-endian address bytes and disassemble at each match. These are candidates. A match can fall inside an instruction, and relative references can be missed.

Result fields include `target`, `total`, `offset`, `limit`, `returned`, `references`, `arch`.

```json
{"method": "find_references", "params": {"address": "0x00401000", "limit": 20}}
```

```json
{"success": true, "target": "0x00401000", "arch": "x64", "total": 1, "offset": 0, "limit": 20, "returned": 1, "references": [{"address": "0x00402000", "instruction": "???"}]}
```

### `find_call_references`

`find_call_references(function_address: str, offset: int=0, limit: int=100)`

Return candidate direct relative calls found in executable memory. Indirect calls are outside this search.

Result fields include `function_address`, `total`, `offset`, `limit`, `returned`, `callers`.

```json
{"method": "find_call_references", "params": {"function_address": "0x00401000", "limit": 50}}
```

```json
{"success": true, "function_address": "0x00401000", "total": 1, "offset": 0, "limit": 50, "returned": 1, "callers": [{"caller_address": "0x00402050", "instruction": "call 0x00401000"}]}
```

## 7. Breakpoints (Hardware Debug Registers)

> The bridge tracks four hardware breakpoint slots. Remove your own breakpoints by ID when finished.

### `trace_access_once`

`trace_access_once(address: str, mode: str='w', duration_ms: int=3000, max_hits: int=10)`

Watch four aligned bytes for 50–10,000 ms, up to 1–100 distinct IPs. Uses active DBVM and DBK or available hardware debugging. Modes `r` and `rw` include writes. Returns `backend`, `effective_mode`, `elapsed_ms`, `stop_reason`, `hit_count` and `hits` with reported addresses, instructions and registers. A reported IP may follow the access. Each hit has `instruction_address`, `ip_kind`, `instruction` and `registers`. The stop reason is `duration` or `max_hits`.

### `set_breakpoint`

`set_breakpoint(address: str, id: str | None=None, capture_registers: bool=True, capture_stack: bool=False, stack_depth: int=16, max_hits: int=1000, timeout_ms: int=60000)`

Set a hardware execution breakpoint. The bridge tracks four shared hardware slots. `max_hits` limits the retained history. Use the returned `id` for lookup and removal.

Lifetime is 1,000–600,000 ms and defaults to 60 seconds. Read logs before expiry.

Result fields include `timeout_ms`, `id`, `address`, `slot`, `max_hits`, `method`.

### `set_data_breakpoint`

`set_data_breakpoint(address: str, id: str | None=None, access_type: str='w', size: int=4, max_hits: int=1000, timeout_ms: int=60000)`

Set a hardware data breakpoint. Use `w`, `r` or `rw`. Read requests also report writes. Align the address to the selected size of 1, 2, 4 or 8 bytes. Eight-byte watches require a 64-bit target.

Lifetime is 1,000–600,000 ms and defaults to 60 seconds. Read logs before expiry.

Result fields include `timeout_ms`, `id`, `address`, `slot`, `size`, `access_type`, `effective_access_type`, `max_hits`, `method`, `note`.

### `get_breakpoint_hits`

`get_breakpoint_hits(id: str | None=None, clear: bool=False, offset: int=0, limit: int=100)`

Get hits for a specific breakpoint ID (or all if None).

Result fields include `total`, `offset`, `limit`, `returned`, `dropped_hits`, `hits`.

Setting `clear=True` consumes the returned page. Check `dropped_hits` for overflow. Explicit IDs that have expired or been removed return `NOT_FOUND`.

### `remove_breakpoint`

`remove_breakpoint(id: str)`

Remove a breakpoint by its ID.

Result fields include `id`.

### `list_breakpoints`

`list_breakpoints()`

List bridge-owned breakpoints. A retained entry can include `release_error` when native removal failed.

Result fields include `count`, `breakpoints`.

### `clear_all_breakpoints`

`clear_all_breakpoints()`

Release breakpoints tracked by this bridge instance. A failed release returns `CE_API_ERROR` and retains ownership for cleanup.

Result fields include `removed`.

## 8. Memory Regions

### `get_memory_regions`

`get_memory_regions(max: int=100)`

Sample memory protections near selected base addresses. For a paginated enumeration, use `enum_memory_regions_full`.

Result fields include `count`, `regions`.

```json
{"method": "get_memory_regions", "params": {"max": 50}}
```

```json
{"success": true, "count": 1, "regions": [{"base": "0x00400000", "size": 4096, "protection": "RX", "readable": true, "writable": false, "executable": true}]}
```

### `enum_memory_regions_full`

`enum_memory_regions_full(offset: int=0, limit: int=100, max: int | None=None)`

Enumerate process memory regions with the native CE API.

Result fields include `total`, `offset`, `limit`, `returned`, `regions`.

```json
{"method": "enum_memory_regions_full", "params": {"offset": 0, "limit": 200}}
```

```json
{"success": true, "total": 1, "offset": 0, "limit": 200, "returned": 1, "regions": [{"base": "0x00400000", "allocation_base": "0x00400000", "size": 4096, "state": 4096, "protect": 32, "protect_string": "RX", "type": 16777216, "is_committed": true, "is_reserved": false, "is_free": false}]}
```

## 9. Lua Evaluation & Scripting

### `evaluate_lua`

`evaluate_lua(code: str)`

Execute Lua code on the CE host. This requires `allow_lua_exec` and can block the GUI. The result is converted to a string.

Result fields include `result`.

### `auto_assemble`

`auto_assemble(script: str)`

Run an Auto Assembler script. Execution requires `allow_memory_write`. Embedded Lua and restricted injection directives have separate gates, including during syntax checks. Check both sections with `auto_assemble_check` before execution.

Result fields include `executed`, `symbols`.

## 10. High-Level Analysis Tools

### `dissect_structure`

`dissect_structure(address: str, size: int=256)`

Use CE's auto-guess feature to interpret memory at address as a structure.

Result fields include `base_address`, `size_analyzed`, `element_count`, `elements`.

## 11. DBVM Hypervisor Tools (Ring -1)

> Watches depend on DBVM. Address translation uses the DBK API. See [troubleshooting and prerequisites](../troubleshooting-and-security.md).

### `get_physical_address`

`get_physical_address(address: str)`

Translate a virtual address using `dbk_getPhysicalAddress`.

Result fields include `virtual_address`, `physical_address`, `physical_int`.

### `start_dbvm_watch`

`start_dbvm_watch(address: str, mode: str='w', max_entries: int=1000, size: int=4, whole_page: bool=False, log_stack: bool=False, timeout_ms: int=60000)`

Start a DBVM watch. The bridge requires already active DBK and DBVM support. Use `max_entries` to limit log capacity. Retrieve the log before expiry.

Lifetime is 1,000–600,000 ms and defaults to 60 seconds. Read logs before expiry.

Result fields include `timeout_ms`, `status`, `virtual_address`, `physical_address`, `watch_id`, `mode`, `size`, `note`.

### `stop_dbvm_watch`

`stop_dbvm_watch(address: str)`

Stop DBVM watch and return results.

Result fields include `virtual_address`, `physical_address`, `mode`, `hit_count`, `duration_seconds`, `hits`. The bridge attempts to disable the watch even if log retrieval fails.

### `poll_dbvm_watch`

`poll_dbvm_watch(address: str, max_results: int=1000, clear: bool=True)`

Read watch logs while leaving the watch active.

Result fields include `status`, `virtual_address`, `physical_address`, `mode`, `cleared`, `uptime_seconds`, `hit_count`, `hits` and optional `release_error`.

The default `clear=True` requests clearing when the API is available. Only `cleared=true` confirms that CE reported success. Polling does not renew the watch. The wire alias `get_watch_results` stops the watch.

## 12. Process Lifecycle (Unit 7)

### `open_process`

`open_process(process_id_or_name: str)`

Open a process by PID or name. Active jobs, breakpoints or watches can block the change with `BRIDGE_BUSY`. A target change invalidates the completed default scan.

Result fields include `process_id`, `process_name`.

### `get_process_list`

`get_process_list()`

Get the list of running processes on the system.

Result fields include `count`, `processes`.

### `get_processid_from_name`

`get_processid_from_name(name: str)`

Look up the PID of a process by its executable name.

Result fields include `process_id`.

### `get_foreground_process`

`get_foreground_process()`

Get the PID and window handle of the process currently in the foreground.

Result fields include `process_id`, `window_handle`.

### `create_process`

`create_process(path: str, args: str='', debug: bool=False, break_on_entry: bool=False)`

Create and optionally debug a new process.

Result fields include `process_id`.

### `get_opened_process_id`

`get_opened_process_id()`

Get the PID of the process currently attached to Cheat Engine.

Result fields include `process_id`.

### `get_opened_process_handle`

`get_opened_process_handle()`

Get the OS handle of the process currently attached to Cheat Engine as a hex string.

Result fields include `handle`.

## 13. Memory Allocation (Unit 8)

### `allocate_memory`

`allocate_memory(size: int, base_address: str | None=None, protection: str='rwx')`

Allocate memory in the target process.

Result fields include `address`.

### `free_memory`

`free_memory(address: str, size: int=0)`

Free memory previously allocated in the target process.

The response reports `success`.

### `allocate_shared_memory`

`allocate_shared_memory(name: str, size: int)`

Create and map a shared memory region in the target process.

Result fields include `address`.

### `get_memory_protection`

`get_memory_protection(address: str)`

Query the protection flags of a memory page in the target process.

Result fields include `read`, `write`, `execute`, `raw`.

### `set_memory_protection`

`set_memory_protection(address: str, size: int, read: bool=True, write: bool=True, execute: bool=True)`

Change the protection flags of a memory region in the target process.

The response reports `success`.

### `full_access`

`full_access(address: str, size: int)`

Grant full read-write-execute access to a memory region (convenience wrapper).

The response reports `success`.

### `allocate_kernel_memory`

`allocate_kernel_memory(size: int)`

Allocate non-paged kernel memory via the DBK driver.

Result fields include `address`.

## 14. Code Injection (Unit 9)

### `inject_dll`

`inject_dll(filepath: str, skip_symbol_reload: bool=False)`

Inject a DLL into the currently attached target process.

The response reports `success`.

### `inject_dotnet_dll`

`inject_dotnet_dll(filepath: str, class_name: str, method_name: str, param: str='', timeout: int=-1)`

Inject a .NET DLL and invoke a static method in the target process.

Result fields include `result`.

### `execute_code`

`execute_code(address: str, param: int=0, timeout: int=-1)`

Call a stdcall function with one argument at the given address in the target process.

Result fields include `return_value`.

### `execute_code_ex`

`execute_code_ex(call_method: int, timeout: int, address: str, args: list | None=None)`

Call a function with an explicit calling convention and multiple arguments.

Result fields include `return_value`.

### `execute_method`

`execute_method(address: str, instance: str, args: list | None=None, call_method: int=0, timeout: int=-1)`

Call a C++ instance method with an implicit 'this' pointer in the target process.

Result fields include `return_value`.

### `execute_code_local`

`execute_code_local(address: str, param: int=0)`

Call a function inside Cheat Engine.

Result fields include `return_value`.

### `execute_code_local_ex`

`execute_code_local_ex(address: str, args: list | None=None, call_method: int=0)`

Call a function inside Cheat Engine's own process with explicit calling convention.

Result fields include `return_value`.

## 15. Debugger Control (Unit 10)

### `debug_process`

`debug_process(interface: int=0)`

Start the CE debugger for the currently opened process.

Result fields include `interface_used`, `interface_name`.

### `debug_is_debugging`

`debug_is_debugging()`

Check whether the CE debugger has been started.

Result fields include `is_debugging`.

### `debug_get_current_debugger_interface`

`debug_get_current_debugger_interface()`

Return the active debugger interface used by CE.

Result fields include `interface`, `interface_name`.

### `debug_break_thread`

`debug_break_thread(thread_id: int)`

Break a specific thread by its thread ID.

The response reports `success`.

### `debug_continue`

`debug_continue(method: str='run')`

Continue execution from a breakpoint.

The response reports `success`.

### `debug_detach`

`debug_detach()`

Detach the debugger from the target process if possible.

Result fields include `detached`.

### `pause_process`

`pause_process()`

Pause (freeze) the currently opened process using CE's global pause() function.

The response reports `success`.

### `unpause_process`

`unpause_process()`

Resume (unfreeze) the currently opened process using CE's global unpause() function.

The response reports `success`.

## 16. Context & Thread Breakpoints (Unit 11)

### `debug_get_context`

`debug_get_context(extra_regs: bool=False)`

Get the current thread's CPU register context.

Result fields include `arch`, `registers`, `extra`.

### `debug_set_context`

`debug_set_context(registers: dict)`

Set CPU register values in the paused thread.

The response reports `success`.

### `debug_get_xmm_pointer`

`debug_get_xmm_pointer(xmm_nr: int=0)`

Return the CE-local memory address of an XMM register (0-15) for the currently broken thread.

Result fields include `xmm_nr`, `pointer`.

### `debug_set_last_branch_recording`

`debug_set_last_branch_recording(enable: bool)`

Enable or disable Intel LBR (Last Branch Recording).

Result fields include `enabled`.

### `debug_get_last_branch_record`

`debug_get_last_branch_record(index: int)`

Get the from/to addresses of a Last Branch Record entry at the given index.

Result fields include `index`, `value`, `from`, `to`.

### `debug_set_breakpoint_for_thread`

`debug_set_breakpoint_for_thread(thread_id: int, address: str, size: int=1, trigger: str='execute', timeout_ms: int=60000)`

Set a breakpoint that fires only on a specific thread.

Lifetime is 1,000–600,000 ms and defaults to 60 seconds. Read logs before expiry.

Result fields include `timeout_ms`, `id`, `bp_handle`, `thread_id`, `address`, `trigger`, `size`, `slot`, `method` and `max_hits`.

### `debug_remove_breakpoint_for_thread`

`debug_remove_breakpoint_for_thread(thread_id: int, address: str)`

Remove a per-thread breakpoint at the given address for the given thread.

Result fields include `id`, `thread_id`, `address`.

## 17. Symbol Management (Unit 12)

### `register_symbol`

`register_symbol(name: str, address: str, do_not_save: bool=False)`

Register a user-defined symbol with a given name and address.

Result fields include `name`, `address`.

### `unregister_symbol`

`unregister_symbol(name: str)`

Remove a previously registered user-defined symbol.

The response reports `success`.

### `enum_registered_symbols`

`enum_registered_symbols()`

List all user-registered symbols.

Result fields include `count`, `symbols`.

### `delete_all_registered_symbols`

`delete_all_registered_symbols()`

Delete every user-registered symbol (both AA and Lua).

Result fields include `deleted_count`.

### `enable_windows_symbols`

`enable_windows_symbols()`

Trigger download and load of Windows PDB symbol files.

The response reports `success`.

### `enable_kernel_symbols`

`enable_kernel_symbols()`

Enable kernel-mode symbol resolution (requires DBK driver).

The response reports `success`.

### `get_symbol_info`

`get_symbol_info(name: str)`

Retrieve detailed information about a known symbol.

Result fields include `name`, `address`, `module`, `size`.

### `get_module_size`

`get_module_size(module_name: str)`

Get the in-memory size of a loaded module.

Result fields include `size`.

### `load_new_symbols`

`load_new_symbols()`

Scan for newly loaded modules and import their symbols.

The response reports `success`.

### `reinitialize_symbol_handler`

`reinitialize_symbol_handler()`

Perform a full reset and reload of the Cheat Engine symbol handler.

The response reports `success`.

## 18. Assembly & Code Generation (Unit 13)

### `assemble_instruction`

`assemble_instruction(line: str, address: str | None=None, preference: int=0, skip_range_check: bool=False)`

Assemble a single x86/x64 instruction into bytes.

Result fields include `bytes`, `size`.

### `auto_assemble_check`

`auto_assemble_check(script: str, enable: bool=True, target_self: bool=False)`

Check Auto Assembler syntax.

Result fields include `valid`, `errors`.

Validation also checks embedded directives. Inspect `valid` and `errors` even when the call succeeds.

### `compile_c_code`

`compile_c_code(source: str, address: str | None=None, target_self: bool=False, kernelmode: bool=False)`

Compile C source code using CE's built-in TCC compiler.

Result fields include `symbols`, `errors`.

### `compile_cs_code`

`compile_cs_code(source: str, references: list | None=None, core_assembly: str | None=None)`

Compile C# source code using CE's .NET compiler (requires .NET 4+).

Result fields include `assembly_handle`.

### `generate_api_hook_script`

`generate_api_hook_script(address: str, target_address: str, code_to_execute: str='')`

Generate an Auto Assembler script that hooks a function and redirects it.

Result fields include `script`.

### `generate_code_injection_script`

`generate_code_injection_script(address: str)`

Generate a boilerplate code-injection Auto Assembler script for an address.

Result fields include `script`.

## 19. Advanced Memory Operations (Unit 14)

### `copy_memory`

`copy_memory(source: str, size: int, dest: str | None=None, method: int=0)`

Copy memory between addresses.

Result fields include `dest_address`, `size`.

### `compare_memory`

`compare_memory(addr1: str, addr2: str, size: int, method: int=0)`

Compare two memory regions.

Result fields include `equal`, `first_diff`.

### `write_region_to_file`

`write_region_to_file(address: str, size: int, filename: str)`

Write a memory region to a file.

Result fields include `bytes_written`, `filename`.

### `read_region_from_file`

`read_region_from_file(filename: str, destination: str)`

Read a file into memory at the given destination address.

Result fields include `bytes_read`.

### `md5_memory`

`md5_memory(address: str, size: int)`

Calculate the MD5 hash of a memory region.

Result fields include `md5`.

### `md5_file`

`md5_file(filename: str)`

Calculate the MD5 hash of a file on the CE host.

Result fields include `md5`.

### `create_section`

`create_section(size: int)`

Create a Windows section (shared memory) of the given size.

Result fields include `handle`.

### `map_view_of_section`

`map_view_of_section(handle: str, address: str | None=None, size: int=0)`

Map a section into the target process.

Result fields include `mapped_address`.

## 20. Advanced Scanning (Unit 15)

### `aob_scan_unique`

`aob_scan_unique(pattern: str, protection: str='+X')`

Scan for an AOB pattern that must match exactly once.

Result fields include `address`, `value`.

### `aob_scan_module`

`aob_scan_module(pattern: str, module_name: str, protection: str='+X', limit: int=1000)`

Return pattern matches for one module. If the private MemScan fails, this handler can fall back to a process-wide scan and filter start addresses by module. The fallback can block the GUI.

Result fields include `count`, `module_name`, `pattern`, `addresses`.

### `aob_scan_module_unique`

`aob_scan_module_unique(pattern: str, module_name: str, protection: str='+X')`

Scan for an AOB pattern in a specific module that must match exactly once.

Result fields include `address`, `module_name`.

### `scan_pointers_to`

`scan_pointers_to(target: str, max_offset: int=4096, offset: int=0, limit: int=100)`

Search one level of naturally aligned, writable pointer storage with `+W-C`. The [pointer reference](Pointer_Tools_Design.md#one-level-pointer-scan) distinguishes page offsets from byte displacements. The maximum displacement is 1,048,576 bytes. Each call rescans and returns `total`, `offset`, `limit` (1–1,000), `returned` and `results`. A row contains storage `address`, pointer `value`, byte `offset`, `is_static` and optional `module` and `module_offset`, or an indexed error.

### `pointer_rescan`

`pointer_rescan(value: str, previous_results_file: str | None=None)`

Requires a prior pointer scan and the gui group or full discovery. Can block the GUI or return `CE_API_UNAVAILABLE`. Prefer `validate_pointer_chains` for known chains.

Result fields include `result_count`, `note`.

Results appear in the CE window. The bridge returns `result_count=-1`.

### `create_persistent_scan`

`create_persistent_scan(name: str)`

Create a named, stateful memory scan session.

Result fields include `scan_name`.

Reusing a name replaces the previous scan. Use the same `name` for subsequent operations and destroy the scan when finished.

### `persistent_scan_first_scan`

`persistent_scan_first_scan(name: str, value: str | None=None, type: str='dword', scan_option: str='exact', value2: str | None=None)`

Run the first scan on a named persistent scan session.

Result fields include `scan_name`, `count`.

### `persistent_scan_next_scan`

`persistent_scan_next_scan(name: str, value: str | None=None, scan_option: str='exact', value2: str | None=None)`

Narrow down results with a next scan on a named persistent scan session.

Result fields include `scan_name`, `count`.

### `persistent_scan_get_results`

`persistent_scan_get_results(name: str, offset: int=0, limit: int=100)`

Get paginated results from a named persistent scan session.

Result fields include `scan_name`, `total`, `offset`, `limit`, `returned`, `results`, `enumerable`, `unknown_initial_value`, `note`.

### `persistent_scan_destroy`

`persistent_scan_destroy(name: str)`

Destroy a named persistent scan session and free its memory.

Result fields include `scan_name`, `destroyed`.

## 21. Window & GUI (Unit 16)

### `find_window`

`find_window(title: str | None=None, class_name: str | None=None)`

Find a top-level window by title and/or class name (system-wide, no process required).

Result fields include `handle`.

Supply a title or a class name.

### `get_window_caption`

`get_window_caption(handle: str)`

Return the caption (title bar text) of a window given its handle (hex string).

Result fields include `caption`.

### `get_window_class_name`

`get_window_class_name(handle: str)`

Return the window class name of a window given its handle (hex string).

Result fields include `class_name`.

### `get_window_process_id`

`get_window_process_id(handle: str)`

Return the process ID that owns a window given its handle (hex string).

Result fields include `process_id`.

### `send_window_message`

`send_window_message(handle: str, msg: int, wparam: int=0, lparam: int=0)`

Send a Windows message (WM_*) to a window.

Result fields include `result`.

### `show_message`

`show_message(message: str)`

Show a modal message dialog in Cheat Engine.

The response reports `success`.

### `input_query`

`input_query(caption: str, prompt: str, default: str='')`

Show a modal text-input dialog in Cheat Engine and return what the user typed.

Result fields include `value`, `cancelled`.

### `show_selection_list`

`show_selection_list(caption: str, prompt: str, options: list)`

Show a modal list-selection dialog in Cheat Engine.

Result fields include `selected_index`, `selected_value`, `cancelled`.

## 22. Input & Display (Unit 17)

### `get_pixel`

`get_pixel(x: int, y: int)`

Get the colour of a screen pixel at (x, y).

Result fields include `r`, `g`, `b`, `rgb`.

### `get_mouse_pos`

`get_mouse_pos()`

Get the current mouse cursor position.

Result fields include `x`, `y`.

### `set_mouse_pos`

`set_mouse_pos(x: int, y: int)`

Move the mouse cursor to screen position (x, y).

The response reports `success`.

### `is_key_pressed`

`is_key_pressed(vk: int)`

Check whether a key is currently held down.

Result fields include `pressed`.

### `key_down`

`key_down(vk: int)`

Press a key. Release it explicitly with `key_up`.

The response reports `success`.

### `key_up`

`key_up(vk: int)`

Release a key that was pressed with key_down.

The response reports `success`.

### `do_key_press`

`do_key_press(vk: int)`

Simulate a full key press (down + up) for the given key.

The response reports `success`.

### `get_screen_info`

`get_screen_info()`

Get the primary screen dimensions and DPI.

Result fields include `width`, `height`, `dpi`.

## 23. Cheat Tables (Unit 18)

### `load_table`

`load_table(filename: str, merge: bool=False)`

Load a Cheat Engine table (.ct) file into the current session.

The response reports `success`.

### `export_table_xml`

`export_table_xml()`

Serialize the active table in memory. Return sensitive `xml` and its UTF-8 `size_bytes`. Lua checks the 1 MiB limit after CE serializes the table. Python rejects DTDs, entity declarations, malformed XML and a root other than `CheatTable`. No filename or filesystem permission is required. Both analyze and readonly permit export.

### `save_table`

`save_table(filename: str, protect: bool=False)`

Save the current cheat table to a file.

The response reports `success`.

### `get_address_list`

`get_address_list(offset: int=0, limit: int=100)`

List memory records in the current cheat table's address list.

Result fields include `total`, `offset`, `limit`, `returned`, `records`.

### `get_memory_record`

`get_memory_record(id: int | None=None, description: str | None=None)`

Retrieve a single memory record by ID or description.

Result fields include `record`.

Supply an ID or a description.

### `create_memory_record`

`create_memory_record(description: str, address: str, var_type: str='dword')`

Create a new memory record in the cheat table address list.

Result fields include `id`, `record`.

### `delete_memory_record`

`delete_memory_record(id: int)`

Delete a memory record from the cheat table address list by ID.

The response reports `success`.

### `get_memory_record_value`

`get_memory_record_value(id: int)`

Read the current value of a memory record as a string.

Result fields include `value`.

### `set_memory_record_value`

`set_memory_record_value(id: int, value: str)`

Write a value to a memory record (and therefore to the target process memory).

The response reports `success`.

## 24. Structures (Unit 19)

### `create_structure`

`create_structure(name: str)`

Create a new empty CE structure definition and add it to the global list.

Result fields include `structure_id`.

### `get_structure_by_name`

`get_structure_by_name(name: str)`

Find a CE structure by name in the global structure list.

Result fields include `structure_id`, `name`, `element_count`, `size`.

### `add_element_to_structure`

`add_element_to_structure(structure_id: int, name: str, offset: int, type: str)`

Add a new element to an existing CE structure.

Result fields include `element_index`.

### `get_structure_elements`

`get_structure_elements(structure_id: int)`

Get all elements of a CE structure.

Result fields include `structure_id`, `elements`.

### `export_structure_to_xml`

`export_structure_to_xml(structure_id: int)`

Export a CE structure definition as XML.

Result fields include `xml`.

### `delete_structure`

`delete_structure(structure_id: int)`

Delete a CE structure from the global list and free it.

The response reports `success`.

## 25. File, Clipboard & Shell (Units 20a-20b)

### `file_exists`

`file_exists(filename: str)`

Check whether a file exists at the given path.

Result fields include `exists`.

### `delete_file`

`delete_file(filename: str)`

Delete a file at the given path.

The response reports `success`.

### `get_file_list`

`get_file_list(path: str)`

List files in the given directory path.

Result fields include `count`, `files`.

### `get_directory_list`

`get_directory_list(path: str)`

List subdirectories in the given directory path.

Result fields include `count`, `directories`.

### `get_temp_folder`

`get_temp_folder()`

Return the path to the system temp folder.

Result fields include `path`.

### `get_file_version`

`get_file_version(filename: str)`

Get the version info of a file (major, minor, release, build).

Result fields include `major`, `minor`, `release`, `build`, `version_string`.

### `read_clipboard`

`read_clipboard()`

Read text from the system clipboard.

Result fields include `text`.

### `write_clipboard`

`write_clipboard(text: str)`

Write text to the system clipboard.

The response reports `success`.

### `run_command`

`run_command(command: str, args: str='')`

Execute a shell command in the host OS.

Result fields include `output`, `exit_code`.

### `shell_execute`

`shell_execute(command: str, args: str='', verb: str='open', working_dir: str='', showcommand: int | None=None)`

Invoke Windows ShellExecute.

The response reports `success`.

## 26. Kernel & DBVM Extended (Unit 21)

> These handlers depend on DBK or DBVM availability.

### `dbk_get_cr0`

`dbk_get_cr0()`

Read Control Register 0 (CR0) via the DBK kernel driver.

Result fields include `cr0`.

### `dbk_get_cr3`

`dbk_get_cr3()`

Read Control Register 3 (CR3: page-table base) via DBK or DBVM.

Result fields include `cr3`.

### `dbk_get_cr4`

`dbk_get_cr4()`

Read Control Register 4 (CR4) via the DBK kernel driver.

Result fields include `cr4`.

### `read_process_memory_cr3`

`read_process_memory_cr3(cr3: str, address: str, size: int)`

Read virtual memory using an explicit CR3 page-table base via DBK/DBVM.

Result fields include `bytes`, `size`.

### `write_process_memory_cr3`

`write_process_memory_cr3(cr3: str, address: str, bytes: list)`

Write to virtual memory using an explicit CR3 page-table base via DBK/DBVM.

Result fields include `bytes_written`.

### `map_memory`

`map_memory(address: str, size: int)`

Map a kernel/physical address range into the CE usermode context via DBK.

Result fields include `mapped_address`.

### `unmap_memory`

`unmap_memory(mapped_address: str, size: int=0)`

Release a memory mapping created by map_memory().

The response reports `success`.

### `dbk_writes_ignore_write_protection`

`dbk_writes_ignore_write_protection(enable: bool)`

Toggle whether DBK memory writes bypass copy-on-write (CoW) protection.

The response reports `success`.

### `get_physical_address_cr3`

`get_physical_address_cr3(cr3: str, virtual_address: str)`

Translate a virtual address to its physical address using an explicit CR3.

Result fields include `physical_address`.

## 27. Threading & Synchronization (Unit 22)

### `create_thread`

`create_thread(code: str, arg: str='')`

Execute Lua code in a new CE thread.

Result fields include `thread_id`.

### `get_global_variable`

`get_global_variable(name: str)`

Read a global variable from CE's main Lua state.

Result fields include `value`.

### `set_global_variable`

`set_global_variable(name: str, value: str)`

Write a global variable in CE's main Lua state.

The response reports `success`.

### `queue_to_main_thread`

`queue_to_main_thread(code: str)`

Queue Lua code to run on CE's main thread without waiting for its result.

The response reports `success`.

### `check_synchronize`

`check_synchronize()`

Process queued main-thread calls (checkSynchronize).

The response reports `success`.

### `in_main_thread`

`in_main_thread()`

Check whether the current code is running in CE's main thread.

Result fields include `is_main_thread`.

## 28. Debug Output & Multimedia (Unit 23)

### `output_debug_string`

`output_debug_string(message: str)`

Post a message to the Windows debugger via OutputDebugString (readable with tools like DebugView).

The response reports `success`.

### `speak_text`

`speak_text(text: str, english_only: bool=False)`

Speak text via Windows SAPI text-to-speech.

The response reports `success`.

### `play_sound`

`play_sound(filename: str)`

Play a WAV sound file by filename.

The response reports `success`.

### `beep`

`beep()`

Play a simple system beep sound.

The response reports `success`.

### `set_progress_state`

`set_progress_state(state: str)`

Set the Cheat Engine taskbar progress state.

The response reports `success`.

### `set_progress_value`

`set_progress_value(current: int, max: int)`

Set the Cheat Engine taskbar progress bar position.

The response reports `success`.

## 29. Pagination Convention

See [pagination](../tools-and-resources.md#pagination-convention) for offsets, per-tool limits and unknown initial scans.

## 30. Environment Variables

The [configuration reference](../configuration.md) lists environment variables, profiles, tool filters, Lua overrides and relay flags. The default `analyze` profile permits memory writes and table changes.

## 31. Error Codes & Handling

Read MCP `isError` first. The bridge returns a JSON string in both `content[0].text` and `structuredContent.result`. Check the decoded `success` field. Application failures include `error` and `error_code`. Optional fields such as `hint` can explain recovery. SDK validation errors can contain plain text. See [response envelopes](../tools-and-resources.md#standard-response-envelopes) and [troubleshooting](../troubleshooting-and-security.md).

A timeout or cancellation can leave work running. Verify state before retrying. See the [workflow examples](../workflows.md) for multi-step operations.

## 32. Pointer Analysis (Unit 24)

### `analyze_pointer_access`

`analyze_pointer_access(instruction: str, registers: dict, accessed_address: str | None=None, is_64bit: bool | None=None)`

**Purpose:** Turn one captured memory access (the instruction + register snapshot from a `get_breakpoint_hits` / `poll_dbvm_watch` hit) into pointer-chain walk-back facts. Pure analysis (no process access).

**Parameters**
- `instruction` (str, required): e.g. `"mov [rcx+04],eax"`.
- `registers` (object, required): register → value map, e.g. `{"RCX":"0x1F2A0"}`.
- `accessed_address` (str, optional): the faulting address if known; cross-checked.
- `is_64bit` (bool, optional): when set, adds a suggested `scan_type` (`qword`/`dword`).

**Returns:** `success`, `access_type` (`register_indirect`|`indexed`|`rip_relative`|`absolute`), `base_register`, `index_register`, `scale`, `displacement`, `hex_displacement`, `struct_base`, `accessed_address`, `next_scan_value`, `is_static`, `has_dynamic_index`, `warnings`, `note`. Unrecognized operands return `{success:false, error_code:"INVALID_PARAMS"}`.

**Example request**
```json
{"method": "analyze_pointer_access", "params": {"instruction": "mov [rcx+04],eax", "registers": {"RCX": "0x1F2A0"}}}
```

**Example response**
```json
{"success": true, "access_type": "register_indirect", "base_register": "RCX", "displacement": 4, "struct_base": "0x0001F2A0", "accessed_address": "0x0001F2A4", "next_scan_value": "0x0001F2A0", "is_static": false, "has_dynamic_index": false, "warnings": []}
```

---

### `validate_pointer_chains`

`validate_pointer_chains(chains: list, target: str, include_misses: bool=False)`

**Purpose:** Resolve many candidate chains and report which land on a known address. Re-run after a restart to find stable chains.

**Parameters**
- `chains` is an array of up to 5,000 objects, each with a `base` address or symbol and an `offsets` array of integers.
- `target` (str, required): known current address of the value.
- `include_misses` (bool, default false): also list non-matching chains.

**Returns:** `success`, `target`, `total`, `matched`, `unreadable`, `matches` (`[{base, offsets, final_address, final_value}]`), and `misses` when `include_misses` is true. Matching uses the resolved address. `final_value` is optional.

**Example request**
```json
{"method": "validate_pointer_chains", "params": {"chains": [{"base": "0x7FF600000000", "offsets": [16, 0, 36]}], "target": "0x1F2A4"}}
```

**Example response**
```json
{"success": true, "target": "0x0001F2A4", "total": 1, "matched": 1, "unreadable": 0, "matches": [{"base": "0x7FF600000000", "offsets": [16, 0, 36], "final_address": "0x0001F2A4", "final_value": 100}]}
```

See the [pointer analysis design](Pointer_Tools_Design.md).

---

## 33. Composite Analysis, Cheat Table Authoring & Local Knowledge Tools

### `inspect_address`

`inspect_address(address: str)`

**Purpose:** Look up the symbol, protection, RTTI and typed value previews in one exchange.

**Parameters**
- `address` (str, required): Target address (hex string or symbol).

**Returns:** `success`, `address`, `arch`, `symbol`, `readable`, `hex_bytes` and optional `protection`, `rtti_classname` and `values`. The `values` object can contain numeric previews, `pointer`, `pointer_symbol` and `string_preview`.

---

### `diff_instances`

`diff_instances(addr_a: str, addr_b: str, size: int=256, stride: int=4, max_diffs: int=100)`

**Purpose:** Compare two object instances in memory (e.g., player vs. enemy) and list differing aligned slots with typed interpretations (`int`/`float`/pointer).

**Parameters**
- `addr_a` (str, required): First object base address (hex string or symbol).
- `addr_b` (str, required): Second object base address (hex string or symbol).
- `size` (int, default=256): Number of bytes to compare (clamped between `stride` and 4096).
- `stride` (int, default=4): Comparison alignment in bytes (`1`, `2`, `4`, or `8`).
- `max_diffs` (int, default=100): Maximum differing slots to return (`1..500`).

**Returns:** `success`, `addr_a`, `addr_b`, `size`, `stride`, `total_slots`, `matching_slots`, `differing_slots`, `returned` and `diffs`. The returned list is capped by `max_diffs`.

---

### `create_pointer_record`

`create_pointer_record(description: str, base: str, offsets: list[int], var_type: str='dword', parent_id: int | None=None)`

**Purpose:** Create a multi-level pointer memory record in the cheat table address list. Offsets use the same top-down order as `read_pointer_chain`.

**Parameters**
- `description` (str, required): Human-readable label for the pointer entry.
- `base` (str, required): Static base address or `module+offset` (e.g., `"game.exe+0x1A2B30"`).
- `offsets` (array[int], required): Non-empty list of integer offsets from base to final field.
- `var_type` (str, default=`"dword"`): `byte`, `word`, `dword`, `qword`, `float`, `double`, `string`, or `bytearray`.
- `parent_id` (int, optional): ID of a group header or parent record to nest this entry under.

**Returns:** JSON with `success`, `id`, `record`.

---

### `create_script_record`

`create_script_record(description: str, script: str, parent_id: int | None=None)`

**Purpose:** Create an Auto Assembler script entry (`vtAutoAssembler`) in the cheat table. Creation requires `allow_table_modify`. Embedded Lua and restricted injection directives also require their respective permissions.

**Parameters**
- `description` (str, required): Human-readable label for the script entry.
- `script` (str, required): Full Auto Assembler script (typically with `[ENABLE]` and `[DISABLE]` sections).
- `parent_id` (int, optional): ID of a group header or parent record to nest this entry under.

**Returns:** JSON with `success`, `id`, `record`.

---

### `create_group_header`

`create_group_header(description: str, parent_id: int | None=None)`

**Purpose:** Create a collapsible group header entry in the cheat table to organize records.

**Parameters**
- `description` (str, required): Folder/section title shown in the cheat table.
- `parent_id` (int, optional): ID of a parent group header for nested groups.

**Returns:** JSON with `success`, `id`, `record`.

---

### `set_memory_record_active`

`set_memory_record_active(id: int, active: bool)`

**Purpose:** Enable or disable a cheat table memory record (toggles Auto Assembler scripts or value freezes). Requires `allow_memory_write` (enabled by default in `analyze` and `full`). Lua checks embedded directives on both activation and deactivation. Compare `requested` with `active`.

**Parameters**
- `id` (int, required): Unique numeric ID of the memory record.
- `active` (bool, required): `true` to enable/activate, `false` to disable/deactivate.

**Returns:** JSON with `success`, `id`, `requested`, `active`, `record`.

---

### `search_knowledge`

`search_knowledge(query: str, category: str | None=None, tool_name: str | None=None, limit: int=5)`

**Purpose:** Search the built-in Cheat Engine and Windows memory-management knowledge base locally in Python (zero CE pipe IPC, works offline).

**Parameters**
- `query` (str, required): Keywords, concepts, API names, or workflows (e.g., `"pointer walk-back"`, `"PAGE_GUARD"`, `"aobscanmodule"`).
- `category` (str, optional): Filter by `"cheat-engine"`, `"windows-memory"`, or `"windows-debugging"`.
- `tool_name` (str, optional): Filter by related MCP tool name (e.g., `"start_dbvm_watch"`, `"scan_all"`).
- `limit` (int, default=5): Maximum matches to return (`1..25`).

**Returns:** JSON with `success`, `query`, `count`, `matches` (each containing `id`, `uri`, `title`, `category`, `score`, `summary`, `related_tools`, `source` and optional `matched_section`), and `index_uri` (`"ce://knowledge/index"`).

---

### `get_knowledge_topic`

`get_knowledge_topic(topic_id: str, section_id: str | None=None)`

**Purpose:** Retrieve a structured Cheat Engine or Windows memory-management knowledge topic (or a single section) locally in Python (zero CE pipe IPC, works offline).

**Parameters**
- `topic_id` (str, required): Topic ID from `search_knowledge` or `ce://knowledge/index` (e.g., `"ce-memory-scanning"`, `"win-working-with-pages"`).
- `section_id` (str, optional): Section ID within the topic to retrieve only that section.

**Returns:** JSON with `success` and `topic` (or `section` + topic metadata when `section_id` is provided). Unknown IDs return `error_code: "NOT_FOUND"` with `available_topics` or `available_sections`.
