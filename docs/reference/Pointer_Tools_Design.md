# Pointer analysis and chain validation

Unit 24 parses captured operands and validates candidate chains. Unit 25 adds a private, one-level pointer scan. The [Python wrappers](../../MCP_Server/mcp_cheatengine.py) define public arguments. The [Lua bridge](../../MCP_Server/ce_mcp_bridge.lua) resolves addresses and returns results. See the [walk-back workflow](../workflows.md#2-pointer-chain-walk-back-unit-24) and [input and result examples](MCP_Bridge_Command_Reference.md#32-pointer-analysis-unit-24).

## Operand parser

`analyze_pointer_access` uses the supplied instruction and register snapshot. It runs in CE without reading target memory. `parseMemoryOperand` uses the first bracketed operand, removes whitespace and a leading segment override, and parses displacements as hexadecimal digits without a `0x` prefix. For example, `[rcx+14]` has a displacement of 20 bytes.

| Operand | Result | Interpretation |
|---|---|---|
| `[base]`, `[base±disp]` | `register_indirect` | The base register gives the structure address. |
| `[base+index*scale±disp]` with optional displacement | `indexed` | The effective offset varies with the index. A missing index value produces a warning. |
| `[disp]` | `absolute` | The displacement gives the address directly. |
| `[rip±disp]`, `[eip±disp]` | `rip_relative` | Supply `accessed_address` because the instruction length is unknown. |

Supply uppercase register keys. `resolveRegisterValue` tries the exact key and then its counterpart in `POINTER_REG_ALIASES`. Use `0x` prefixes for hexadecimal register **values** because `toNumberAny` first interprets digit-only values as decimal. A missing base value or unsupported operand returns `INVALID_PARAMS`. For a computed register-based address, a disagreement with a numeric `accessed_address` produces a warning.

For register-based accesses, `next_scan_value` equals `struct_base`. Supplying `is_64bit` adds a suggested `scan_type`. Static forms set `is_static` and omit the next value. Module lookup remains a separate operation.

## One-level pointer scan

`scan_pointers_to` uses `getArchInfo().ptrSize` for both the numeric width and alignment. The private scan shares the scan slot with the default scan and `prepare_hook`. An occupied slot returns `BRIDGE_BUSY`. Completing a private scan leaves the default results and named scans in place.

- The value range is `max(1, target - max_offset)` through `target` inclusive. Zero displacement allowance selects exact matching. The filter is `+W-C`.
- The outer `offset` selects a zero-based page of the native found list. Every call starts another scan. The bridge rereads the selected pointers, so changed or unreadable entries can produce indexed errors. These rows count toward `returned`.
- For a successful row, `address` is the storage location, `value` is the pointer read there and the row's `offset` equals `target - value` in bytes. `is_static` means the **storage** falls inside an enumerated module. The module name and numeric `module_offset` are conditional. Revalidate after a restart.

## Chain resolution

`read_pointer_chain` and `validate_pointer_chains` share `resolveChain` in [ce_mcp_bridge.lua](../../MCP_Server/ce_mcp_bridge.lua). Each step reads a pointer at the current address and then adds the offset. The helper attempts one final pointer read. A failed final read can leave `final_value` absent even though the resolved address is valid. Matching compares `final_address` with `target`.

| Public tool | Offset behavior |
|---|---|
| `read_pointer` | The wrapper calls `read_pointer_chain` with `base=address`. Omitted, null or empty offsets become `[0]`. |
| `read_pointer_chain` | An explicit empty list leaves the resolved address at the base. Step zero records that base. |
| `create_pointer_record` | Requires nonempty offsets in traversal order. The Lua handler reverses them for CE's `Offset[0]`, which holds the last offset. |

Validation accepts up to 5,000 chains per call. The result counts matches and unreadable chains. Set `include_misses` to see failed and nonmatching candidates. Preserve the original module-relative bases for later runs. Resolved rows use hexadecimal bases. Unreadable misses retain the supplied base and an error.

## Verification

[Offline Lua tests](../../MCP_Server/test_pointer_parse.lua) load the marked Unit 24 block, supply a formatting helper and stub pointer reads. The [bridge tests](../../MCP_Server/test_bridge_contracts.lua) check pointer width, pagination, module membership, changed rows and preservation of the default scan. The [live suite](../../MCP_Server/test_mcp.py) also checks a chain derived from a running test process. Follow the [testing guide](../development.md#running-tests) before running it.
