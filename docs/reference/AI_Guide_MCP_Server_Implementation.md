# MCP bridge source map

Use this folder to check a tool contract, a CE binding or pointer semantics against the implementation. For setup, configuration, architecture and workflows, start with the [documentation hub](../README.md). The server reads its searchable topics from [the knowledge registry](../../MCP_Server/knowledge/registry.py). It does not load these Markdown files at runtime.

## Choose a reference

| Question | Reference | Authoritative source |
|---|---|---|
| Which arguments and results belong to a tool? | [Command reference](MCP_Bridge_Command_Reference.md) | Decorated functions in [the Python server](../../MCP_Server/mcp_cheatengine.py) and the corresponding handlers in [the Lua bridge](../../MCP_Server/ce_mcp_bridge.lua) |
| What does CE expose to Lua? | [Cheat Engine 7.7 Lua API](CE_LUA_Documentation.md) | The installed build's `celua.txt` and the bridge's runtime checks |
| How are operands, offsets and matches interpreted? | [Pointer analysis design](Pointer_Tools_Design.md) | `parseMemoryOperand`, `resolveChain` and `cmd_scan_pointers_to` in the Lua bridge |

## Trace a call through version 12.0.0

1. **Discovery.** In Python, `CEMCPServer.tool` registers tools according to `_resolve_allowed_tools`. Full discovery exposes 191 tools. `search_knowledge` and `get_knowledge_topic` run locally. The remaining 189 have Lua handlers. The 196 entries in `commandHandlers` include [seven wire aliases](../tools-and-resources.md#lua-side-command-aliases-7-entries).
2. **Policy.** Compare `_TOOL_SECURITY_GATES`, [Python profile defaults](../../MCP_Server/bridge_policy.py) and Lua's `BRIDGE_SECURITY` and `_checkSecurity`. `ping` reports the Lua policy. Discovery groups and annotation hints do not authorize a call.
3. **Dispatch.** Follow the wrapper's actual `send_command` call. For example, MCP `read_pointer` sends `read_pointer_chain`. `CEBridgeClient.send_command` serializes exchanges over the Windows pipe or [TCP relay](../../MCP_Server/ce_tcp_relay.py). [bridge_protocol.py](../../MCP_Server/bridge_protocol.py) defines `\\.\pipe\CE_MCP_Bridge_v99` and the 32 MiB frame limit. The four-byte little-endian prefix counts the UTF-8 JSON payload. MCP clients use stdio.
4. **Execution.** `PipeWorker` handles pipe I/O and calls `ops.dispatch` through `thread.synchronize`. The main thread runs CE handlers. `ops.tick` advances deferred jobs and expires owned resources. A deferred reply occupies its exchange. `start_scan` returns an ID so other calls can proceed between polls.
5. **Results.** Check the handler and any shared completion helper, then `ops.normalize` and Python's `_tool_result`. A top-level `success=false` sets MCP `isError`. A successful batch may still contain failed rows. See [error handling](MCP_Bridge_Command_Reference.md#31-error-codes--handling).

## Check a change

- [Documentation tests](../../MCP_Server/tests/test_documentation.py) compare signatures with Python, validate example arguments against the [catalog fixture](../../MCP_Server/tests/fixtures/catalog.json) and check the alias table. [MCP contract tests](../../MCP_Server/tests/test_mcp_contracts.py) compare that fixture with SDK discovery.
- [Lua bridge tests](../../MCP_Server/test_bridge_contracts.lua) use mock CE objects and clocks. [Pointer tests](../../MCP_Server/test_pointer_parse.lua) exercise operand parsing and chain resolution. Follow the [testing guide](../development.md#running-tests) for commands.
- Before a live test, disable **Edit → Settings → Extra → Query memory region routines** in CE. Use an isolated session, an empty table and a verified disposable target. [test_mcp.py](../../MCP_Server/test_mcp.py) writes memory. If `StopMCPBridge()` returns false, wait for cleanup before reloading. Restart the isolated CE session if cleanup cannot be verified.
