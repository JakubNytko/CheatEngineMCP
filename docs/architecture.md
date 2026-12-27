# Architecture & System Design

Cheat Engine MCP Bridge is a three-tier system with two IPC boundaries that connects an MCP-compatible AI client to Cheat Engine's Lua engine and target process memory.

---

## High-Level Topology

```mermaid
flowchart TD
    AI["AI Client (Claude, Cursor, Codex, VS Code)"]
    AI <-->|"MCP JSON-RPC 2.0 over stdio (LF-delimited)"| MCP["MCP_Server/mcp_cheatengine.py\n(CEMCPServer + KnowledgeRegistry)"]

    MCP <-->|"Mode 1 (default): Named Pipe\n4-byte LE length + UTF-8 JSON-RPC"| PIPE["\\\\.\\pipe\\CE_MCP_Bridge_v99"]
    MCP <-->|"Mode 2 (optional): TCP Socket\n+ optional auth_token handshake"| RELAY["MCP_Server/ce_tcp_relay.py\n(Windows TCP-to-Pipe Relay)"]
    RELAY <-->|"Named Pipe"| PIPE

    PIPE <--> WORKER

    subgraph CE["Cheat Engine Process (Windows)"]
        subgraph LUA["MCP_Server/ce_mcp_bridge.lua (v12.0.0)"]
            WORKER["PipeWorker Thread\n(Blocking Pipe I/O)"]
            MAIN["CE Main Thread\n(GUI + CE Lua API)"]
            WORKER <-->|"thread.synchronize()"| MAIN
        end
    end

    MAIN -->|"CE Lua API / Hardware DR0-DR3 / DBVM"| TARGET["Target Windows Process (.exe)"]
```

---

## Component Breakdown

### 1. Shared Wire Protocol (`MCP_Server/bridge_protocol.py`)

The server and relay import constants and framing helpers from `bridge_protocol.py`. The server and [diagnostic](../MCP_Server/check_connection.py) share [profile defaults and flag resolution](../MCP_Server/bridge_policy.py). Lua resolves its own policy at load time.

| Constant / Helper | Value / Behavior |
|---|---|
| `PIPE_NAME` | `\\.\pipe\CE_MCP_Bridge_v99` (`_v99` is the wire-protocol version, independent of bridge version `12.0.0`) |
| `DEFAULT_TCP_HOST` / `DEFAULT_TCP_PORT` | `127.0.0.1` / `9876` |
| `MAX_FRAME_SIZE_BYTES` | `32 * 1024 * 1024` (32 MiB cap per frame) |
| `PIPE_CHUNK_SIZE` | `262144` bytes (256 KiB; matches the Lua bridge pipe buffer size) |
| `pack_frame(payload)` | Prepends a 4-byte unsigned little-endian (`<I`) byte-length header |
| `validate_frame_size(size)` | Enforces `1 <= size <= MAX_FRAME_SIZE_BYTES` |
| `parse_bool_env(env_var, default)` | Parses `1`/`true`/`yes` and `0`/`false`/`no` (case-insensitive) |
| `format_rpc_error(err)` | Maps JSON-RPC error objects (`-32700`..`-32603`, `-32000`, `-32001`) to structured `{success: false, error, error_code, rpc_code}` envelopes |

### 2. Python MCP Server (`MCP_Server/mcp_cheatengine.py`)

#### MCP protocol and stdio

The [input adapter](../MCP_Server/mcp_contract.py) checks UTF-8 JSON frames before SDK dispatch. The Python SDK owns LF-delimited stdout on Windows and Unix. See [MCP conformance and migration](mcp-compliance.md) for the version-specific contracts. Third-party imports are redirected to stderr and application logs use stderr. Keep stdout exclusively for protocol messages.

Modern requests provide `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` in `params._meta`. Clients may call `server/discover` or begin with the desired method. Completed results include `resultType` and the bridge identity in `_meta`. The SDK handles malformed metadata (`-32602`) and unsupported versions (`-32022`). Its conservative cache hints are `ttlMs=0` and `cacheScope=private` on discovery, all four catalog lists and resource reads. A legacy client instead performs `initialize` and `notifications/initialized`. Legacy results omit those cache hints.

The SDK handles W3C trace context. The bridge adds no exporter and does not copy trace headers or baggage to audit logs. The MCP client transport stays stdio even when `CE_MCP_TRANSPORT=tcp` selects the internal relay.

#### `CEMCPServer` Server Wrapper
`CEMCPServer` subclasses `MCPServer` and wraps every `@mcp.tool()` registration into an `async def` handler that:
1. **Enforces capability gates** (`_TOOL_SECURITY_GATES`) against the resolved `CE_MCP_PROFILE` + `CE_MCP_ALLOW_*` policy *before* touching IPC.
2. **Attaches MCP `ToolAnnotations`** (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) automatically based on `_READ_ONLY_TOOLS`, `_DESTRUCTIVE_TOOLS`, and `_IDEMPOTENT_METHODS`.
3. **Offloads blocking IPC** via `anyio.to_thread.run_sync(...)` so the async event loop stays responsive.
4. **Normalizes transport exceptions** into structured JSON error envelopes:
   - `BridgeBusyError` -> `error_code: "BRIDGE_BUSY"`
   - `TimeoutError` -> `error_code: "TIMEOUT"`
   - `BridgeResponseError` -> `error_code: "BRIDGE_PROTOCOL_ERROR"`
   - `ConnectionError` -> `error_code: "BRIDGE_UNAVAILABLE"`

#### Shared state and cancellation

One trusted operator owns the CE instance. The bridge lock serializes individual commands. It cannot isolate a sequence of calls from another client's changes to the attached process, default scan or named scans. A persistent scan takes `name` and returns `scan_name`. Reusing the name replaces its state. Both first and subsequent scans wait for completion. The Tasks extension is disabled.

The main-thread timer checks deadlines every 50 ms. Deferred commands keep a single request open while the worker waits outside the synchronized callback. The wire budget is at most 20 seconds and reserves one second of the remaining Python deadline. Use `start_scan` and `poll_scan` for interleaved requests. A canceled client cannot force native termination. On stop, unfinished scans retain a cleanup timer and block replacement until drained. If removal fails repeatedly, close the disposable session and restart CE. No running scan is destroyed to reclaim the slot.

The SDK suppresses responses after cancellation. A worker checks cancellation before writing to CE. An already dispatched command can still finish, so inspect its outcome before retrying.

#### Bridge Clients & Retry Semantics (`CEBridgeClient`)
- **`CENamedPipeBridgeClient`:** Uses Win32 `FILE_FLAG_OVERLAPPED` I/O with `win32event` and 256 KiB chunks so `CE_MCP_TIMEOUT` cleanly cancels stalled operations via `win32file.CancelIo`.
- **`CETcpBridgeClient`:** Connects over TCP (`TCP_NODELAY` enabled) to `ce_tcp_relay.py` and optionally performs a length-prefixed `{"auth_token": "..."}` handshake when `CE_MCP_TCP_TOKEN` is set.
- **Thread-Safe Serialization & ID Verification:** Requests are serialized under `self._lock`, assigned monotonically increasing JSON-RPC `id`s, and validated against the response `id`.
- **Non-Destructive Retry Policy:** `send_command` retries **at most once** only when:
  - A stale pipe/socket fails *before* the request write finishes (`not write_completed`), **or**
  - The method is explicitly in `_IDEMPOTENT_METHODS` (86 tools including two local knowledge tools) and the transport drops during read.
  - **Never retried:** timeouts, protocol/UTF-8/JSON/size errors (`BridgeResponseError`), or mutating commands after the write completes.

### 3. Optional TCP Relay (`MCP_Server/ce_tcp_relay.py`)

Runs on Windows alongside Cheat Engine when `mcp_cheatengine.py` cannot open `\\.\pipe\CE_MCP_Bridge_v99` directly (e.g., WSL, Docker, Linux/macOS host, or remote VM):
- Forwards identical 4-byte length-prefixed frames between TCP and the Windows named pipe.
- Supports both IPv4 and IPv6 addresses (`_resolve_address_family`).
- Multiple clients can connect. Each request waits up to five seconds for `_ACTIVE_SESSION_LOCK`, held for one pipe exchange. A lock timeout returns `-32000` (`BRIDGE_BUSY`). The relay releases the lock before sending the TCP response.
- Refuses to bind to non-loopback addresses without `--token` / `--token-file` / `CE_MCP_TCP_TOKEN` unless `--allow-unauthenticated` is explicitly passed.
- Auth handshake has a 5-second timeout (`AUTH_TIMEOUT_SECONDS = 5.0`); idle connections disconnect after `--idle-timeout` seconds (default `120`, `0` disables).

### 4. Cheat Engine Lua Bridge (`MCP_Server/ce_mcp_bridge.lua`)

A single self-contained Lua script with an embedded pure-Lua JSON codec, executed inside Cheat Engine:

- **Main-Thread Safety (`PipeWorker` + `thread.synchronize`):** A dedicated `PipeWorker` thread owns blocking `pipe.acceptConnection()` and `pipe.readBytes()` calls outside the GUI thread. Only this worker destroys its pipe. Shutdown wakes an idle accept by connecting and closing without a command. An active client must disconnect before replacement can proceed. Long handlers can still block the GUI. The worker decodes each request and encodes the response. It calls handlers on the main thread via `thread.synchronize`. Connection logging also runs synchronously on the main thread so the callback completes before the next pipe read.
- **Safe Reloading & Zombie Cleanup:** Executing `ce_mcp_bridge.lua` invokes `_G.__CE_MCP_BRIDGE_STOP` / `StopMCPBridge` at the very top of the file *before* allocating a new `serverState`. Cleanup tears down active worker threads, pipe handles, hardware breakpoints (`hw_bp_slots`), DBVM watches (`active_watches`), scan objects (`scan_memscan`, `scan_foundlist`), and kernel MDL handles (`mapped_memory_mdl`).
- **Global Handler Functions:** All `cmd_*` handlers are declared as global functions (not top-level `local`s) and registered in `commandHandlers` to stay below Cheat Engine's Lua 200-local-variable chunk compilation limit.
- **Universal 32/64-bit Support:** Helper functions (`getArchInfo()`, `captureRegisters()`, `captureStack()`, `readPointer()`) branch dynamically on `targetIs64Bit()` so commands work identically on x86 and x64 targets.
- **Dual-Sided Security Policy:** Reads `CE_MCP_SECURITY` (global Lua table) and `CE_MCP_PROFILE` / `CE_MCP_ALLOW_*` environment variables at load time. Active flags are reported in `ping().security_policy`.

### 5. Built-In Knowledge Registry (`MCP_Server/knowledge/`)

A standard-library reference engine (`KnowledgeRegistry` in `MCP_Server/knowledge/registry.py`):
- Loads structured `.json` topic files from `MCP_Server/knowledge/topics/` (10 built-in topics covering Cheat Engine workflows and Windows memory/debugging internals).
- Server startup lists the topics to register static resources. The registry builds its weighted TF-IDF index on the first search.
- Exposed locally in Python (zero CE pipe IPC, works offline) via:
  - **MCP Tools:** `search_knowledge` and `get_knowledge_topic`.
  - **MCP Resources & Templates:** `ce://knowledge/index`, `ce://knowledge/topic/{topic_id}`, `ce://knowledge/category/{category}`, `ce://knowledge/tool/{tool_name}`, plus concrete static `ce://knowledge/topic/<id>` entries registered for `resources/list`.

---

## Wire Protocol Details

Each message over the Named Pipe or TCP relay is a length-prefixed UTF-8 JSON-RPC 2.0 frame:

```text
+---------------------------+----------------------------------------+
| 4-byte uint32 LE (length) | UTF-8 JSON-RPC 2.0 payload (<= 32 MiB) |
+---------------------------+----------------------------------------+
```

**Request:**
```json
{"jsonrpc": "2.0", "method": "read_integer", "params": {"address": "0x140001000", "type": "dword"}, "id": 1}
```

**Success Response:**
```json
{"jsonrpc": "2.0", "result": {"success": true, "address": "0x140001000", "type": "dword", "value": 100}, "id": 1}
```

**Application Error Response:**
```json
{"jsonrpc": "2.0", "result": {"success": false, "error": "Invalid address", "error_code": "INVALID_ADDRESS"}, "id": 1}
```
