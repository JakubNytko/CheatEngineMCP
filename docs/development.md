# Development, Testing & Contribution Guide

This guide covers repository layout, coding conventions, adding new MCP tools, running all test suites, and using the local diagnostic utilities.

---

## Repository Layout

```text
cheatengine-mcp-bridge/
├── .github/workflows/ci.yml           # GitHub Actions CI (Windows/Linux Python + Lua 5.3)
├── pyproject.toml                     # Python package metadata, optional extras & console scripts
├── README.md                          # Project overview & quickstart
├── AGENTS.md                          # Concise AI coding agent entry point
├── CLAUDE.md                          # Detailed architecture & contributor invariants
├── llms.txt                           # Machine-readable repository index for AI agents
├── LICENSE                            # MIT License
├── check-connection.py                # Read-only MCP handshake & CE ping diagnostic CLI
├── bridge-panel.py / bridge-panel.cmd # Local Tkinter diagnostics GUI
├── repair-environment.ps1             # Rebuilds .venv and validates offline MCP startup
├── installed-dependencies.txt        # Windows Python 3.12 dependency snapshot
├── MCP_Server/
│   ├── mcp_cheatengine.py             # Python MCP Server (CEMCPServer, ToolAnnotations, gates)
│   ├── bridge_policy.py               # Profile defaults and overrides shared with diagnostics
│   ├── check_connection.py            # Implementation of both diagnostic entry points
│   ├── bridge_protocol.py             # Shared wire constants, framing & RPC error helpers
│   ├── ce_mcp_bridge.lua              # Self-contained Cheat Engine Lua bridge (v12.0.0)
│   ├── ce_tcp_relay.py                # Windows TCP-to-Named-Pipe relay
│   ├── requirements.txt               # Windows dependencies (mcp, anyio and pywin32)
│   ├── requirements-tcp.txt           # TCP client dependencies (mcp and anyio)
│   ├── test_mcp.py                    # Live Cheat Engine end-to-end test suite
│   ├── test_bridge_contracts.lua      # Offline Lua bridge contracts
│   ├── test_pointer_parse.lua         # Offline Lua unit tests for Unit 24
│   ├── knowledge/
│   │   ├── __init__.py
│   │   ├── registry.py                # Lazy TF-IDF search, tool index & Markdown renderer
│   │   └── topics/*.json              # 10 modular Cheat Engine & Windows topic files
│   └── tests/
│       ├── test_offline_contracts.py  # Security, IPC and relay regression tests
│       ├── test_relay_tls.py          # Real loopback TLS with a simulated pipe
│       ├── test_diagnostic.py         # Diagnostic behavior with synthetic peers
│       ├── test_documentation.py      # Reference links, signatures, examples and wire aliases
│       ├── test_mcp_contracts.py      # Public tool, schema and result contracts
│       ├── fixtures/catalog.json      # Normalized catalog for compatibility checks
│       └── test_stdio_protocol.py     # Raw stdio and negotiation checks
└── docs/                              # Documentation hub and guides
    └── reference/
        ├── MCP_Bridge_Command_Reference.md
        ├── CE_LUA_Documentation.md
        ├── Pointer_Tools_Design.md
        └── AI_Guide_MCP_Server_Implementation.md
```

---

## Adding a New MCP Tool

There is no code generator; `MCP_Server/ce_mcp_bridge.lua` and `MCP_Server/mcp_cheatengine.py` are kept in 1-to-1 parity manually (verified by `test_python_and_lua_1_to_1_parity` in `test_offline_contracts.py`).

### Step-by-Step Checklist

1. **Implement the Lua handler in `MCP_Server/ce_mcp_bridge.lua`:**
   - Declare a global function `function cmd_<name>(params) ... end` inside a unit section marker (`-- >>> BEGIN UNIT-NN <Title> <<<` ... `-- >>> END UNIT-NN <<<`).
   - Do **not** declare `cmd_*` handlers as top-level `local` functions: Cheat Engine's Lua compiler fails once a single chunk exceeds 200 local variables (enforced by `test_top_level_local_count_below_lua_200_limit`).
   - Register `<name> = cmd_<name>` in the `commandHandlers` table.
   - If the tool mutates state or accesses host capabilities, enforce `_checkSecurity(...)` on the Lua side.
   - If the tool allocates long-lived resources (breakpoints, watches, scans, MDLs), add teardown logic to `cleanupZombieState` / `StopMCPBridge`.
2. **Expose the tool in `MCP_Server/mcp_cheatengine.py`:**
   - Add `@mcp.tool() def <name>(...) -> str:` calling `format_result(ce_client.send_command("<name>", {...}))`.
   - Classify the tool in:
     - `_TOOL_GROUPS` (every tool should belong to a group so `CE_MCP_TOOL_GROUPS` stays complete),
     - `_IDEMPOTENT_METHODS` / `_READ_ONLY_TOOLS` (if pure read-only),
     - `_DESTRUCTIVE_TOOLS` (if side-effecting/destructive),
     - `_TOOL_SECURITY_GATES` (if gated by `CE_MCP_PROFILE` / `CE_MCP_ALLOW_*`).
3. **Update documentation:**
   - Add the tool to `docs/tools-and-resources.md` and [the command reference](reference/MCP_Bridge_Command_Reference.md).
4. **Verify:**
   - Review `MCP_Server/tests/fixtures/catalog.json` against the new public schema and preset memberships. The documentation test checks each signature against the Python definition.
   - Run the offline contract suite (`python -m unittest discover -s MCP_Server/tests -v`).
   - Restart Python, reload Lua and follow the live test precautions below.

---

## Coding Conventions

- **Naming:** Python tool name == Lua `commandHandlers` key == `cmd_<name>` minus prefix. Use `snake_case`, verb-first.
- **Return shape:**
  - Success: `{ success = true, ... }`
  - Error: `{ success = false, error = "<message>", error_code = "<UPPER_SNAKE>" }`
- **Addresses:**
  - Output: always hex strings formatted via `toHex()` (e.g., `"0x140001000"`).
  - Input: accept hex strings, symbols, or integers; use `parseHexOrInt()` in Lua (never `tonumber(s, 16)` on `"0x..."` strings).
- **32/64-bit portability:** Always branch on `targetIs64Bit()` / `getArchInfo()` and use `readPointer()` for pointer-sized reads.
- **Pagination:** List-returning commands should accept `offset` and `limit` and return `{ success, total, offset, limit, returned, <key> }`.
- **No `stdout` pollution in Python:** Never call `print()` to `sys.stdout` in `mcp_cheatengine.py`; use `debug_log()` (`sys.stderr`).
- Keep stdio preflight and descriptor isolation in `mcp_contract.py`. The SDK owns serialization and stdout. Prefer public SDK methods and snake_case Python attributes. See the [version and regression notes](mcp-compliance.md#verification-and-release-limits). Serialize with `by_alias=True` when comparing wire fields.
- **Shared wire constants:** Keep `PIPE_NAME` synchronized between `MCP_Server/bridge_protocol.py` and `MCP_Server/ce_mcp_bridge.lua`.

---

## Adding a Custom Built-In Knowledge Topic

The Knowledge Registry (`MCP_Server/knowledge/registry.py`) automatically discovers all `.json` files in `MCP_Server/knowledge/topics/` when the server registers static resources at startup. The search index is built on the first search.

Create `MCP_Server/knowledge/topics/<your_topic>.json` with the following schema:

```json
{
  "id": "my-custom-topic",
  "title": "My Custom Topic Title",
  "category": "cheat-engine",
  "summary": "Concise one-paragraph summary of the topic.",
  "source": {
    "title": "Official Reference Title",
    "url": "https://example.com/reference",
    "publisher": "Publisher Name"
  },
  "tags": ["tag1", "tag2"],
  "related_tools": ["scan_all", "read_pointer_chain"],
  "sections": [
    {
      "id": "overview",
      "title": "Overview",
      "content": "Detailed technical explanation.",
      "key_points": [
        "Actionable bullet point 1",
        "Actionable bullet point 2"
      ]
    }
  ],
  "workflows": [
    {
      "name": "Example Workflow",
      "steps": ["Step 1", "Step 2"]
    }
  ],
  "pitfalls": [
    "Common mistake to avoid."
  ]
}
```

Required top-level fields: `id` (unique), `title`, `category`, `summary`, `source` (`title`, `url`), and `sections` (`id`, `title`, `content`). Restart the server after editing a topic. For a new bundled topic, update the resource fixture, catalog, documented counts and the wheel topic count in CI. Run the offline test suite (`python -m unittest discover -s MCP_Server/tests -v`) to verify the new JSON parses cleanly.

---

## Running Tests

### 1. Offline Contract, Security & TCP Relay Tests (No Cheat Engine Required)

The offline suite covers Python/Lua tool parity, MCP `ToolAnnotations`, security profiles/gates, retry/decoding safety, Lua delimiter balance & `< 200` top-level local count, shared wire constants, TCP relay auth/IPv6/pipe writes, and the Knowledge Registry:

```powershell
python -m unittest discover -s MCP_Server/tests -v
```

The raw stdio suite checks discovery, all four legacy revisions, cache fields, byte framing, error codes, cancellation, fallback and shutdown. It includes a deliberately silent discovery peer and waits through the SDK probe timeout. On Windows, install the development dependencies (`python -m pip install -e ".[windows,dev]"`). The [TLS tests](../MCP_Server/tests/test_relay_tls.py) generate a temporary CA and localhost certificate with `cryptography`, bind only to loopback and replace the pipe exchange with a fixture. Other tests cover the connection cap, authentication timeout, rate limit, pipe framing and live-client pacing.

`MCP_Server/tests/fixtures/catalog.json` records ordered tool names with each input schema and annotation object, preset membership, resource and template MIME types, and prompt arguments. It was normalized from SDK 1.30.0 by dropping generated schema titles and accepting null for 39 optional fields. Review fixture changes against intended API changes. Every string output schema is checked separately. No CE backend is needed.

### 2. Offline MCP Negotiation Check

Verifies `mcp_cheatengine.py` launches cleanly over stdio, negotiates the protocol revision, lists tools and resources, and registers required core tools:

```powershell
python check-connection.py --offline
```

### 3. Offline Lua Unit Tests (Unit 24 Pointer Parser)

Requires a standalone `lua` interpreter on `PATH`:

```powershell
lua MCP_Server/test_pointer_parse.lua
lua MCP_Server/test_bridge_contracts.lua
```

The pointer test extracts Unit 24. The bridge harness simulates CE APIs and exercises the pipe worker during idle and connected shutdown.

### 4. Live Integration Tests (Requires Cheat Engine + Attached Process)

Use a fresh Cheat Engine session and attach only to a disposable test process you control. The suite clears breakpoints, writes scratch memory and creates temporary table entries. Load `MCP_Server/ce_mcp_bridge.lua` and check connectivity first. Verify that `security_policy_match` is true and `ping.process_id` identifies your test process before running the live suite.

```powershell
python check-connection.py
python MCP_Server/test_mcp.py
```

Run the live suite directly on Windows with the relay and other clients stopped. Keep `CE_MCP_TOOL_RATE` in sync with the CE process. The test client spaces every frame, including PID checks and cleanup, at the configured rate (16 per second by default). It retries only the initial pipe open during the short interval when CE replaces the diagnostic connection. It never replays a request.

To verify reload, close the test client and require `StopMCPBridge()` to return true. Reload the Lua file, repeat the diagnostic and confirm the PID and policy again. See [shutdown troubleshooting](troubleshooting-and-security.md) if a worker is still connected.

The diagnostic compares the profile and all eight boolean flags. Missing or malformed policy data is reported as a mismatch. Connectivity and policy agreement are separate results. Under the default `analyze` profile the suite skips Lua execution and kernel probes. A passing run covers only the executed checks.

---

## Continuous Integration (`.github/workflows/ci.yml`)

GitHub Actions runs on pushes to main or master, pull requests and manual dispatch.
- **Python matrix (`windows-latest` & `ubuntu-latest`, Python 3.11 & 3.12):** installs `MCP_Server/requirements.txt` (Windows) or `MCP_Server/requirements-tcp.txt` (Linux), runs `python -m unittest discover -s MCP_Server/tests -v`, checks `python check-connection.py --offline` with the default, `triage` and `readonly` presets, then checks the wheel and installed diagnostic outside the source directory.
- **Lua 5.3 job (`ubuntu-latest`):** installs `lua5.3` and runs `lua5.3 MCP_Server/test_pointer_parse.lua` and `lua5.3 MCP_Server/test_bridge_contracts.lua`.

---

## Local Utility Scripts

| Script | Purpose | Usage |
|---|---|---|
| `check-connection.py` | Read-only MCP handshake and optional CE `ping` check. Respects `CE_MCP_TRANSPORT` (`pipe`/`tcp`), `CE_MCP_TOOL_GROUPS`, and compares Python-side vs Lua-side `security_policy`. | `python check-connection.py [--offline] [--transport pipe\|tcp] [--tool-groups triage]` |
| `bridge-panel.cmd` / `bridge-panel.py` | Local Tkinter GUI for running `check-connection.py`, displaying transport/profile/policy sync status, copying the `dofile(...)` reload snippet, and copying diagnostic JSON reports. Falls back to `py -3`/`python` if `.venv` is absent. | Double-click `bridge-panel.cmd` or run `python bridge-panel.py` |
| `repair-environment.ps1` | Auto-detects Python 3.11+ (`.venv\pyvenv.cfg`, `py -3`, or `PATH`), cleanly rebuilds `.venv` with `--clear`, installs `MCP_Server/requirements.txt`, and runs `check-connection.py --offline`. | `powershell -ExecutionPolicy Bypass -File .\repair-environment.ps1 [-PythonPath <path>]` |
