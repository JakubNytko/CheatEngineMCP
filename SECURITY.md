# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `12.0.x` | Yes |
| `< 12.0` | No |

## Reporting a Vulnerability

Do not open public GitHub issues for security vulnerabilities or sensitive disclosures.

Please report suspected vulnerabilities privately to the repository maintainer via GitHub Security Advisories (if enabled on the repository) or direct maintainer contact, and include:
- Affected commit/version (`12.0.0`) and transport mode (`pipe` or `tcp`).
- Active `CE_MCP_PROFILE` and any `CE_MCP_ALLOW_*` overrides.
- Minimal reproduction steps using a disposable test process.
- Security impact and trust boundary crossed.

## Security Model Summary

- **Single trusted operator:** One Cheat Engine instance serves one trusted operator; attached process and scan state are shared.
- **Dual-sided capability gates:** `CE_MCP_PROFILE` (`readonly`, `analyze` default, `full`) and `CE_MCP_ALLOW_*` flags are enforced independently in both `MCP_Server/mcp_cheatengine.py` and `MCP_Server/ce_mcp_bridge.lua`.
- **Tool visibility:** `CE_MCP_TOOL_GROUPS` controls exposed tools independently of capability flags. Read-only host metadata and clipboard tools (`read_clipboard`, `file_exists`, `get_file_list`, `get_directory_list`, `get_file_version`, `md5_file`) remain ungated; use `CE_MCP_TOOL_GROUPS=re` or `CE_MCP_TOOL_GROUPS=triage` to omit the `fs` and `gui` groups.
- **Table loading:** When `allow_lua_exec` or `allow_injection` is disabled, `cmd_load_table` inspects `.CT` files for `<LuaScript>` and restricted `<AssemblerScript>` directives and blocks `.cetrainer` files.
- **TCP relay:** Keep `MCP_Server/ce_tcp_relay.py` bound to loopback (`127.0.0.1` / `::1`) whenever possible. Use TLS (`--tls-cert`/`--tls-key`, `CE_MCP_TCP_TLS=1`) and `--token-file` / `CE_MCP_TCP_TOKEN` for non-loopback connections.
