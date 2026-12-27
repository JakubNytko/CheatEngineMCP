# Cheat Engine MCP Bridge documentation

## Set up and use the bridge

| Task | Guide |
|---|---|
| Install the server, load Lua, configure a client and verify the connection | [Getting started](getting-started.md) |
| Connect a TCP client to the Windows host | [Relay setup](workflows.md#5-using-the-tcp-relay-wsl-containers-remote-hosts) |
| Choose a profile, filter tools or look up relay options | [Configuration](configuration.md) |
| Work with scans, pointers, structures and tables | [Workflows](workflows.md) |
| Migrate clients and review the 14 audit findings | [MCP conformance and migration](mcp-compliance.md) |
| Diagnose startup, policy and transport failures | [Troubleshooting and security](troubleshooting-and-security.md) |

## Look up a tool

- [Tools and resources](tools-and-resources.md) groups the 191 tools by capability and lists prompts, resources and wire aliases.
- [Command reference](reference/MCP_Bridge_Command_Reference.md) lists arguments, defaults, result fields and selected examples.
- [Cheat Engine Lua API](reference/CE_LUA_Documentation.md) provides the offline CE 7.7 binding reference.

## Develop and test

- [Architecture](architecture.md) covers stdio, IPC, retries, Lua threading and the knowledge registry.
- [Development](development.md) covers the repository layout, adding tools and topics, and offline and live checks.
- [Bridge source map](reference/AI_Guide_MCP_Server_Implementation.md) connects tool contracts to their implementation and tests.
- [Pointer analysis design](reference/Pointer_Tools_Design.md) explains operand parsing, one-level scans and chain validation.
- [Agent instructions](../AGENTS.md), [contributor rules](../CLAUDE.md) and the [repository index](../llms.txt) describe the working conventions.
