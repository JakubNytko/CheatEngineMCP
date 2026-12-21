"""Read-only MCP handshake and optional CE ping. Does not attach to a process."""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

# Keep the diagnostic shim's existing imports available to callers.
from bridge_policy import (
    _FLAG_ENV_VARS as _FLAG_ENV_VARS,
    _PROFILE_DEFAULTS as _PROFILE_DEFAULTS,
    resolve_python_security_policy,
)
from bridge_protocol import parse_bool as _parse_bool

MCP_DIR = Path(__file__).resolve().parent


def compute_required_tools(raw_groups):
    """Compute required tool names dynamically based on CE_MCP_TOOL_GROUPS."""
    base = {"ping", "search_knowledge"}
    if not raw_groups or not raw_groups.strip():
        return base | {"open_process", "get_process_list", "read_memory", "write_memory"}
    tokens = {g.strip().lower() for g in raw_groups.split(",") if g.strip()}
    if not tokens or "all" in tokens:
        return base | {"open_process", "get_process_list", "read_memory", "write_memory"}
    required = set(base)
    if tokens & {"core", "re", "safe", "triage"}:
        required |= {"open_process", "get_process_list", "read_memory", "write_memory"}
    elif "readonly" in tokens:
        required |= {"get_process_list", "read_memory"}
    return required


def diff_security_policies(py_policy, lua_policy):
    """Report differences in profile and capability flags without coercing types."""
    if not isinstance(lua_policy, dict):
        lua_policy = {}
    diffs = {}
    for key in sorted(py_policy.keys() | lua_policy.keys()):
        if key != "profile" and not key.startswith("allow_"):
            continue
        expected, actual = py_policy.get(key), lua_policy.get(key)
        expected_type = str if key == "profile" else bool
        if type(expected) is not expected_type or type(actual) is not expected_type or expected != actual:
            diffs[key] = {"python": expected, "lua": actual}
    return diffs


def _normalize_transport(raw):
    val = (raw or "pipe").strip().lower()
    if val in ("tcp", "socket"):
        return "tcp"
    return "pipe"


def _load_root_module():
    """Backward-compatible helper returning this module directly."""
    return sys.modules[__name__]


async def diagnose(
    offline=False,
    transport=None,
    host=None,
    port=None,
    profile=None,
    tool_groups=None,
):
    from mcp import Client, StdioServerParameters
    from mcp_types.version import MODERN_PROTOCOL_VERSIONS

    env = dict(os.environ)
    if transport:
        env["CE_MCP_TRANSPORT"] = transport
    if host:
        env["CE_MCP_HOST"] = host
    if port is not None:
        env["CE_MCP_PORT"] = str(port)
    if profile:
        env["CE_MCP_PROFILE"] = profile
    if tool_groups is not None:
        env["CE_MCP_TOOL_GROUPS"] = tool_groups
    env.setdefault("CE_MCP_TIMEOUT", "5")

    active_transport = _normalize_transport(env.get("CE_MCP_TRANSPORT", "pipe"))
    active_groups = env.get("CE_MCP_TOOL_GROUPS", "").strip()
    py_policy = resolve_python_security_policy(env)
    required = compute_required_tools(active_groups)

    params = StdioServerParameters(
        command=sys.executable,
        args=[str(MCP_DIR / "mcp_cheatengine.py")],
        env=env,
    )
    async with asyncio.timeout(25):
        async with Client(params, mode="auto") as session:
            info = session.server_info
            listing = await session.list_tools()
            resources = await session.list_resources()
            names = {tool.name for tool in listing.tools}
            missing = sorted(required - names)
            report = {
                "success": not missing,
                "server": "ready",
                "protocol_version": session.protocol_version,
                "protocol_era": "modern" if session.protocol_version in MODERN_PROTOCOL_VERSIONS else "legacy",
                "server_name": info.name if info else None,
                "server_version": info.version if info else None,
                "transport": active_transport,
                "profile": py_policy["profile"],
                "tool_groups": active_groups or "all",
                "tools": len(names),
                "resources": len(resources.resources),
                "missing_tools": missing,
                "bridge": "not_checked",
                "python_security_policy": py_policy,
            }
            if active_transport == "tcp":
                report["tcp_target"] = f"{env.get('CE_MCP_HOST', '127.0.0.1')}:{env.get('CE_MCP_PORT', '9876')}"
            if not offline and not missing:
                result = await session.call_tool("ping", {})
                parts = [part.text for part in result.content if hasattr(part, "text")]
                raw = "\n".join(parts)
                try:
                    payload = json.loads(raw)
                except (ValueError, TypeError):
                    payload = {"success": False, "error": raw or "Empty ping response"}
                if not isinstance(payload, dict):
                    payload = {"success": False, "error": str(payload)}
                connected = not result.is_error and bool(payload.get("success"))
                report.update(
                    bridge="connected" if connected else "unavailable",
                    ping=payload,
                )
                if connected:
                    lua_policy = payload.get("security_policy")
                    diffs = diff_security_policies(py_policy, lua_policy)
                    report["lua_security_policy"] = lua_policy
                    report["security_policy_match"] = len(diffs) == 0
                    report["security_policy_diffs"] = diffs
                report["success"] = connected
                if not report["success"]:
                    if active_transport == "tcp":
                        report["next_step"] = (
                            "Verify ce_tcp_relay.py is running on Windows, Cheat Engine has "
                            "ce_mcp_bridge.lua loaded, and CE_MCP_HOST/PORT/TOKEN match."
                        )
                    else:
                        report["next_step"] = (
                            "Start Cheat Engine and execute the Lua reload command, then check again."
                        )
            return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Check MCP startup and tools without contacting Cheat Engine",
    )
    parser.add_argument(
        "--transport",
        choices=["pipe", "tcp"],
        default=None,
        help="Override CE_MCP_TRANSPORT (defaults to env or 'pipe')",
    )
    parser.add_argument("--host", default=None, help="Override CE_MCP_HOST for TCP mode")
    parser.add_argument("--port", type=int, default=None, help="Override CE_MCP_PORT for TCP mode")
    parser.add_argument(
        "--profile",
        choices=["readonly", "analyze", "full"],
        default=None,
        help="Override CE_MCP_PROFILE",
    )
    parser.add_argument(
        "--tool-groups",
        default=None,
        help="Override CE_MCP_TOOL_GROUPS (e.g. triage, re, safe, readonly, all)",
    )
    args = parser.parse_args()
    try:
        report = asyncio.run(
            diagnose(
                offline=args.offline,
                transport=args.transport,
                host=args.host,
                port=args.port,
                profile=args.profile,
                tool_groups=args.tool_groups,
            )
        )
    except Exception as exc:
        # A transport task group can wrap the actionable negotiation error.
        while isinstance(exc, BaseExceptionGroup) and len(exc.exceptions) == 1:
            exc = exc.exceptions[0]
        report = {
            "success": False,
            "server": "error",
            "error": str(exc) or type(exc).__name__,
            "next_step": "Check the interpreter, MCP dependencies and server startup logs.",
        }
    print(json.dumps(report, indent=2))
    return 0 if report["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
