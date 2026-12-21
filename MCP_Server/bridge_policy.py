"""Python profile defaults and overrides shared by the server and diagnostic."""

from bridge_protocol import parse_bool

_FLAG_ENV_VARS = {
    "allow_memory_write": "CE_MCP_ALLOW_MEMORY_WRITE",
    "allow_shell": "CE_MCP_ALLOW_SHELL",
    "allow_lua_exec": "CE_MCP_ALLOW_LUA_EXEC",
    "allow_injection": "CE_MCP_ALLOW_INJECTION",
    "allow_fs_write": "CE_MCP_ALLOW_FS_WRITE",
    "allow_table_modify": "CE_MCP_ALLOW_TABLE_MODIFY",
    "allow_gui_input": "CE_MCP_ALLOW_GUI_INPUT",
    "allow_kernel": "CE_MCP_ALLOW_KERNEL",
}


_PROFILE_DEFAULTS = {
    "readonly": dict.fromkeys(_FLAG_ENV_VARS, False),
    "analyze": {
        **dict.fromkeys(_FLAG_ENV_VARS, False),
        "allow_memory_write": True,
        "allow_table_modify": True,
    },
    "full": dict.fromkeys(_FLAG_ENV_VARS, True),
}


def parse_profile(raw_value: str | None, log=None) -> str:
    profile = (raw_value or "analyze").strip().lower()
    if profile not in _PROFILE_DEFAULTS:
        if log is not None:
            log(f"Unknown CE_MCP_PROFILE={raw_value!r}; falling back to 'analyze'")
        return "analyze"
    return profile


def resolve_python_security_policy(env, *, log=None):
    """Resolve the supplied environment without importing the MCP server."""
    profile = parse_profile(env.get("CE_MCP_PROFILE"), log)
    policy = {"profile": profile}
    for flag, default in _PROFILE_DEFAULTS[profile].items():
        policy[flag] = parse_bool(env.get(_FLAG_ENV_VARS[flag]), default)
    return policy
