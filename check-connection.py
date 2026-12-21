"""Read-only MCP handshake and optional CE ping. Does not attach to a process.

Thin CLI wrapper delegating to ``MCP_Server/check_connection.py`` so both
``python check-connection.py`` and the installed ``ce-mcp-check`` console script
share the exact same implementation.
"""
from pathlib import Path
import sys

_MCP_DIR = str(Path(__file__).resolve().parent / "MCP_Server")
if _MCP_DIR not in sys.path:
    sys.path.insert(0, _MCP_DIR)

from check_connection import (  # noqa: E402, F401
    _FLAG_ENV_VARS,
    _PROFILE_DEFAULTS,
    _normalize_transport,
    _parse_bool,
    compute_required_tools,
    diagnose,
    diff_security_policies,
    main,
    resolve_python_security_policy,
)

if __name__ == "__main__":
    raise SystemExit(main())
