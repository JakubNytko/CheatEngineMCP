"""Shared wire-protocol constants and framing helpers for the CE MCP Bridge.

Used by both ``mcp_cheatengine.py`` and ``ce_tcp_relay.py`` so pipe names,
frame size limits, chunk sizes, and JSON-RPC error envelopes stay unified.
"""

from __future__ import annotations

import os
import struct
from typing import Any

PIPE_NAME = r"\\.\pipe\CE_MCP_Bridge_v99"
DEFAULT_TCP_HOST = "127.0.0.1"
DEFAULT_TCP_PORT = 9876
MAX_FRAME_SIZE_BYTES = 32 * 1024 * 1024
PIPE_CHUNK_SIZE = 262144  # 256 KB (matches Lua bridge pipe buffer size)

RPC_ERROR_CODE_MAP: dict[int, str] = {
    -32700: "PARSE_ERROR",
    -32600: "INVALID_REQUEST",
    -32601: "METHOD_NOT_FOUND",
    -32602: "INVALID_PARAMS",
    -32603: "INTERNAL_ERROR",
    -32000: "BRIDGE_BUSY",
    -32001: "UNAUTHORIZED",
}

_TRUE_VALUES = frozenset({"1", "true", "yes"})
_FALSE_VALUES = frozenset({"0", "false", "no"})


def pack_frame(payload: bytes) -> bytes:
    """Prefix a raw UTF-8 payload with its 4-byte little-endian length header."""
    return struct.pack("<I", len(payload)) + payload


def validate_frame_size(size: int, direction: str = "frame", exc_type: type[Exception] = ConnectionError) -> None:
    """Validate that a wire frame size is within 1..MAX_FRAME_SIZE_BYTES."""
    if size <= 0 or size > MAX_FRAME_SIZE_BYTES:
        raise exc_type(
            f"{direction} frame invalid size: {size} bytes "
            f"(expected 1..{MAX_FRAME_SIZE_BYTES} bytes)."
        )


def parse_bool_env(env_var: str, default: bool) -> bool:
    """Parse a boolean environment variable consistently across security gates."""
    return parse_bool(os.environ.get(env_var), default)


def parse_bool(raw: str | None, default: bool) -> bool:
    """Parse a flag from either a diagnostic snapshot or the live environment."""
    norm = str(raw).strip().lower()
    if norm in _TRUE_VALUES:
        return True
    if norm in _FALSE_VALUES:
        return False
    return default


def format_rpc_error(err: Any) -> dict[str, Any]:
    """Convert a JSON-RPC error object into the bridge's structured error envelope."""
    if isinstance(err, dict):
        msg = err.get("message")
        rpc_code = err.get("code")
        if type(rpc_code) is not int:
            rpc_code = None
        error_code = RPC_ERROR_CODE_MAP.get(rpc_code, "INTERNAL_ERROR")
        payload: dict[str, Any] = {
            "success": False,
            "error": msg if error_code != "INTERNAL_ERROR" and isinstance(msg, str) else "Internal bridge error",
            "error_code": error_code,
        }
        if rpc_code is not None:
            payload["rpc_code"] = rpc_code
        return payload
    return {"success": False, "error": "Internal bridge error", "error_code": "INTERNAL_ERROR"}
