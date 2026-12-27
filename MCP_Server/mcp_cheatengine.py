import atexit
import functools
import itertools
import json
import logging
import math
import os
import re
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
import traceback
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout, suppress
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

# Third-party import diagnostics must never enter the stdio protocol stream.
with redirect_stdout(sys.stderr):
    import anyio
    from mcp import MCPError, types
    from jsonschema import Draft202012Validator
    from referencing import Registry
    from mcp.server import MCPServer
    from mcp_contract import LEGACY, ToolBudget, checked_stdio, validate_request, workflow
    from mcp.server.mcpserver.exceptions import ResourceNotFoundError, ToolError, UnexpectedToolError
    from mcp.types import ToolAnnotations

    try:
        import win32file
        import win32event
        import winerror
        import pywintypes
    except ImportError:
        win32file = win32event = winerror = pywintypes = None

from bridge_policy import (
    _FLAG_ENV_VARS,
    _PROFILE_DEFAULTS as _PROFILE_DEFAULTS,
    parse_profile,
    resolve_python_security_policy,
)
from bridge_protocol import (
    DEFAULT_TCP_HOST,
    DEFAULT_TCP_PORT,
    MAX_FRAME_SIZE_BYTES as MAX_RESPONSE_SIZE_BYTES,
    PIPE_CHUNK_SIZE,
    PIPE_NAME,
    format_rpc_error as _format_rpc_error,
    pack_frame,
    parse_bool_env as _parse_bool_env,
    validate_frame_size,
)
from knowledge import get_registry as get_knowledge_registry

# Structured logger - always writes to stderr, never corrupts MCP stdout
_logger = logging.getLogger("mcp_cheatengine")
if not _logger.handlers:
    _stderr_handler = logging.StreamHandler(sys.stderr)
    _stderr_handler.setFormatter(
        logging.Formatter("%(asctime)s [MCP CE] %(levelname)s %(message)s", datefmt="%Y-%m-%dT%H:%M:%S")
    )
    _logger.addHandler(_stderr_handler)
_logger.setLevel(getattr(logging, os.environ.get("CE_MCP_LOG_LEVEL", "INFO").upper(), logging.INFO))
_logger.propagate = False


def debug_log(msg):
    _logger.info("%s", msg)

# Helper to format results as proper JSON strings for MCP tools
def format_result(result):
    """Format CE Bridge result as a proper JSON string for AI consumption."""
    if isinstance(result, dict):
        return json.dumps(result, indent=None, ensure_ascii=False)
    elif isinstance(result, str):
        return result  # Already a string
    else:
        return json.dumps(result)

# ============================================================================
# CONFIGURATION
# ============================================================================

# Bridge wire protocol endpoint (shared constants imported from bridge_protocol)
MCP_SERVER_NAME = "cheatengine"
try:
    MCP_SERVER_VERSION = version("cheatengine-mcp-bridge")
except PackageNotFoundError:
    MCP_SERVER_VERSION = "12.0.0"  # Running directly from the source tree.


def _parse_timeout_seconds(raw_value):
    """Parse CE_MCP_TIMEOUT seconds; <=0 disables timeout."""
    if raw_value is None:
        return 30.0
    try:
        timeout = float(raw_value)
    except (TypeError, ValueError):
        return 30.0
    if not math.isfinite(timeout):
        return 30.0
    if timeout <= 0:
        return None
    return timeout


CE_MCP_TIMEOUT_SECONDS = _parse_timeout_seconds(os.environ.get("CE_MCP_TIMEOUT"))


def _parse_transport(raw_value):
    """Parse CE_MCP_TRANSPORT; defaults to Windows named pipe."""
    transport = (raw_value or "pipe").strip().lower()
    aliases = {
        "named_pipe": "pipe",
        "named-pipe": "pipe",
        "np": "pipe",
        "socket": "tcp",
    }
    transport = aliases.get(transport, transport)
    if transport not in {"pipe", "tcp"}:
        raise ValueError("CE_MCP_TRANSPORT must be 'pipe' or 'tcp'.")
    return transport


def _parse_tcp_port(raw_value):
    """Parse CE_MCP_PORT as a TCP port number."""
    if raw_value is None or str(raw_value).strip() == "":
        return DEFAULT_TCP_PORT
    try:
        port = int(raw_value)
    except (TypeError, ValueError) as exc:
        raise ValueError("CE_MCP_PORT must be an integer TCP port.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("CE_MCP_PORT must be between 1 and 65535.")
    return port


CE_MCP_TRANSPORT = _parse_transport(os.environ.get("CE_MCP_TRANSPORT"))
CE_MCP_HOST = os.environ.get("CE_MCP_HOST", DEFAULT_TCP_HOST).strip() or DEFAULT_TCP_HOST
CE_MCP_PORT = _parse_tcp_port(os.environ.get("CE_MCP_PORT"))
CE_MCP_TCP_TOKEN = os.environ.get("CE_MCP_TCP_TOKEN", "").strip()
CE_MCP_TCP_TLS = _parse_bool_env("CE_MCP_TCP_TLS", False)
CE_MCP_TCP_CA = os.environ.get("CE_MCP_TCP_CA", "").strip()
CE_MCP_TOOL_GROUPS = os.environ.get("CE_MCP_TOOL_GROUPS", "").strip()


def _parse_profile(raw_value: str | None) -> str:
    """Compatibility wrapper for callers parsing a profile directly."""
    return parse_profile(raw_value, debug_log)


def _resolve_security_policy() -> dict:
    return resolve_python_security_policy(os.environ, log=debug_log)


def _check_capability_gate(env_var: str, feature_name: str, default_enabled: bool | None = None, flag_name: str | None = None):
    """Enforce profile-based and env-var capability gates consistently across tool families."""
    policy = _resolve_security_policy()
    if flag_name and flag_name in policy:
        enabled = policy[flag_name]
    else:
        # Infer flag from env_var if available, else fall back to legacy default_enabled
        inferred = next((k for k, v in _FLAG_ENV_VARS.items() if v == env_var), None)
        if inferred is not None:
            enabled = policy[inferred]
        else:
            enabled = _parse_bool_env(env_var, True if default_enabled is None else default_enabled)
    if not enabled:
        return json.dumps({
            "success": False,
            "error": (
                f"{feature_name} disabled (CE_MCP_PROFILE={policy['profile']}). "
                f"Set {env_var}=1 (or CE_MCP_PROFILE=full) in both the MCP server and Cheat Engine environments to enable."
            ),
            "error_code": "PERMISSION_DENIED",
        })
    return None


_EMBEDDED_LUA_RE = re.compile(r"\{\s*\$lua|luacall\s*\(", re.IGNORECASE)
_EMBEDDED_INJECTION_RE = re.compile(
    r"\{\s*\$ccode\b|\{\s*\$c\b|loadlibrary\s*\(|createthreadandwait\s*\(|createthread\s*\(|loadbinary\s*\(",
    re.IGNORECASE,
)


def _check_embedded_lua_gate(script: str | None):
    """Block AutoAssembler {$lua}/{$luacode}/LuaCall blocks unless allow_lua_exec is enabled."""
    if _EMBEDDED_LUA_RE.search(script or ""):
        return _check_capability_gate(
            "CE_MCP_ALLOW_LUA_EXEC",
            "AutoAssembler {$lua}/LuaCall execution",
            flag_name="allow_lua_exec",
        )
    return None


def _check_auto_assemble_directives(script: str | None):
    """Block embedded Lua and injection directives ({$c}, loadlibrary, createthread, loadbinary)."""
    blocked = _check_embedded_lua_gate(script)
    if blocked:
        return blocked
    if _EMBEDDED_INJECTION_RE.search(script or ""):
        return _check_capability_gate(
            "CE_MCP_ALLOW_INJECTION",
            "AutoAssembler {$c}/loadlibrary/createthread/loadbinary execution",
            flag_name="allow_injection",
        )
    return None


# Local Python-native tools (do not require Cheat Engine pipe IPC)
_LOCAL_TOOLS = frozenset({"search_knowledge", "get_knowledge_topic"})

# Pure read-only methods safe to retry once on a transport drop even after write
_IDEMPOTENT_METHODS = _LOCAL_TOOLS | frozenset({
    "batch_read", "poll_scan",
    "ping", "get_process_info", "enum_modules", "get_thread_list",
    "get_symbol_address", "get_address_info", "get_rtti_classname",
    "read_memory", "read_integer", "read_string", "read_pointer",
    "read_pointer_chain", "analyze_pointer_access", "validate_pointer_chains",
    "checksum_memory", "get_scan_results", "aob_scan", "search_string",
    "generate_signature", "get_memory_regions", "enum_memory_regions_full",
    "disassemble", "get_instruction_info", "find_function_boundaries",
    "analyze_function", "find_references", "find_call_references",
    "dissect_structure", "inspect_address", "diff_instances",
    "list_breakpoints", "get_physical_address",
    "dbk_get_cr0", "dbk_get_cr3", "dbk_get_cr4", "read_process_memory_cr3",
    "get_physical_address_cr3", "assemble_instruction", "auto_assemble_check",
    "generate_api_hook_script", "generate_code_injection_script",
    "get_global_variable", "in_main_thread", "file_exists", "get_file_list",
    "get_directory_list", "get_temp_folder", "get_file_version",
    "read_clipboard", "get_structure_by_name", "get_structure_elements",
    "export_structure_to_xml", "get_address_list", "get_memory_record",
    "get_memory_record_value", "get_pixel", "get_mouse_pos",
    "is_key_pressed", "get_screen_info", "find_window",
    "get_window_caption", "get_window_class_name", "get_window_process_id",
    "aob_scan_unique", "aob_scan_module", "aob_scan_module_unique",
    "persistent_scan_get_results", "compare_memory", "md5_memory", "md5_file",
    "enum_registered_symbols", "get_symbol_info", "get_module_size",
    "debug_get_context", "debug_get_xmm_pointer", "debug_get_last_branch_record",
    "debug_is_debugging", "debug_get_current_debugger_interface",
    "get_memory_protection", "get_process_list", "get_processid_from_name",
    "get_foreground_process", "get_opened_process_id", "get_opened_process_handle",
})

# Non-destructive read-only tools for MCP ToolAnnotations (exclude queries that can consume buffered events)
_READ_ONLY_TOOLS = _IDEMPOTENT_METHODS | frozenset({
    "sample_addresses",
    "scan_pointers_to", "prepare_hook", "export_table_xml",
})

# Destructive / side-effecting tools for MCP ToolAnnotations
_DESTRUCTIVE_TOOLS = frozenset({
    "start_scan", "scan_all", "next_scan", "get_breakpoint_hits", "poll_dbvm_watch",
    "write_integer", "write_memory", "write_string", "write_process_memory_cr3",
    "dbk_writes_ignore_write_protection", "auto_assemble", "set_memory_record_value",
    "set_memory_record_active",
    "copy_memory", "read_region_from_file", "map_view_of_section",
    "allocate_memory", "free_memory", "allocate_shared_memory",
    "set_memory_protection", "full_access", "allocate_kernel_memory",
    "map_memory", "unmap_memory", "create_section",
    "debug_set_context", "debug_break_thread", "pause_process",
    "remove_breakpoint", "clear_all_breakpoints", "persistent_scan_destroy",
    "evaluate_lua", "create_thread", "queue_to_main_thread", "set_global_variable",
    "run_command", "shell_execute", "create_process",
    "delete_file", "write_region_to_file", "save_table", "load_table", "write_clipboard",
    "inject_dll", "inject_dotnet_dll", "execute_code", "execute_code_ex",
    "execute_method", "execute_code_local", "execute_code_local_ex",
    "compile_c_code", "compile_cs_code", "delete_structure",
    "delete_memory_record", "delete_all_registered_symbols", "unregister_symbol",
    "set_mouse_pos", "key_down", "key_up", "do_key_press", "send_window_message",
    "show_message", "input_query", "show_selection_list",
})

# Central capability gates enforced on Python side before IPC
_TOOL_SECURITY_GATES = {
    # allow_memory_write
    "write_integer": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory writing"),
    "write_memory": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory writing"),
    "write_string": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory writing"),
    "write_process_memory_cr3": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "CR3 memory writing"),
    "dbk_writes_ignore_write_protection": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "DBK write-protection bypass"),
    "auto_assemble": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "AutoAssembler execution"),
    "set_memory_record_value": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Setting memory record values"),
    "set_memory_record_active": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Toggling memory record active state"),
    "copy_memory": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory copying"),
    "read_region_from_file": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Writing file contents into process memory"),
    "map_view_of_section": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Mapping memory sections"),
    "allocate_memory": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Memory allocation"),
    "free_memory": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Freeing memory"),
    "allocate_shared_memory": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Shared memory allocation"),
    "set_memory_protection": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Changing memory protection"),
    "full_access": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Changing memory protection"),
    "allocate_kernel_memory": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Kernel memory allocation"),
    "debug_set_context": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Modifying thread register context"),
    "pause_process": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Pausing target process"),
    "debug_break_thread": ("allow_memory_write", "CE_MCP_ALLOW_MEMORY_WRITE", "Breaking target thread"),
    # allow_table_modify
    "load_table": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Loading cheat tables"),
    "delete_memory_record": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Deleting memory records"),
    "delete_structure": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Deleting structures"),
    "delete_all_registered_symbols": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Deleting registered symbols"),
    "set_global_variable": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Modifying CE Lua globals"),
    "create_memory_record": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating memory records"),
    "create_pointer_record": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating pointer records"),
    "create_script_record": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating script records"),
    "create_group_header": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating group headers"),
    "create_structure": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Creating structures"),
    "add_element_to_structure": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Modifying structures"),
    "register_symbol": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Registering symbols"),
    "unregister_symbol": ("allow_table_modify", "CE_MCP_ALLOW_TABLE_MODIFY", "Unregistering symbols"),
    # allow_gui_input
    "set_mouse_pos": ("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "GUI mouse automation"),
    "key_down": ("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "GUI keyboard automation"),
    "key_up": ("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "GUI keyboard automation"),
    "do_key_press": ("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "GUI keyboard automation"),
    "send_window_message": ("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Sending Win32 window messages"),
    "write_clipboard": ("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Writing host clipboard"),
    "show_message": ("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Showing modal CE dialogs"),
    "input_query": ("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Showing modal CE dialogs"),
    "show_selection_list": ("allow_gui_input", "CE_MCP_ALLOW_GUI_INPUT", "Showing modal CE dialogs"),
    # allow_kernel
    "map_memory": ("allow_kernel", "CE_MCP_ALLOW_KERNEL", "Kernel/physical memory mapping"),
    "unmap_memory": ("allow_kernel", "CE_MCP_ALLOW_KERNEL", "Kernel/physical memory unmapping"),
    "create_section": ("allow_kernel", "CE_MCP_ALLOW_KERNEL", "Creating Windows shared sections"),
    # allow_shell
    "run_command": ("allow_shell", "CE_MCP_ALLOW_SHELL", "Shell execution"),
    "shell_execute": ("allow_shell", "CE_MCP_ALLOW_SHELL", "Shell execution"),
    "create_process": ("allow_shell", "CE_MCP_ALLOW_SHELL", "Process creation"),
    # allow_lua_exec
    "evaluate_lua": ("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Lua execution"),
    "create_thread": ("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Lua thread execution"),
    "queue_to_main_thread": ("allow_lua_exec", "CE_MCP_ALLOW_LUA_EXEC", "Queued Lua execution"),
    # allow_injection
    "inject_dll": ("allow_injection", "CE_MCP_ALLOW_INJECTION", "Code injection/execution"),
    "inject_dotnet_dll": ("allow_injection", "CE_MCP_ALLOW_INJECTION", "Code injection/execution"),
    "execute_code": ("allow_injection", "CE_MCP_ALLOW_INJECTION", "Code injection/execution"),
    "execute_code_ex": ("allow_injection", "CE_MCP_ALLOW_INJECTION", "Code injection/execution"),
    "execute_method": ("allow_injection", "CE_MCP_ALLOW_INJECTION", "Code injection/execution"),
    "execute_code_local": ("allow_injection", "CE_MCP_ALLOW_INJECTION", "Code injection/execution"),
    "execute_code_local_ex": ("allow_injection", "CE_MCP_ALLOW_INJECTION", "Code injection/execution"),
    "compile_c_code": ("allow_injection", "CE_MCP_ALLOW_INJECTION", "C code compilation"),
    "compile_cs_code": ("allow_injection", "CE_MCP_ALLOW_INJECTION", "C# code compilation"),
    # allow_fs_write
    "delete_file": ("allow_fs_write", "CE_MCP_ALLOW_FS_WRITE", "File deletion"),
    "write_region_to_file": ("allow_fs_write", "CE_MCP_ALLOW_FS_WRITE", "Writing memory regions to disk"),
    "save_table": ("allow_fs_write", "CE_MCP_ALLOW_FS_WRITE", "Saving cheat tables"),
}


class BridgeResponseError(ConnectionError):
    """Protocol/response error after the request was sent (must NEVER trigger a blind retry)."""


class BridgeBusyError(ConnectionError):
    """Bridge client lock wait timed out because another IPC command is in flight."""


# ============================================================================
# BRIDGE CLIENTS
# ============================================================================

_DEFERRED = frozenset({
    "scan_all", "next_scan", "sample_addresses", "trace_access_once",
    "prepare_hook", "scan_pointers_to",
})


class CEBridgeClient:
    def __init__(self):
        self.timeout_seconds = CE_MCP_TIMEOUT_SECONDS
        self._lock = threading.Lock()
        self._id_counter = itertools.count(1)

    @property
    def connected(self):
        raise NotImplementedError

    def connect(self):
        raise NotImplementedError

    def _write_frame(self, req_json, deadline, method):
        raise NotImplementedError

    def _read_exact(self, size, deadline, method):
        raise NotImplementedError

    def _read_response(self, deadline, method):
        """Read and parse one length-prefixed JSON-RPC response frame."""
        resp_header_buffer = self._read_exact(4, deadline, method)
        resp_len = struct.unpack('<I', resp_header_buffer)[0]
        validate_frame_size(resp_len, "response", exc_type=BridgeResponseError)
        resp_body_buffer = self._read_exact(resp_len, deadline, method)
        return self._decode_response(resp_header_buffer, resp_body_buffer)

    def _exchange_once(self, req_json, deadline, method):
        self._write_frame(req_json, deadline, method)
        return self._read_response(deadline, method)

    def _make_deadline(self):
        return (
            time.monotonic() + self.timeout_seconds
            if self.timeout_seconds is not None
            else None
        )

    def _endpoint_description(self):
        return "Cheat Engine Bridge"

    def _communication_error(self, error):
        return error

    def _decode_response(self, resp_header_buffer, resp_body_buffer):
        resp_len = struct.unpack('<I', resp_header_buffer)[0]
        if resp_len > MAX_RESPONSE_SIZE_BYTES:
            raise BridgeResponseError(f"Response too large: {resp_len} bytes")
        try:
            text = resp_body_buffer.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise BridgeResponseError(f"Invalid UTF-8 received from CE: {exc}") from exc
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise BridgeResponseError("Invalid JSON received from CE") from exc

    def _remaining_timeout(self, deadline, method):
        if deadline is None:
            return None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"Command '{method}' timed out after {self.timeout_seconds:g}s (CE_MCP_TIMEOUT)."
            )
        return remaining

    def send_command(self, method, params=None):
        """Send command to CE Bridge with thread safety, bounded lock wait, ID verification, and non-destructive reconnect.

        Retries at most once ONLY when:
        - A stale connection fails while writing the request (before CE executes it), OR
        - The command is explicitly idempotent/read-only and the transport drops during read.
        Never retries timeouts, malformed/oversized responses, or mutating commands post-write.
        """
        deadline = self._make_deadline()
        if deadline is None:
            acquired = self._lock.acquire()
        else:
            wait_secs = max(0.0, deadline - time.monotonic())
            acquired = self._lock.acquire(timeout=wait_secs)
        if not acquired:
            _logger.warning("method=%s status=BRIDGE_BUSY reason=lock_timeout", method)
            raise BridgeBusyError(
                f"Command '{method}' could not acquire bridge lock within {self.timeout_seconds:g}s (CE_MCP_TIMEOUT)."
            )

        t_start = time.monotonic()
        try:
            max_retries = 2
            last_error = None
            is_idempotent = method in _IDEMPOTENT_METHODS

            for attempt in range(max_retries):
                if not self.connected:
                    if not self.connect():
                        raise ConnectionError(f"{self._endpoint_description()} is not reachable.")

                req_id = next(self._id_counter)
                request = {
                    "jsonrpc": "2.0",
                    # An older bridge must reject a guarded call instead of
                    # silently using whichever scan happens to be current.
                    "method": (method + "_by_id" if method in {"next_scan", "get_scan_results"}
                               and params and params.get("scan_id") else method),
                    "params": params or {},
                    "id": req_id
                }
                if method in {"scan_all", "start_scan", "next_scan"} and not LEGACY.get():
                    # Supplied only by this trusted front end. Never take the
                    # new identity from a public tool argument.
                    request["params"] = {**request["params"], "_scan_token": secrets.token_urlsafe(24)}
                if method in _DEFERRED:
                    remaining = self._remaining_timeout(deadline, method)
                    budget = 20000 if remaining is None else int(min(20, remaining - 1) * 1000)
                    duration = request["params"].get("duration_ms")
                    if duration is not None and (
                        isinstance(duration, bool)
                        or not isinstance(duration, (int, float))
                        or not math.isfinite(duration)
                        or duration < 0
                    ):
                        return {
                            "success": False,
                            "error": "duration_ms must be a finite non-negative number",
                            "error_code": "INVALID_PARAMS",
                        }
                    if budget <= 0 or (duration is not None and duration + 50 > budget):
                        raise TimeoutError(f"Insufficient remaining time for {method}")
                    request["params"] = {**request["params"], "_budget_ms": budget}
                write_completed = False

                try:
                    req_json = json.dumps(request, ensure_ascii=False).encode('utf-8')
                    # A queued call may have been cancelled during lock wait or
                    # connect. Once written, the operation must drain normally.
                    with suppress(RuntimeError):  # direct callers outside an AnyIO worker
                        anyio.from_thread.check_cancelled()
                    self._write_frame(req_json, deadline, method)
                    write_completed = True
                    response = self._read_response(deadline, method)

                    if not isinstance(response, dict):
                        raise BridgeResponseError("Unexpected non-object JSON response from CE")

                    resp_id = response.get("id")
                    if resp_id is not None and resp_id != req_id:
                        self.close()
                        raise BridgeResponseError(
                            f"JSON-RPC response ID mismatch (expected {req_id}, got {resp_id})"
                        )

                    dur_ms = (time.monotonic() - t_start) * 1000.0
                    if 'error' in response:
                        err_obj = response['error']
                        if isinstance(err_obj, dict) and err_obj.get('code') == -32001:
                            self.close()
                        _logger.warning("req_id=%d method=%s status=rpc_error duration_ms=%.1f", req_id, method, dur_ms)
                        return _format_rpc_error(err_obj)
                    _logger.debug("req_id=%d method=%s status=ok duration_ms=%.1f", req_id, method, dur_ms)
                    if 'result' in response:
                        result = response['result']
                        token = request["params"].get("_scan_token")
                        if token and isinstance(result, dict) and result.get("success") and result.get("scan_id") != token:
                            return {
                                "success": False, "error_code": "BRIDGE_PROTOCOL_ERROR",
                                "error": "Scan identity unconfirmed. Reload the matching Lua bridge before continuing.",
                            }
                        return result

                    return response

                except TimeoutError:
                    # Never retry timed-out commands: CE may still execute or have executed them.
                    _logger.warning("req_id=%d method=%s status=timeout duration_ms=%.1f", req_id, method, (time.monotonic() - t_start) * 1000.0)
                    self.close()
                    raise
                except BridgeResponseError:
                    # Never retry protocol/decode/size errors: CE already processed the request.
                    _logger.warning("req_id=%d method=%s status=protocol_error duration_ms=%.1f", req_id, method, (time.monotonic() - t_start) * 1000.0)
                    self.close()
                    raise
                except (OSError, ConnectionError) as e:
                    self.close()
                    last_error = self._communication_error(e)
                    can_retry = (not write_completed) or is_idempotent
                    if attempt < max_retries - 1 and can_retry:
                        _logger.info("req_id=%d method=%s status=retrying attempt=%d", req_id, method, attempt + 1)
                        continue  # Safe reconnect on stale pipe or idempotent read
                    raise last_error from e

            if last_error:
                raise last_error
            raise ConnectionError("Unknown communication error")
        finally:
            self._lock.release()

    def close(self):
        raise NotImplementedError


class CENamedPipeBridgeClient(CEBridgeClient):
    _READ_CHUNK_SIZE = PIPE_CHUNK_SIZE  # 256 KB chunks avoid pre-allocating huge buffers

    def __init__(self):
        super().__init__()
        self.handle = None
        self._event = None
        if win32file is None or pywintypes is None or win32event is None or winerror is None:
            raise RuntimeError(
                "Named pipe transport requires Windows and pywin32. "
                "Set CE_MCP_TRANSPORT=tcp when the MCP server cannot open the Windows pipe directly."
            )

    @property
    def connected(self):
        return self.handle is not None

    def connect(self):
        """Attempts to connect to the CE Named Pipe using overlapped I/O for clean timeouts."""
        try:
            self.handle = win32file.CreateFile(
                PIPE_NAME,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                win32file.FILE_FLAG_OVERLAPPED,
                None
            )
            self._event = win32event.CreateEvent(None, True, False, None)
            return True
        except pywintypes.error:
            self.close()
            return False

    def _endpoint_description(self):
        return "Cheat Engine Bridge (v12/v99 pipe)"

    def _communication_error(self, error):
        if pywintypes is not None and isinstance(error, pywintypes.error):
            return ConnectionError(f"Pipe communication failed: {error}")
        return error

    def _wait_overlapped(self, overlapped, deadline, method):
        remaining = self._remaining_timeout(deadline, method)
        wait_ms = win32event.INFINITE if remaining is None else max(1, int(remaining * 1000))
        rc = win32event.WaitForSingleObject(overlapped.hEvent, wait_ms)
        if rc == win32event.WAIT_TIMEOUT:
            try:
                win32file.CancelIo(self.handle)
                win32event.WaitForSingleObject(overlapped.hEvent, 500)
            except pywintypes.error:
                pass
            raise TimeoutError(
                f"Command '{method}' timed out after {self.timeout_seconds:g}s (CE_MCP_TIMEOUT)."
            )
        if rc != win32event.WAIT_OBJECT_0:
            raise ConnectionError(f"Pipe wait failed with status {rc}")
        return win32file.GetOverlappedResult(self.handle, overlapped, True)

    def _write_all(self, data, deadline, method):
        view = memoryview(data)
        total = len(view)
        written = 0
        while written < total:
            chunk = bytes(view[written : written + self._READ_CHUNK_SIZE])
            win32event.ResetEvent(self._event)
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = self._event
            try:
                err, n = win32file.WriteFile(self.handle, chunk, overlapped)
                if err == winerror.ERROR_IO_PENDING:
                    n = self._wait_overlapped(overlapped, deadline, method)
                elif err != 0:
                    raise ConnectionError(f"Pipe write failed with Win32 error {err}")
                else:
                    n = win32file.GetOverlappedResult(self.handle, overlapped, True)
            except pywintypes.error as exc:
                raise ConnectionError(f"Pipe communication failed: {exc}") from exc
            if n <= 0:
                raise ConnectionError("Pipe closed while writing request.")
            written += n

    def _read_exact(self, size, deadline, method):
        chunks = []
        remaining = size
        while remaining > 0:
            chunk_cap = min(remaining, self._READ_CHUNK_SIZE)
            buf = win32file.AllocateReadBuffer(chunk_cap)
            win32event.ResetEvent(self._event)
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = self._event
            try:
                err, _ = win32file.ReadFile(self.handle, buf, overlapped)
                if err == winerror.ERROR_IO_PENDING:
                    n = self._wait_overlapped(overlapped, deadline, method)
                elif err == 0 or err == winerror.ERROR_MORE_DATA:
                    n = win32file.GetOverlappedResult(self.handle, overlapped, True)
                else:
                    raise ConnectionError(f"Pipe read failed with Win32 error {err}")
            except pywintypes.error as exc:
                raise ConnectionError(f"Pipe communication failed: {exc}") from exc
            if n <= 0:
                raise ConnectionError("Connection closed while reading from CE pipe.")
            chunks.append(bytes(buf[:n]))
            remaining -= n
        return b"".join(chunks)

    def _write_frame(self, req_json, deadline, method):
        """Send one coalesced framed request to the named pipe."""
        self._write_all(pack_frame(req_json), deadline, method)

    def close(self):
        if self.handle:
            try:
                win32file.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None
        if self._event:
            try:
                win32file.CloseHandle(self._event)
            except Exception:
                pass
            self._event = None


class CETcpBridgeClient(CEBridgeClient):
    def __init__(self, host, port, token="", use_tls=False, ca_file=""):
        super().__init__()
        self.host = host
        self.port = port
        self.token = token
        self.use_tls = bool(use_tls)
        self.ca_file = ca_file or ""
        self.sock = None

    @property
    def connected(self):
        return self.sock is not None

    def connect(self):
        """Attempts to connect to the TCP relay (optionally over TLS) and authenticate if CE_MCP_TCP_TOKEN is set."""
        raw_sock = None
        try:
            connect_timeout = self.timeout_seconds if self.timeout_seconds is not None else None
            raw_sock = socket.create_connection((self.host, self.port), timeout=connect_timeout)
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            raw_sock.settimeout(connect_timeout)
            if self.use_tls:
                ctx = ssl.create_default_context(cafile=self.ca_file or None)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                self.sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
            else:
                self.sock = raw_sock
            if self.token:
                deadline = self._make_deadline()
                auth_payload = json.dumps({"auth_token": self.token}).encode("utf-8")
                auth_resp = self._exchange_once(auth_payload, deadline, "tcp_auth")
                if not isinstance(auth_resp, dict) or not auth_resp.get("success"):
                    _logger.warning("TCP relay authentication rejected")
                    self.close()
                    return False
            return True
        except (OSError, ssl.SSLError, ConnectionError, TimeoutError):
            if self.sock is None and raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass
            self.close()
            return False

    def _endpoint_description(self):
        return f"Cheat Engine Bridge TCP relay ({self.host}:{self.port})"

    def _communication_error(self, error):
        if isinstance(error, OSError):
            return ConnectionError(f"TCP relay communication failed: {error}")
        return error

    def _read_exact(self, size, deadline, method):
        chunks = []
        remaining = size
        while remaining > 0:
            self.sock.settimeout(self._remaining_timeout(deadline, method))
            try:
                chunk = self.sock.recv(remaining)
            except socket.timeout as exc:
                raise TimeoutError(
                    f"Command '{method}' timed out after {self.timeout_seconds:g}s (CE_MCP_TIMEOUT)."
                ) from exc
            if not chunk:
                raise ConnectionError("Connection closed while reading from TCP relay.")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _write_frame(self, req_json, deadline, method):
        """Send one framed request to the TCP relay."""
        self.sock.settimeout(self._remaining_timeout(deadline, method))
        try:
            self.sock.sendall(pack_frame(req_json))
        except socket.timeout as exc:
            raise TimeoutError(
                f"Command '{method}' timed out after {self.timeout_seconds:g}s (CE_MCP_TIMEOUT)."
            ) from exc

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def _create_bridge_client():
    if CE_MCP_TRANSPORT == "tcp":
        debug_log(
            f"Using TCP relay transport at {CE_MCP_HOST}:{CE_MCP_PORT} "
            f"(tls={'enabled' if CE_MCP_TCP_TLS else 'disabled'})"
        )
        return CETcpBridgeClient(
            CE_MCP_HOST,
            CE_MCP_PORT,
            token=CE_MCP_TCP_TOKEN,
            use_tls=CE_MCP_TCP_TLS,
            ca_file=CE_MCP_TCP_CA,
        )
    debug_log("Using Windows named pipe transport")
    return CENamedPipeBridgeClient()


ce_client = _create_bridge_client()
atexit.register(ce_client.close)

# ============================================================================
# MCP SERVER - v12 IMPLEMENTATION
# ============================================================================

# Optional tool-group filtering (CE_MCP_TOOL_GROUPS="triage" or "core,scan,debug", default all)
_TOOL_GROUPS = {
    "triage": {
        "batch_read", "sample_addresses", "start_scan", "poll_scan", "trace_access_once", "scan_pointers_to",
        "ping", "open_process", "get_process_list", "get_process_info",
        "enum_modules", "get_address_info", "get_rtti_classname",
        "read_memory", "read_integer", "read_string", "read_pointer_chain",
        "write_integer", "write_memory", "scan_all", "next_scan", "get_scan_results",
        "aob_scan_module", "disassemble", "analyze_function", "inspect_address",
        "diff_instances", "dissect_structure", "set_data_breakpoint",
        "get_breakpoint_hits", "clear_all_breakpoints", "start_dbvm_watch",
        "poll_dbvm_watch", "stop_dbvm_watch", "analyze_pointer_access",
        "validate_pointer_chains", "search_knowledge", "get_knowledge_topic",
    },
    "core": {
        "batch_read", "sample_addresses",
        "ping", "open_process", "get_process_list", "get_process_info",
        "get_processid_from_name", "get_foreground_process", "get_opened_process_id",
        "get_opened_process_handle", "enum_modules", "get_thread_list",
        "get_symbol_address", "get_address_info", "get_rtti_classname",
        "read_memory", "read_integer", "read_string", "read_pointer",
        "read_pointer_chain", "write_memory", "write_integer", "write_string",
        "get_memory_regions", "enum_memory_regions_full",
    },
    "scan": {
        "start_scan", "poll_scan", "scan_pointers_to",
        "scan_all", "next_scan", "get_scan_results", "aob_scan", "search_string",
        "aob_scan_unique", "aob_scan_module", "aob_scan_module_unique",
        "create_persistent_scan", "persistent_scan_first_scan",
        "persistent_scan_next_scan", "persistent_scan_get_results",
        "persistent_scan_destroy", "analyze_pointer_access", "validate_pointer_chains",
    },
    "analysis": {
        "prepare_hook",
        "disassemble", "get_instruction_info", "find_function_boundaries",
        "analyze_function", "find_references", "find_call_references",
        "dissect_structure", "inspect_address", "diff_instances",
        "checksum_memory", "generate_signature",
        "create_structure", "get_structure_by_name", "add_element_to_structure",
        "get_structure_elements", "export_structure_to_xml", "delete_structure",
        "register_symbol", "unregister_symbol", "enum_registered_symbols",
        "delete_all_registered_symbols", "enable_windows_symbols",
        "enable_kernel_symbols", "get_symbol_info", "get_module_size",
        "load_new_symbols", "reinitialize_symbol_handler",
    },
    "debug": {
        "trace_access_once",
        "set_breakpoint", "set_data_breakpoint", "remove_breakpoint",
        "list_breakpoints", "clear_all_breakpoints", "get_breakpoint_hits",
        "debug_process", "debug_is_debugging", "debug_get_current_debugger_interface",
        "debug_break_thread", "debug_continue", "debug_detach",
        "pause_process", "unpause_process", "debug_get_context", "debug_set_context",
        "debug_get_xmm_pointer", "debug_set_last_branch_recording",
        "debug_get_last_branch_record", "debug_set_breakpoint_for_thread",
        "debug_remove_breakpoint_for_thread",
    },
    "dbvm": {
        "get_physical_address", "start_dbvm_watch", "poll_dbvm_watch",
        "stop_dbvm_watch", "dbk_get_cr0", "dbk_get_cr3", "dbk_get_cr4",
        "read_process_memory_cr3", "write_process_memory_cr3",
        "map_memory", "unmap_memory", "dbk_writes_ignore_write_protection",
        "get_physical_address_cr3", "allocate_kernel_memory",
    },
    "injection": {
        "auto_assemble", "assemble_instruction", "auto_assemble_check",
        "compile_c_code", "compile_cs_code", "generate_api_hook_script",
        "generate_code_injection_script", "inject_dll", "inject_dotnet_dll",
        "execute_code", "execute_code_ex", "execute_method",
        "execute_code_local", "execute_code_local_ex",
        "allocate_memory", "free_memory", "allocate_shared_memory",
        "get_memory_protection", "set_memory_protection", "full_access",
        "create_process", "copy_memory", "compare_memory",
        "create_section", "map_view_of_section",
    },
    "table": {
        "export_table_xml",
        "load_table", "save_table", "get_address_list", "get_memory_record",
        "create_memory_record", "create_pointer_record", "create_script_record",
        "create_group_header", "delete_memory_record",
        "get_memory_record_value", "set_memory_record_value", "set_memory_record_active",
    },
    "scripting": {
        "evaluate_lua", "create_thread", "get_global_variable",
        "set_global_variable", "queue_to_main_thread", "check_synchronize",
        "in_main_thread",
    },
    "gui": {
        "pointer_rescan",
        "find_window", "get_window_caption", "get_window_class_name",
        "get_window_process_id", "send_window_message", "show_message",
        "input_query", "show_selection_list", "get_pixel", "get_mouse_pos",
        "set_mouse_pos", "is_key_pressed", "key_down", "key_up", "do_key_press",
        "get_screen_info", "output_debug_string", "speak_text", "play_sound",
        "beep", "set_progress_state", "set_progress_value",
    },
    "fs": {
        "file_exists", "delete_file", "get_file_list", "get_directory_list",
        "get_temp_folder", "get_file_version", "read_clipboard", "write_clipboard",
        "write_region_to_file", "read_region_from_file", "md5_memory", "md5_file",
    },
    "shell": {
        "run_command", "shell_execute",
    },
    "knowledge": {
        "search_knowledge", "get_knowledge_topic",
    },
}

_TOOL_GROUP_PRESETS = {
    "triage": ("triage",),
    "re": ("core", "scan", "analysis", "debug", "dbvm", "knowledge"),
    "safe": ("core", "scan", "analysis", "debug", "dbvm", "table", "knowledge"),
}


def _resolve_allowed_tools(raw_groups: str) -> set[str] | None:
    """Resolve CE_MCP_TOOL_GROUPS into an allowed tool-name set, or None for all tools."""
    if not raw_groups:
        return None
    requested = {g.strip().lower() for g in raw_groups.split(",") if g.strip()}
    if not requested or "all" in requested:
        return None
    allowed = {"ping"} | set(_LOCAL_TOOLS)
    matched_any = False
    unknown = []
    for group in requested:
        if group == "readonly":
            allowed.update(_READ_ONLY_TOOLS)
            matched_any = True
        elif group in _TOOL_GROUP_PRESETS:
            for sub in _TOOL_GROUP_PRESETS[group]:
                allowed.update(_TOOL_GROUPS[sub])
            matched_any = True
        elif group in _TOOL_GROUPS:
            allowed.update(_TOOL_GROUPS[group])
            matched_any = True
        else:
            unknown.append(group)
    if unknown:
        _logger.warning("Ignoring unknown CE_MCP_TOOL_GROUPS entries: %s", ", ".join(sorted(unknown)))
    if not matched_any:
        _logger.warning("No valid CE_MCP_TOOL_GROUPS matched; keeping all tools registered.")
        return None
    return allowed


def _build_tool_annotations(tool_name: str) -> ToolAnnotations:
    is_ro = tool_name in _READ_ONLY_TOOLS
    is_destructive = tool_name in _DESTRUCTIVE_TOOLS
    is_idempotent = tool_name in _IDEMPOTENT_METHODS
    is_open_world = tool_name in {"run_command", "shell_execute", "create_process", "enable_windows_symbols"}
    return ToolAnnotations(
        read_only_hint=is_ro,
        destructive_hint=False if is_ro else is_destructive,
        idempotent_hint=is_idempotent,
        open_world_hint=is_open_world,
    )


def _tool_result(raw: str) -> types.CallToolResult:
    """Keep the original text and structured string wrapper on both outcomes."""
    try:
        payload = json.loads(raw)
    except ValueError:
        # format_result also accepts unstructured text.
        payload = None
    failed = isinstance(payload, dict) and payload.get("success") is False
    if failed:
        code = payload.get("error_code")
        message = payload.get("error")
        # Older scripts may include native exception locations and tracebacks
        # even on a domain error. Never filter successful, requested tool data.
        diagnostic = isinstance(message, str) and re.search(
            r"[\x00-\x1f\x7f]|\.lua:\d+:|\[string .+?\]:\d+:|[A-Za-z]:[\\/]", message
        )
        if code == "INTERNAL_ERROR" or diagnostic:
            safe = {
                "success": False,
                "error_code": code if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z_0-9]*", code) else "INTERNAL_ERROR",
                "error": "Internal bridge error" if code == "INTERNAL_ERROR" else "Bridge operation failed",
            }
            if type(payload.get("rpc_code")) is int:
                safe["rpc_code"] = payload["rpc_code"]
            raw = format_result(safe)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=raw)],
        structured_content={"result": raw},
        is_error=failed,
    )


def _tool_failure(code: str, message: str) -> types.CallToolResult:
    return _tool_result(format_result({"success": False, "error": message, "error_code": code}))


class CEMCPServer(MCPServer):
    """MCPServer subclass that filters tool groups at registration time, offloads sync CE IPC
    off the event loop, applies ToolAnnotations, and enforces centralized security gates."""

    def __init__(self, *args, allowed_tools: set[str] | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self._allowed_tools = allowed_tools
        self._filtered_tool_count = 0
        self._registered_tool_count = 0
        self._budget = ToolBudget.from_env()
        self._validators = {}

    async def run_stdio_async(self):
        async with checked_stdio() as (read, write):
            server = self._lowlevel_server
            await server.run(read, write, server.create_initialization_options())

    async def list_tools(self):
        tools = await super().list_tools()
        if not LEGACY.get():
            for tool in tools:
                if tool.name in {"next_scan", "get_scan_results"}:
                    schema = tool.input_schema
                    properties = dict(schema["properties"])
                    properties["scan_id"] = {"type": "string", "minLength": 1}
                    tool.input_schema = {
                        **schema, "properties": properties, "required": [*schema.get("required", []), "scan_id"],
                    }
        return tools

    async def call_tool(self, name, arguments, context=None):
        legacy = LEGACY.get()
        if legacy not in self._validators:
            self._validators[legacy] = {
                tool.name: Draft202012Validator(tool.input_schema, registry=Registry())
                for tool in await self.list_tools()
            }
        validator = self._validators[legacy].get(name)
        if validator is None:
            raise MCPError(types.INVALID_PARAMS, "Unknown tool")
        if not self._budget.admit():
            return _tool_failure("RATE_LIMITED", "Tool rate limit reached. Retry later.")
        if not validator.is_valid(arguments):
            return _tool_failure("INVALID_PARAMS", "Arguments do not match the advertised input schema")
        try:
            return await super().call_tool(name, arguments, context)
        except UnexpectedToolError:
            return _tool_failure("INTERNAL_ERROR", "Unexpected bridge error")
        except ToolError:
            return _tool_failure("INVALID_PARAMS", "Invalid tool arguments")

    def tool(self, name=None, title=None, description=None, annotations=None, icons=None, meta=None, structured_output=None):
        def decorator(fn):
            tool_name = name or fn.__name__
            if self._allowed_tools is not None and tool_name not in self._allowed_tools:
                self._filtered_tool_count += 1
                return fn

            effective_annotations = annotations or _build_tool_annotations(tool_name)
            gate = _TOOL_SECURITY_GATES.get(tool_name)

            def invoke(*args, **kwargs):
                # Decode large results on the same worker as the blocking call.
                return _tool_result(fn(*args, **kwargs))

            @functools.wraps(fn)
            async def async_wrapper(*args, **kwargs):
                if gate is not None:
                    flag_name, env_var, feature_name = gate
                    blocked = _check_capability_gate(env_var, feature_name, flag_name=flag_name)
                    if blocked:
                        _logger.warning("AUDIT deny tool=%s flag=%s", tool_name, flag_name)
                        return _tool_result(blocked)
                    _logger.info("AUDIT allow tool=%s flag=%s", tool_name, flag_name)
                try:
                    return await anyio.to_thread.run_sync(functools.partial(invoke, *args, **kwargs))
                except MCPError:
                    raise
                except BridgeBusyError:
                    return _tool_failure("BRIDGE_BUSY", "Bridge is busy. Retry later.")
                except TimeoutError:
                    return _tool_failure("TIMEOUT", "Bridge timed out. Check operation status before retrying.")
                except BridgeResponseError:
                    return _tool_failure("BRIDGE_PROTOCOL_ERROR", "Invalid bridge response")
                except ConnectionError:
                    return _tool_failure("BRIDGE_UNAVAILABLE", "Check the bridge connection and configuration")
                except Exception:
                    _logger.error("Unhandled error in MCP tool '%s'", tool_name)
                    return _tool_failure("INTERNAL_ERROR", "Unexpected bridge error")

            super(CEMCPServer, self).tool(
                name=name,
                title=title,
                description=description,
                annotations=effective_annotations,
                icons=icons,
                meta=meta,
                structured_output=structured_output,
            )(async_wrapper)
            self._validators.clear()
            self._registered_tool_count += 1
            return fn

        return decorator


MCP_SERVER_INSTRUCTIONS = (
    "Cheat Engine MCP Bridge for Windows memory inspection, scanning, disassembly, "
    "debugging, and reverse engineering. "
    "Built-in Cheat Engine & Windows memory-management documentation is available without external prompts via "
    "MCP resources (ce://knowledge/index, ce://knowledge/topic/{topic_id}, ce://knowledge/tool/{tool_name}) "
    "and via the local tools search_knowledge and get_knowledge_topic. "
    "Use start_scan then poll_scan for long scans. Pass the returned scan_id to next_scan and get_scan_results. Each refinement returns a new ID. "
    "Prefer batch_read, sample_addresses and bounded trace_access_once. Manual watches expire after 60s by default. "
    "AVOID GUI-blocking tools in automated workflows: pointer_rescan, show_message, input_query, and "
    "show_selection_list block Cheat Engine's UI thread; use analyze_pointer_access + validate_pointer_chains "
    "for pointer walk-back instead. "
    "For lower token overhead, configure CE_MCP_TOOL_GROUPS=triage (38 tools) or CE_MCP_TOOL_GROUPS=re. "
    "Reusable workflow prompts are available via MCP prompts: workflow_find_and_trace_value, "
    "workflow_pointer_walkback, and workflow_author_cheat_table. "
    "Use one trusted operator per CE instance. The attached process and scan state are shared. "
    "A timeout or cancellation can leave work running. Verify its outcome before retrying. "
    "Security profiles (CE_MCP_PROFILE=readonly|analyze|full) and per-capability CE_MCP_ALLOW_* overrides "
    "are enforced on both Python and Lua sides."
)

_INITIAL_ALLOWED_TOOLS = _resolve_allowed_tools(CE_MCP_TOOL_GROUPS)
CEFastMCP = CEMCPServer  # Compatibility for callers importing the original class.
# SDK defaults on all six cacheable methods are private, immediately stale.
mcp = CEMCPServer(
    MCP_SERVER_NAME,
    version=MCP_SERVER_VERSION,
    instructions=MCP_SERVER_INSTRUCTIONS,
    allowed_tools=_INITIAL_ALLOWED_TOOLS,
    middleware=[validate_request],
    subscriptions=False,
)

# --- PROCESS & MODULES ---

@mcp.tool()
def get_process_info(refresh_symbols: bool = False) -> str:
    """Get current process ID, name, architecture (x86/x64, is_64bit, pointer_size), and modules."""
    params = {"refresh_symbols": True} if refresh_symbols else {}
    return format_result(ce_client.send_command("get_process_info", params))

@mcp.tool()
def enum_modules(offset: int = 0, limit: int = 100) -> str:
    """List all loaded modules (DLLs) with their base addresses and sizes.

    Args:
        offset: Start index for pagination (default 0).
        limit: Maximum modules to return (default 100, max 10000).

    Returns JSON with: success, total, offset, limit, returned, modules.
    """
    return format_result(ce_client.send_command("enum_modules", {"offset": offset, "limit": limit}))

@mcp.tool()
def get_thread_list(offset: int = 0, limit: int = 100) -> str:
    """Get list of threads in the attached process.

    Args:
        offset: Start index for pagination (default 0).
        limit: Maximum threads to return (default 100, max 10000).

    Returns JSON with: success, total, offset, limit, returned, threads.
    """
    return format_result(ce_client.send_command("get_thread_list", {"offset": offset, "limit": limit}))

@mcp.tool()
def get_symbol_address(symbol: str) -> str:
    """Resolve a symbol name (e.g., 'Engine.GameEngine') to an address."""
    return format_result(ce_client.send_command("get_symbol_address", {"symbol": symbol}))

@mcp.tool()
def get_address_info(address: str, include_modules: bool = True, include_symbols: bool = True, include_sections: bool = False) -> str:
    """Get symbolic name and module info for an address (Reverse of get_symbol_address)."""
    return format_result(ce_client.send_command("get_address_info", {
        "address": address, 
        "include_modules": include_modules, 
        "include_symbols": include_symbols,
        "include_sections": include_sections
    }))

@mcp.tool()
def get_rtti_classname(address: str) -> str:
    """Try to identify the class name of an object at address using Run-Time Type Information."""
    return format_result(ce_client.send_command("get_rtti_classname", {"address": address}))

# --- MEMORY READING ---

@mcp.tool()
def read_memory(address: str, size: int = 256, include_bytes: bool | None = None) -> str:
    """Read raw bytes from memory.

    Args:
        address: Target address (hex string or symbol).
        size: Number of bytes to read (1 to 1048576).
        include_bytes: Include integer byte array alongside hex 'data'.
            Defaults to True for <=4096 bytes and False for larger reads to avoid serialization stalls.
    """
    params = {"address": address, "size": size}
    if include_bytes is not None:
        params["include_bytes"] = include_bytes
    return format_result(ce_client.send_command("read_memory", params))

@mcp.tool()
def read_integer(address: str, type: str = "dword") -> str:
    """Read a number from memory. Types: byte, word, dword, qword, float, double."""
    return format_result(ce_client.send_command("read_integer", {"address": address, "type": type}))

@mcp.tool()
def read_string(address: str, max_length: int = 256, wide: bool = False, encoding: str = "utf8") -> str:
    """Read a string from memory.

    Args:
        address: Memory address to read from.
        max_length: Maximum number of bytes to read.
        wide: Legacy flag: when True, overrides encoding to 'utf16le' for backward compat.
        encoding: One of 'ascii', 'utf8' (default), 'utf16le', or 'raw'.
                  'ascii': strip non-printable bytes.
                  'utf8': preserve valid UTF-8 multi-byte sequences.
                  'utf16le': read as wide (UTF-16 LE) string.
                  'raw': return bytes as a hex string (e.g. '48 65 6C 6C 6F').

    Returns JSON with: success, address, value, encoding, wide, length, raw_length.
    """
    # Backward compat: wide=True always overrides encoding to 'utf16le'
    resolved_encoding = "utf16le" if wide else encoding
    return format_result(ce_client.send_command("read_string", {"address": address, "max_length": max_length, "wide": wide, "encoding": resolved_encoding}))

@mcp.tool()
def read_pointer(address: str, offsets: list[int] | None = None) -> str:
    """Read a pointer chain. Returns the final address and value."""
    # Bridge supports 'read_pointer' for single dereference or 'read_pointer_chain' for multiple
    if offsets:
        return format_result(ce_client.send_command("read_pointer_chain", {"base": address, "offsets": offsets}))
    else:
        return format_result(ce_client.send_command("read_pointer_chain", {"base": address, "offsets": [0]}))

@mcp.tool()
def read_pointer_chain(base: str, offsets: list[int]) -> str:
    """Follow a multi-level pointer chain and return analysis of every step."""
    return format_result(ce_client.send_command("read_pointer_chain", {"base": base, "offsets": offsets}))

@mcp.tool()
def analyze_pointer_access(instruction: str, registers: dict, accessed_address: str | None = None, is_64bit: bool | None = None) -> str:
    """Parse a captured memory access (instruction + register snapshot from a breakpoint/DBVM hit) into base register, displacement, and the concrete struct-base address for pointer-chain walk-back. Pure analysis; no process access. next_scan_value is the address to scan for (as a pointer) to find the next level up."""
    return format_result(ce_client.send_command("analyze_pointer_access", {
        "instruction": instruction,
        "registers": registers,
        "accessed_address": accessed_address,
        "is_64bit": is_64bit,
    }))

@mcp.tool()
def validate_pointer_chains(chains: list, target: str, include_misses: bool = False) -> str:
    """Resolve a list of candidate pointer chains and report which currently land on `target`. Each chain is {"base": <addr|symbol>, "offsets": [int,...]}. Returns only matches by default (token-frugal); set include_misses=true to also list non-matches. Re-run after a game restart with the new target to find chains that stay valid (the stable pointer). Max 5000 chains per call."""
    return format_result(ce_client.send_command("validate_pointer_chains", {
        "chains": chains,
        "target": target,
        "include_misses": include_misses,
    }))

@mcp.tool()
def checksum_memory(address: str, size: int) -> str:
    """Calculate MD5 checksum of a memory region to detect changes."""
    return format_result(ce_client.send_command("checksum_memory", {"address": address, "size": size}))

# --- SCANNING ---

# >>> BEGIN UNIT-25 Bounded operations <<<
_NUMERIC_TYPES = {"byte", "word", "dword", "qword", "float", "double"}


def _invalid(message: str) -> str:
    return format_result({"success": False, "error": message, "error_code": "INVALID_PARAMS"})


def _between(value, lo, hi):
    return type(value) is int and lo <= value <= hi


def _address(value):
    return isinstance(value, str) and bool(value.strip()) and "\x00" not in value


def _literal_endpoint(value):
    if value is None:
        return None
    literal = value.strip()
    if literal.startswith("-"):
        return -1
    if re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", literal):
        return int(literal, 16)
    return None


def _first_scan(method, params):
    if params["type"] not in _NUMERIC_TYPES | {"string"}:
        return _invalid("Unsupported scan type")
    if params["alignment"] not in (None, "1", "2", "4", "8") or (
        params["type"] == "string" and params["alignment"] not in (None, "1")
    ):
        return _invalid("Invalid scan alignment")
    bounds = (params["start_address"], params["stop_address"])
    if params["module"] is not None and any(x is not None for x in bounds):
        return _invalid("Choose either module or address bounds")
    if any(v is not None and not _address(v) for v in (*bounds, params["module"])):
        return _invalid("Expected nonempty module or bounds")
    # Preserve CE expressions and module-relative symbols. Validate literal hex locally.
    lo, hi = (_literal_endpoint(value) for value in bounds)
    if any(v is not None and not 0 <= v <= 0x7FFFFFFFFFFFFFFF for v in (lo, hi)):
        return _invalid("Address outside supported range")
    if lo is not None and hi is not None and lo > hi:
        return _invalid("Reversed address bounds")
    if params["scan_option"].lower() not in ("unknown", "between", "exact", "bigger", "smaller"):
        return _invalid("Invalid first scan option")
    return format_result(ce_client.send_command(method, params))


@mcp.tool()
def scan_all(value: str | None = None, type: str = "dword", protection: str = "+W-C",
             scan_option: str = "exact", value2: str | None = None,
             alignment: str | None = None, start_address: str | None = None,
             stop_address: str | None = None, module: str | None = None) -> str:
    """First scan in a module or inclusive range. Use alignment="1" for packed values.
    Pass scan_id to next_scan or get_scan_results. Modern IDs expire after one hour, replacement,
    refinement, target change or bridge restart. For floats use between with value and value2.
    Prefer start_scan for long work. Legacy CE builds may block the GUI.
    """
    return _first_scan("scan_all", locals())


@mcp.tool()
def start_scan(value: str | None = None, type: str = "dword", protection: str = "+W-C",
               scan_option: str = "exact", value2: str | None = None,
               alignment: str | None = None, start_address: str | None = None,
               stop_address: str | None = None, module: str | None = None) -> str:
    """Start a scan. Poll scan_id for up to 120s, then use it to page or refine the results.
    Modern IDs expire after one hour, replacement, refinement, target change or bridge restart.
    """
    return _first_scan("start_scan", locals())


@mcp.tool()
def poll_scan(scan_id: str) -> str:
    """Read the retained async scan status without consuming it."""
    if not _address(scan_id):
        return _invalid("Expected scan_id")
    return format_result(ce_client.send_command("poll_scan", {"scan_id": scan_id}))


def _valid_entries(entries, limit):
    return isinstance(entries, list) and 1 <= len(entries) <= limit and all(
        isinstance(e, dict) and e.keys() == {"address", "type"} and _address(e["address"])
        and isinstance(e["type"], str) and e["type"] in _NUMERIC_TYPES for e in entries
    )


@mcp.tool()
def batch_read(entries: list[dict]) -> str:
    """Read 1..100 {address, type} numeric entries in order. Qwords are decimal strings."""
    if not _valid_entries(entries, 100):
        return _invalid("Expected 1..100 numeric address/type entries")
    return format_result(ce_client.send_command("batch_read", {"entries": entries}))


@mcp.tool()
def sample_addresses(entries: list[dict], duration_ms: int = 1000, interval_ms: int = 100) -> str:
    """Sample 1..20 numeric {address, type} entries. At most 101 observations per entry."""
    if not _valid_entries(entries, 20) or not _between(duration_ms, 50, 10000) or not (
        _between(interval_ms, 50, duration_ms) and duration_ms // interval_ms <= 100
    ):
        return _invalid("Invalid entries or sampling schedule")
    return format_result(ce_client.send_command("sample_addresses", locals()))


@mcp.tool()
def trace_access_once(address: str, mode: str = "w", duration_ms: int = 3000, max_hits: int = 10) -> str:
    """Observe an aligned four-byte range, remove the watch and report distinct IPs. r means rw."""
    if not _address(address) or mode not in ("w", "r", "rw") or not (
        _between(duration_ms, 50, 10000) and _between(max_hits, 1, 100)
    ):
        return _invalid("Invalid trace range, mode, duration or hit limit")
    return format_result(ce_client.send_command("trace_access_once", locals()))


@mcp.tool()
def scan_pointers_to(target: str, max_offset: int = 4096, offset: int = 0, limit: int = 100) -> str:
    """Scan one pointer level in writable non-copy-on-write memory. Each page rescans."""
    if not _address(target) or not _between(max_offset, 0, 1048576) or not (
        _between(offset, 0, 2**53 - 1) and _between(limit, 1, 1000)
    ):
        return _invalid("Invalid pointer target, displacement or page")
    return format_result(ce_client.send_command("scan_pointers_to", locals()))


@mcp.tool()
def prepare_hook(address: str, min_bytes: int = 5) -> str:
    """Review x64 boundaries and relocation hazards without modifying the target. Syntax only."""
    if not _address(address) or not _between(min_bytes, 5, 32):
        return _invalid("Expected instruction address and min_bytes in 5..32")
    return format_result(ce_client.send_command("prepare_hook", locals()))


@mcp.tool()
def export_table_xml() -> str:
    """Return the full, potentially sensitive table as UTF-8 XML in memory (1 MiB maximum)."""
    result = ce_client.send_command("export_table_xml", {})
    if result.get("success"):
        xml = result.get("xml")
        try:
            if not isinstance(xml, str) or "<!DOCTYPE" in xml or "<!ENTITY" in xml:
                raise ValueError
            size = len(xml.encode("utf-8"))
            if size > 1024 * 1024:
                return format_result({"success": False, "error": "Table exceeds 1 MiB", "error_code": "OUT_OF_RESOURCES"})
            if size != result.get("size_bytes") or ET.fromstring(xml).tag != "CheatTable":
                raise ValueError
        except (ValueError, LookupError, ET.ParseError):
            return format_result({"success": False, "error": "Invalid table XML", "error_code": "CE_API_ERROR"})
    return format_result(result)


# <<< END UNIT-25 >>>
@mcp.tool()
def get_scan_results(offset: int = 0, limit: int = 100, max: int | None = None, scan_id: str = "") -> str:
    """Page the results identified by scan_id from a completed scan or refinement.

    Args:
        offset: Start index for pagination (default 0).
        limit: Maximum results to return (default 100, max 10000). Preferred over 'max'.
        max: Deprecated alias for 'limit'. Use 'limit' instead.
        scan_id: Required on modern MCP. Use the latest ID returned to this workflow.

    Returns JSON with: success, scan_id, total, offset, limit, returned, results.
    """
    if not _between(offset, 0, 2**53 - 1) or not _between(limit, 1, 10000) or (
        max is not None and not _between(max, 1, 10000)
    ):
        return _invalid("Invalid scan page")
    return _retained_scan("get_scan_results", scan_id, {"offset": offset, "limit": limit, "max": max})


def _retained_scan(method, scan_id, params):
    if not scan_id and not LEGACY.get():
        return _invalid("Expected scan_id")
    if scan_id:
        params["scan_id"] = scan_id
    return format_result(ce_client.send_command(method, params))


@mcp.tool()
def next_scan(value: str | None = None, scan_type: str = "exact", value2: str | None = None, scan_id: str = "") -> str:
    """Refine scan_id, including unknown initial scans. Use the replacement scan_id for later requests.
    Modern IDs expire after one hour, replacement, refinement, target change or bridge restart.
    For floats use between with two bounds. Legacy CE builds may block the GUI.

    Args:
        scan_id: Required on modern MCP. Use the latest ID returned to this workflow.
        value: Value to compare against. Not needed for increased/decreased/changed/unchanged.
        scan_type: exact, between, bigger, smaller, increased, decreased, increased_by, decreased_by, changed, unchanged.
        value2: Upper bound for 'between'. Alternatively pass both bounds in value as "min,max" (e.g. "0,1").
    """
    if scan_type.lower() not in (
        "exact", "between", "bigger", "smaller", "increased", "decreased",
        "increased_by", "decreased_by", "changed", "unchanged",
    ):
        return _invalid("Invalid refinement option")
    return _retained_scan("next_scan", scan_id, {"value": value, "scan_type": scan_type, "value2": value2})

@mcp.tool()
def write_integer(address: str, value: int | float, type: str = "dword") -> str:
    """Write a number to memory. Types: byte, word, dword, qword, float, double."""
    return format_result(ce_client.send_command("write_integer", {"address": address, "value": value, "type": type}))

@mcp.tool()
def write_memory(address: str, bytes: list[int]) -> str:
    """Write raw bytes to memory."""
    return format_result(ce_client.send_command("write_memory", {"address": address, "bytes": bytes}))

@mcp.tool()
def write_string(address: str, value: str, wide: bool = False) -> str:
    """Write a string to memory (ASCII or Wide/UTF-16)."""
    return format_result(ce_client.send_command("write_string", {"address": address, "value": value, "wide": wide}))


@mcp.tool()
def aob_scan(pattern: str, protection: str = "+X", limit: int = 100) -> str:
    """Scan for an Array of Bytes (AOB) pattern. Example: '48 89 5C 24'."""
    return format_result(ce_client.send_command("aob_scan", {"pattern": pattern, "protection": protection, "limit": limit}))

@mcp.tool()
def search_string(string: str, wide: bool = False, limit: int = 100) -> str:
    """Quickly search for a text string in memory."""
    return format_result(ce_client.send_command("search_string", {"string": string, "wide": wide, "limit": limit}))

@mcp.tool()
def generate_signature(address: str) -> str:
    """Generate a unique AOB signature that can find this specific address again."""
    return format_result(ce_client.send_command("generate_signature", {"address": address}))

@mcp.tool()
def get_memory_regions(max: int = 100) -> str:
    """Get list of valid memory regions nearby common bases."""
    return format_result(ce_client.send_command("get_memory_regions", {"max": max}))

@mcp.tool()
def enum_memory_regions_full(offset: int = 0, limit: int = 100, max: int | None = None) -> str:
    """Enumerate ALL memory regions in the process (Native EnumMemoryRegions).

    Args:
        offset: Start index for pagination (default 0).
        limit: Maximum regions to return (default 100, max 10000). Preferred over 'max'.
        max: Deprecated alias for 'limit'. Use 'limit' instead.

    Returns JSON with: success, total, offset, limit, returned, regions.
    """
    return format_result(ce_client.send_command("enum_memory_regions_full", {"offset": offset, "limit": limit, "max": max}))

# --- ANALYSIS & DISASSEMBLY ---

@mcp.tool()
def disassemble(address: str, count: int = 20, offset: int = 0, limit: int = 100) -> str:
    """Disassemble instructions starting at an address.

    Args:
        address: Target address (hex string or symbol).
        count: Number of instructions to generate (default 20).
        offset: Start index within the generated list for pagination (default 0).
        limit: Maximum instructions to return (default 100, max 10000).

    Returns JSON with: success, start_address, total, offset, limit, returned, instructions.
    """
    return format_result(ce_client.send_command("disassemble", {"address": address, "count": count, "offset": offset, "limit": limit}))

@mcp.tool()
def get_instruction_info(address: str) -> str:
    """Get detailed info about a single instruction (size, bytes, opcode)."""
    return format_result(ce_client.send_command("get_instruction_info", {"address": address}))

@mcp.tool()
def find_function_boundaries(address: str, max_search: int = 4096) -> str:
    """Attempt to find the start and end of a function containing the address."""
    return format_result(ce_client.send_command("find_function_boundaries", {"address": address, "max_search": max_search}))

@mcp.tool()
def analyze_function(address: str) -> str:
    """Analyze a function to find all CALL instructions output (calls made by this function)."""
    return format_result(ce_client.send_command("analyze_function", {"address": address}))

@mcp.tool()
def find_references(address: str, offset: int = 0, limit: int = 50) -> str:
    """Find instructions that access (reference) this address.

    Args:
        address: Target address to find references to.
        offset: Start index for pagination (default 0).
        limit: Maximum references to return (default 50, max 10000).

    Returns JSON with: success, target, total, offset, limit, returned, references, arch.
    """
    return format_result(ce_client.send_command("find_references", {"address": address, "offset": offset, "limit": limit}))

@mcp.tool()
def find_call_references(function_address: str, offset: int = 0, limit: int = 100) -> str:
    """Find all locations that CALL this function.

    Args:
        function_address: Address of the function to find callers of.
        offset: Start index for pagination (default 0).
        limit: Maximum callers to return (default 100, max 10000).

    Returns JSON with: success, function_address, total, offset, limit, returned, callers.
    """
    return format_result(ce_client.send_command("find_call_references", {"address": function_address, "offset": offset, "limit": limit}))

@mcp.tool()
def dissect_structure(address: str, size: int = 256) -> str:
    """Use CE's auto-guess feature to interpret memory at address as a structure."""
    return format_result(ce_client.send_command("dissect_structure", {"address": address, "size": size}))

@mcp.tool()
def inspect_address(address: str) -> str:
    """One-shot address triage: symbol/module info, page protection, RTTI class name, and typed value previews.

    Combines get_address_info, get_memory_protection, get_rtti_classname, and typed reads
    (byte, word, dword, qword, float, double, pointer + target symbol, hex bytes, string preview)
    into a single IPC call.

    Args:
        address: Target address (hex string or symbol).
    """
    return format_result(ce_client.send_command("inspect_address", {"address": address}))

@mcp.tool()
def diff_instances(addr_a: str, addr_b: str, size: int = 256, stride: int = 4, max_diffs: int = 100) -> str:
    """Compare two object instances in memory (e.g. player vs. enemy) and list differing offsets with typed values.

    Ideal for shared-code hooks and structure reversing: highlights fields that differ between
    two objects at aligned offsets with int/float/pointer interpretations.

    Args:
        addr_a: First object base address (hex string or symbol).
        addr_b: Second object base address (hex string or symbol).
        size: Number of bytes to compare (4..4096, default 256).
        stride: Comparison alignment in bytes (1, 2, 4, or 8; default 4).
        max_diffs: Maximum differing slots to return (1..500, default 100).
    """
    return format_result(ce_client.send_command("diff_instances", {
        "addr_a": addr_a,
        "addr_b": addr_b,
        "size": size,
        "stride": stride,
        "max_diffs": max_diffs,
    }))

# --- DEBUGGING & BREAKPOINTS ---

@mcp.tool()
def set_breakpoint(address: str, id: str | None = None, capture_registers: bool = True, capture_stack: bool = False, stack_depth: int = 16, max_hits: int = 1000, timeout_ms: int = 60000) -> str:
    """Set a hardware execution breakpoint. Non-breaking/Logging only."""
    if not _between(timeout_ms, 1000, 600000):
        return _invalid("timeout_ms must be 1000..600000")
    return format_result(ce_client.send_command("set_breakpoint", {
        "timeout_ms": timeout_ms,
        "address": address, 
        "id": id,
        "capture_registers": capture_registers,
        "capture_stack": capture_stack,
        "stack_depth": stack_depth,
        "max_hits": max_hits
    }))

@mcp.tool()
def set_data_breakpoint(address: str, id: str | None = None, access_type: str = "w", size: int = 4, max_hits: int = 1000, timeout_ms: int = 60000) -> str:
    """Hardware watch, four shared slots. r also watches writes. Read hits before expiry and remove by id."""
    if not _between(timeout_ms, 1000, 600000):
        return _invalid("timeout_ms must be 1000..600000")
    return format_result(ce_client.send_command("set_data_breakpoint", {
        "timeout_ms": timeout_ms,
        "address": address, 
        "id": id,
        "access_type": access_type,
        "size": size,
        "max_hits": max_hits
    }))

@mcp.tool()
def remove_breakpoint(id: str) -> str:
    """Remove a breakpoint by its ID."""
    return format_result(ce_client.send_command("remove_breakpoint", {"id": id}))

@mcp.tool()
def list_breakpoints() -> str:
    """List all active breakpoints."""
    return format_result(ce_client.send_command("list_breakpoints"))

@mcp.tool()
def clear_all_breakpoints() -> str:
    """Remove ALL breakpoints."""
    return format_result(ce_client.send_command("clear_all_breakpoints"))

@mcp.tool()
def get_breakpoint_hits(id: str | None = None, clear: bool = False, offset: int = 0, limit: int = 100) -> str:
    """Get hits for a specific breakpoint ID (or all if None). Set clear=True to flush buffer.

    Args:
        id: Breakpoint ID to query, or None for all breakpoints.
        clear: If True, flush the hit buffer after reading (default False).
        offset: Start index for pagination (default 0).
        limit: Maximum hits to return (default 100, max 10000).

    Returns JSON with: success, total, offset, limit, returned, hits.
    """
    return format_result(ce_client.send_command("get_breakpoint_hits", {"id": id, "clear": clear, "offset": offset, "limit": limit}))

# --- DBVM / HYPERVISOR TOOLS (Ring -1) ---

@mcp.tool()
def get_physical_address(address: str) -> str:
    """Translate Virtual Address to Physical Address (requires DBVM)."""
    return format_result(ce_client.send_command("get_physical_address", {"address": address}))

@mcp.tool()
def start_dbvm_watch(
    address: str,
    mode: str = "w",
    max_entries: int = 1000,
    size: int = 4,
    whole_page: bool = False,
    log_stack: bool = False,
    timeout_ms: int = 60000,
) -> str:
    """Requires DBK and DBVM. Poll and stop before expiry. Both r and rw include writes.

    Args:
        address: Target virtual address (hex string or symbol).
        mode: Access mode ('w', 'r', 'rw', 'x').
        timeout_ms: Lifetime in milliseconds (1000..600000).
        max_entries: Internal DBVM log buffer size (1..100000).
        size: Byte range size to watch (default 4; ignored if whole_page=True).
        whole_page: If True, watch the entire 4 KB physical page (noisy; default False).
        log_stack: If True, capture 4 KB stack snapshots in DBVM (heavy; default False).
    """
    if not _between(timeout_ms, 1000, 600000):
        return _invalid("timeout_ms must be 1000..600000")
    return format_result(ce_client.send_command("start_dbvm_watch", {
        "timeout_ms": timeout_ms,
        "address": address,
        "mode": mode,
        "max_entries": max_entries,
        "size": size,
        "whole_page": whole_page,
        "log_stack": log_stack,
    }))

@mcp.tool()
def stop_dbvm_watch(address: str) -> str:
    """Stop DBVM watch and return results."""
    return format_result(ce_client.send_command("stop_dbvm_watch", {"address": address}))

@mcp.tool()
def poll_dbvm_watch(address: str, max_results: int = 1000, clear: bool = True) -> str:
    """Poll DBVM watch logs without stopping. Clears the log by default when supported. Use clear=False to retain it."""
    return format_result(ce_client.send_command("poll_dbvm_watch", {
        "address": address,
        "max_results": max_results,
        "clear": clear,
    }))

# --- KERNEL MODE / DBVM EXTENSIONS (Unit 21) ---

@mcp.tool()
def dbk_get_cr0() -> str:
    """Read Control Register 0 (CR0) via the DBK kernel driver.

    Requires the DBK kernel driver to be loaded (CE Settings -> Debugger -> Kernelmode).
    Returns cr0 as a hex string.
    """
    return format_result(ce_client.send_command("dbk_get_cr0"))

@mcp.tool()
def dbk_get_cr3() -> str:
    """Read Control Register 3 (CR3: page-table base) via DBK or DBVM.

    Works when either the DBK kernel driver or the DBVM hypervisor is loaded.
    Returns cr3 as a hex string.
    """
    return format_result(ce_client.send_command("dbk_get_cr3"))

@mcp.tool()
def dbk_get_cr4() -> str:
    """Read Control Register 4 (CR4) via the DBK kernel driver.

    Requires the DBK kernel driver to be loaded (CE Settings -> Debugger -> Kernelmode).
    Returns cr4 as a hex string.
    """
    return format_result(ce_client.send_command("dbk_get_cr4"))

@mcp.tool()
def read_process_memory_cr3(cr3: str, address: str, size: int) -> str:
    """Read virtual memory using an explicit CR3 page-table base via DBK/DBVM.

    Bypasses the standard OS memory-translation path, making it effective for
    processes that hide memory from normal reads (e.g. anti-cheat analysis).

    Requires: DBK kernel driver or DBVM hypervisor loaded; a process must be attached.

    Args:
        cr3: CR3 value (hex string or integer) identifying the target page table.
        address: Virtual address to read from (hex string or symbol name).
        size: Number of bytes to read.
    """
    return format_result(ce_client.send_command(
        "read_process_memory_cr3",
        {"cr3": cr3, "address": address, "size": size}
    ))

@mcp.tool()
def write_process_memory_cr3(cr3: str, address: str, bytes: list) -> str:
    """Write to virtual memory using an explicit CR3 page-table base via DBK/DBVM.

    Bypasses the standard OS memory-translation path.

    Requires: DBK kernel driver or DBVM hypervisor loaded; a process must be attached.

    Args:
        cr3: CR3 value (hex string or integer) identifying the target page table.
        address: Virtual address to write to (hex string or symbol name).
        bytes: List of integer byte values to write.
    """
    return format_result(ce_client.send_command(
        "write_process_memory_cr3",
        {"cr3": cr3, "address": address, "bytes": bytes}
    ))

@mcp.tool()
def map_memory(address: str, size: int) -> str:
    """Map a kernel/physical address range into the CE usermode context via DBK.

    Returns a mapped_address that can be used for ordinary memory reads/writes.
    Call unmap_memory() with the same mapped_address when finished.

    Requires: DBK kernel driver loaded; a process must be attached.

    Args:
        address: Source address to map (hex string or symbol name).
        size: Number of bytes to map.
    """
    return format_result(ce_client.send_command(
        "map_memory",
        {"address": address, "size": size}
    ))

@mcp.tool()
def unmap_memory(mapped_address: str, size: int = 0) -> str:
    """Release a memory mapping created by map_memory().

    The size parameter is accepted for API compatibility but unused internally;
    the MDL handle captured during map_memory() is used to release the mapping.

    Requires: DBK kernel driver loaded; a process must be attached.

    Args:
        mapped_address: The mapped address returned by a prior map_memory() call.
        size: Unused; kept for API symmetry with map_memory().
    """
    return format_result(ce_client.send_command(
        "unmap_memory",
        {"mapped_address": mapped_address, "size": size}
    ))

@mcp.tool()
def dbk_writes_ignore_write_protection(enable: bool) -> str:
    """Toggle whether DBK memory writes bypass copy-on-write (CoW) protection.

    When enabled, writes go directly to the underlying physical page instead of
    triggering a page fault and creating a process-private copy. Useful when
    patching shared read-only pages across all processes simultaneously.

    Requires: DBK kernel driver loaded.

    Args:
        enable: True to bypass CoW; False to restore normal CoW behaviour.
    """
    return format_result(ce_client.send_command(
        "dbk_writes_ignore_write_protection",
        {"enable": enable}
    ))

@mcp.tool()
def get_physical_address_cr3(cr3: str, virtual_address: str) -> str:
    """Translate a virtual address to its physical address using an explicit CR3.

    Unlike get_physical_address (which uses the currently attached process's CR3),
    this function lets you walk any process's page table (useful for cross-process
    physical memory analysis.

    Requires: DBK kernel driver or DBVM hypervisor loaded; a process must be attached.

    Args:
        cr3: CR3 value (hex string or integer) of the target process's page table.
        virtual_address: Virtual address to translate (hex string or symbol name).
    """
    return format_result(ce_client.send_command(
        "get_physical_address_cr3",
        {"cr3": cr3, "virtual_address": virtual_address}
    ))

# --- SCRIPTING & CONTROL ---

@mcp.tool()
def evaluate_lua(code: str) -> str:
    """Runs host code on CE's GUI thread. Blocking code freezes CE. Requires CE_MCP_ALLOW_LUA_EXEC=1 (or CE_MCP_PROFILE=full)."""
    return format_result(ce_client.send_command("evaluate_lua", {"code": code}))

@mcp.tool()
def auto_assemble(script: str) -> str:
    """Check both sections with auto_assemble_check first. The x64 alloc third argument only requests proximity.

    Embedded {$lua}/LuaCall blocks require CE_MCP_ALLOW_LUA_EXEC=1 (or CE_MCP_PROFILE=full).
    Injection directives ({$c}/{$ccode}, loadlibrary, createthread, loadbinary) require
    CE_MCP_ALLOW_INJECTION=1 (or CE_MCP_PROFILE=full).
    """
    blocked = _check_auto_assemble_directives(script)
    if blocked:
        return blocked
    return format_result(ce_client.send_command("auto_assemble", {"script": script}))

@mcp.tool()
def assemble_instruction(
    line: str,
    address: str | None = None,
    preference: int = 0,
    skip_range_check: bool = False,
) -> str:
    """Assemble a single x86/x64 instruction into bytes.

    Requires an attached process when an address is given (the address is used to
    resolve relative operands such as JMP targets).

    Returns {success, bytes: [int], size: int}.
    preference: 0=none, 1=short, 2=long, 3=far.
    """
    params: dict = {"line": line, "preference": preference, "skip_range_check": skip_range_check}
    if address is not None:
        params["address"] = address
    return format_result(ce_client.send_command("assemble_instruction", params))


@mcp.tool()
def auto_assemble_check(
    script: str,
    enable: bool = True,
    target_self: bool = False,
) -> str:
    """Validate an Auto Assembler script for syntax errors without executing it.

    Embedded {$lua}/LuaCall blocks require CE_MCP_ALLOW_LUA_EXEC=1 (or CE_MCP_PROFILE=full)
    because Cheat Engine evaluates {$lua} blocks during syntax validation.
    Injection directives ({$c}/{$ccode}, loadlibrary, createthread, loadbinary) require
    CE_MCP_ALLOW_INJECTION=1 (or CE_MCP_PROFILE=full).
    Returns {success, valid: bool, errors: [str]}.
    enable: True checks the [Enable] section; False checks [Disable].
    target_self: if True, validates against CE's own process instead of the target.
    """
    blocked = _check_auto_assemble_directives(script)
    if blocked:
        return blocked
    return format_result(ce_client.send_command("auto_assemble_check", {
        "script": script,
        "enable": enable,
        "target_self": target_self,
    }))


@mcp.tool()
def compile_c_code(
    source: str,
    address: str | None = None,
    target_self: bool = False,
    kernelmode: bool = False,
) -> str:
    """Compile C source code using CE's built-in TCC compiler.

    Does not require an attached process unless an address is provided.
    Returns {success, symbols: {name: address}, errors: [str]}.
    If TCC is unavailable: {success=false, error="TCC compiler not available",
    error_code="CE_API_UNAVAILABLE"}.
    """
    params: dict = {"source": source, "target_self": target_self, "kernelmode": kernelmode}
    if address is not None:
        params["address"] = address
    return format_result(ce_client.send_command("compile_c_code", params))


@mcp.tool()
def compile_cs_code(
    source: str,
    references: list | None = None,
    core_assembly: str | None = None,
) -> str:
    """Compile C# source code using CE's .NET compiler (requires .NET 4+).

    Returns {success, assembly_handle: str} where assembly_handle is the path to
    the generated assembly. On .NET runtime absent:
    {success=false, error_code="CE_API_UNAVAILABLE"}.
    """
    params: dict = {"source": source, "references": references or []}
    if core_assembly is not None:
        params["core_assembly"] = core_assembly
    return format_result(ce_client.send_command("compile_cs_code", params))


@mcp.tool()
def generate_api_hook_script(
    address: str,
    target_address: str,
    code_to_execute: str = "",
) -> str:
    """Generate an Auto Assembler script that hooks a function and redirects it.

    Requires an attached process. address is the function to hook;
    target_address is where execution should jump after the hook.
    code_to_execute is optional extra AA code inserted into the generated script.
    Returns {success, script: str}.
    """
    return format_result(ce_client.send_command("generate_api_hook_script", {
        "address": address,
        "target_address": target_address,
        "code_to_execute": code_to_execute,
    }))


@mcp.tool()
def generate_code_injection_script(address: str) -> str:
    """Generate a boilerplate code-injection Auto Assembler script for an address.

    Requires an attached process.
    Returns {success, script: str}; the script can be used as a starting point
    for patching code at that location.
    """
    return format_result(ce_client.send_command("generate_code_injection_script", {
        "address": address,
    }))


@mcp.tool()
def ping() -> str:
    """Check connectivity and get version info."""
    return format_result(ce_client.send_command("ping"))

# --- DEBUG OUTPUT & MULTIMEDIA (Unit 23) ---

@mcp.tool()
def output_debug_string(message: str) -> str:
    """Post a message to the Windows debugger via OutputDebugString (readable with tools like DebugView)."""
    return format_result(ce_client.send_command("output_debug_string", {"message": message}))

@mcp.tool()
def speak_text(text: str, english_only: bool = False) -> str:
    """Speak text via Windows SAPI text-to-speech. Set english_only=True to force the English voice."""
    return format_result(ce_client.send_command("speak_text", {"text": text, "english_only": english_only}))

@mcp.tool()
def play_sound(filename: str) -> str:
    """Play a WAV sound file by filename. Path must not contain '..' directory traversal."""
    return format_result(ce_client.send_command("play_sound", {"filename": filename}))

@mcp.tool()
def beep() -> str:
    """Play a simple system beep sound."""
    return format_result(ce_client.send_command("beep", {}))

@mcp.tool()
def set_progress_state(state: str) -> str:
    """Set the Cheat Engine taskbar progress state. Valid states: none, normal, paused, error, indeterminate."""
    return format_result(ce_client.send_command("set_progress_state", {"state": state}))

@mcp.tool()
def set_progress_value(current: int, max: int) -> str:
    """Set the Cheat Engine taskbar progress bar position. Provide current value and maximum value."""
    return format_result(ce_client.send_command("set_progress_value", {"current": current, "max": max}))
# --- THREADING & SYNCHRONIZATION (Unit-22) ---

@mcp.tool()
def create_thread(code: str, arg: str = "") -> str:
    """Execute Lua code in a new CE thread.

    SECURITY WARNING: This tool executes arbitrary Lua code inside CE's process,
    carrying the same risk as evaluate_lua. Only use with trusted code.

    Returns {success, thread_id}.
    """
    return format_result(ce_client.send_command("create_thread", {"code": code, "arg": arg}))

@mcp.tool()
def get_global_variable(name: str) -> str:
    """Read a global variable from CE's main Lua state.

    Useful for reading values set by scripts running in other threads.
    Returns {success, value} where value is stringified via tostring().
    """
    return format_result(ce_client.send_command("get_global_variable", {"name": name}))

@mcp.tool()
def set_global_variable(name: str, value: str) -> str:
    """Write a global variable in CE's main Lua state.

    Useful for passing values to scripts running in other threads.
    Returns {success}.
    """
    return format_result(ce_client.send_command("set_global_variable", {"name": name, "value": value}))

@mcp.tool()
def queue_to_main_thread(code: str) -> str:
    """Queue Lua code to run on CE's main thread without waiting for its result.

    SECURITY WARNING: This tool executes arbitrary Lua code inside CE's process
    on the main thread, carrying the same risk as evaluate_lua. Only use with
    trusted code.

    Returns {success}.
    """
    return format_result(ce_client.send_command("queue_to_main_thread", {"code": code}))

@mcp.tool()
def check_synchronize() -> str:
    """Process queued main-thread calls (checkSynchronize).

    Call this from an infinite loop in the main thread when using threading
    and synchronize calls. Returns {success}.
    """
    return format_result(ce_client.send_command("check_synchronize"))

@mcp.tool()
def in_main_thread() -> str:
    """Check whether the current code is running in CE's main thread.

    Returns {success, is_main_thread}.
    """
    return format_result(ce_client.send_command("in_main_thread"))
# >>> BEGIN UNIT-20b Shell Execution <<<
@mcp.tool()
def run_command(command: str, args: str = "") -> str:
    """Execute a shell command in the host OS. SECURITY: Arbitrary code execution.

    REQUIRES environment variable CE_MCP_ALLOW_SHELL=1 (or CE_MCP_PROFILE=full).
    By default, this tool returns a PERMISSION_DENIED error.

    Args:
        command: Command path or name (e.g. "notepad.exe", "cmd.exe").
        args: Arguments string.

    Returns JSON with: success, output, exit_code.
    """
    return format_result(ce_client.send_command("run_command", {"command": command, "args": args}))

@mcp.tool()
def shell_execute(command: str, args: str = "", verb: str = "open", working_dir: str = "", showcommand: int | None = None) -> str:
    """Invoke Windows ShellExecute. SECURITY: Arbitrary code execution.

    REQUIRES environment variable CE_MCP_ALLOW_SHELL=1 (or CE_MCP_PROFILE=full).

    Args:
        command: Command or file to execute.
        args: Arguments string.
        verb: ShellExecute verb. CE currently supports "open" only.
        working_dir: Working directory (empty for current).
        showcommand: Optional Win32 show command integer.

    Returns JSON with: success.
    """
    params = {
        "command": command,
        "args": args,
        "verb": verb,
        "working_dir": working_dir,
    }
    if showcommand is not None:
        params["showcommand"] = showcommand
    return format_result(ce_client.send_command("shell_execute", params))
# >>> END UNIT-20b <<<
# >>> BEGIN UNIT-20a File IO Clipboard <<<

@mcp.tool()
def file_exists(filename: str) -> str:
    """Check whether a file exists at the given path. Returns {success, exists: bool}."""
    return format_result(ce_client.send_command("file_exists", {"filename": filename}))

@mcp.tool()
def delete_file(filename: str) -> str:
    """Delete a file at the given path. Returns {success}.

    WARNING: This is a destructive operation. The file will be permanently deleted
    from disk. Path traversal sequences ('..') are blocked by the bridge. Use with
    extreme caution: there is no undo. Requires CE_MCP_ALLOW_FS_WRITE=1 (or CE_MCP_PROFILE=full).
    """
    return format_result(ce_client.send_command("delete_file", {"filename": filename}))

@mcp.tool()
def get_file_list(path: str) -> str:
    """List files in the given directory path. Returns {success, count, files: [str]}."""
    return format_result(ce_client.send_command("get_file_list", {"path": path}))

@mcp.tool()
def get_directory_list(path: str) -> str:
    """List subdirectories in the given directory path. Returns {success, count, directories: [str]}."""
    return format_result(ce_client.send_command("get_directory_list", {"path": path}))

@mcp.tool()
def get_temp_folder() -> str:
    """Return the path to the system temp folder. Returns {success, path: str}."""
    return format_result(ce_client.send_command("get_temp_folder"))

@mcp.tool()
def get_file_version(filename: str) -> str:
    """Get the version info of a file (major, minor, release, build). Returns {success, major, minor, release, build, version_string}."""
    return format_result(ce_client.send_command("get_file_version", {"filename": filename}))

@mcp.tool()
def read_clipboard() -> str:
    """Read text from the system clipboard. Returns {success, text: str}."""
    return format_result(ce_client.send_command("read_clipboard"))

@mcp.tool()
def write_clipboard(text: str) -> str:
    """Write text to the system clipboard. Returns {success}."""
    return format_result(ce_client.send_command("write_clipboard", {"text": text}))

# >>> END UNIT-20a <<<
# >>> BEGIN UNIT-19 Structure Management <<<

@mcp.tool()
def create_structure(name: str) -> str:
    """Create a new empty CE structure definition and add it to the global list.

    Args:
        name: The name for the new structure.

    Returns JSON with: success, structure_id.
    """
    return format_result(ce_client.send_command("create_structure", {"name": name}))


@mcp.tool()
def get_structure_by_name(name: str) -> str:
    """Find a CE structure by name in the global structure list.

    Args:
        name: The structure name to search for.

    Returns JSON with: success, structure_id, name, element_count, size.
    """
    return format_result(ce_client.send_command("get_structure_by_name", {"name": name}))


@mcp.tool()
def add_element_to_structure(structure_id: int, name: str, offset: int, type: str) -> str:
    """Add a new element to an existing CE structure.

    Args:
        structure_id: The structure ID returned by create_structure or get_structure_by_name.
        name: The element name.
        offset: The byte offset of the element within the structure.
        type: The variable type. Accepted values: byte, word, dword, qword,
              float, single, double, string, aob, bytearray, pointer.

    Returns JSON with: success, element_index.
    """
    return format_result(ce_client.send_command("add_element_to_structure", {
        "structure_id": structure_id,
        "name": name,
        "offset": offset,
        "type": type,
    }))


@mcp.tool()
def get_structure_elements(structure_id: int) -> str:
    """Get all elements of a CE structure.

    Args:
        structure_id: The structure ID.

    Returns JSON with: success, structure_id, elements (list of {name, offset, type, size}).
    """
    return format_result(ce_client.send_command("get_structure_elements", {"structure_id": structure_id}))


@mcp.tool()
def export_structure_to_xml(structure_id: int) -> str:
    """Export a CE structure definition as XML.

    Args:
        structure_id: The structure ID.

    Returns JSON with: success, xml (XML string representation of the structure).
    """
    return format_result(ce_client.send_command("export_structure_to_xml", {"structure_id": structure_id}))


@mcp.tool()
def delete_structure(structure_id: int) -> str:
    """Delete a CE structure from the global list and free it.

    Args:
        structure_id: The structure ID to delete.

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("delete_structure", {"structure_id": structure_id}))

# >>> END UNIT-19 <<<
# >>> BEGIN UNIT-18 Cheat Table Records <<<

@mcp.tool()
def load_table(filename: str, merge: bool = False) -> str:
    """Load a Cheat Engine table (.ct) file into the current session.

    Args:
        filename: Path to the .ct or .cetrainer file to load.
        merge: If True, merge with the current table instead of replacing it.

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("load_table", {"filename": filename, "merge": merge}))

@mcp.tool()
def save_table(filename: str, protect: bool = False) -> str:
    """Save the current cheat table to a file.

    Args:
        filename: Destination path for the .ct or .cetrainer file.
        protect: If True and the filename has a .cetrainer extension, protect it from normal reading.

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("save_table", {"filename": filename, "protect": protect}))

@mcp.tool()
def get_address_list(offset: int = 0, limit: int = 100) -> str:
    """List memory records in the current cheat table's address list.

    Args:
        offset: Zero-based index of the first record to return.
        limit: Maximum number of records to return (default 100).

    Returns JSON with: success, total, offset, limit, returned, records (list of
    {id, description, address, type, value, offsets, enabled}).
    """
    return format_result(ce_client.send_command("get_address_list", {"offset": offset, "limit": limit}))

@mcp.tool()
def get_memory_record(id: int | None = None, description: str | None = None) -> str:
    """Retrieve a single memory record by ID or description.

    Args:
        id: Unique numeric ID of the memory record.
        description: Description string of the memory record (used when id is not provided).

    Returns JSON with: success, record ({id, description, address, type, value, offsets, enabled}).
    """
    params = {}
    if id is not None:
        params["id"] = id
    if description is not None:
        params["description"] = description
    return format_result(ce_client.send_command("get_memory_record", params))

@mcp.tool()
def create_memory_record(description: str, address: str, var_type: str = "dword") -> str:
    """Create a new memory record in the cheat table address list.

    Args:
        description: Human-readable label for the new entry.
        address: Address string (hex, symbol, or pointer expression) to watch.
        var_type: Variable type: byte, word, dword, qword, float, double, string, bytearray (default: dword).

    Returns JSON with: success, id, record ({id, description, address, type, value, offsets, enabled}).
    """
    return format_result(ce_client.send_command("create_memory_record", {
        "description": description,
        "address": address,
        "type": var_type,
    }))

@mcp.tool()
def delete_memory_record(id: int) -> str:
    """Delete a memory record from the cheat table address list by ID.

    Args:
        id: Unique numeric ID of the memory record to delete.

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("delete_memory_record", {"id": id}))

@mcp.tool()
def get_memory_record_value(id: int) -> str:
    """Read the current value of a memory record as a string.

    Args:
        id: Unique numeric ID of the memory record.

    Returns JSON with: success, value (string representation of the current value).
    """
    return format_result(ce_client.send_command("get_memory_record_value", {"id": id}))

@mcp.tool()
def set_memory_record_value(id: int, value: str) -> str:
    """Write a value to a memory record (and therefore to the target process memory).

    Args:
        id: Unique numeric ID of the memory record to update.
        value: New value as a string (e.g. "100", "3.14", "FF AA BB").

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("set_memory_record_value", {"id": id, "value": value}))

@mcp.tool()
def create_pointer_record(
    description: str,
    base: str,
    offsets: list[int],
    var_type: str = "dword",
    parent_id: int | None = None,
) -> str:
    """Create a multi-level pointer memory record in the cheat table address list.

    Offsets are accepted in the same top-down order as read_pointer_chain
    (e.g. offsets=[0x10, 0x20, 0x8] for [[base+0x10]+0x20]+0x8).

    Args:
        description: Human-readable label for the pointer entry.
        base: Static base address or module+offset (e.g. "game.exe+0x1A2B30").
        offsets: Non-empty list of integer offsets from base to final field.
        var_type: Variable type: byte, word, dword, qword, float, double, string, bytearray (default: dword).
        parent_id: Optional ID of a group header or parent record to nest this entry under.

    Returns JSON with: success, id, record.
    """
    params = {"description": description, "base": base, "offsets": offsets, "type": var_type}
    if parent_id is not None:
        params["parent_id"] = parent_id
    return format_result(ce_client.send_command("create_pointer_record", params))

@mcp.tool()
def create_script_record(description: str, script: str, parent_id: int | None = None) -> str:
    """Create an Auto Assembler script entry (vtAutoAssembler) in the cheat table.

    Embedded {$lua}/LuaCall blocks require CE_MCP_ALLOW_LUA_EXEC=1 (or CE_MCP_PROFILE=full).
    Injection directives ({$c}/{$ccode}, loadlibrary, createthread, loadbinary) require
    CE_MCP_ALLOW_INJECTION=1 (or CE_MCP_PROFILE=full).

    Args:
        description: Human-readable label for the script entry.
        script: Full Auto Assembler script (typically with [ENABLE] and [DISABLE] sections).
        parent_id: Optional ID of a group header or parent record to nest this entry under.

    Returns JSON with: success, id, record.
    """
    blocked = _check_auto_assemble_directives(script)
    if blocked:
        return blocked
    params = {"description": description, "script": script}
    if parent_id is not None:
        params["parent_id"] = parent_id
    return format_result(ce_client.send_command("create_script_record", params))

@mcp.tool()
def create_group_header(description: str, parent_id: int | None = None) -> str:
    """Create a collapsible group header entry in the cheat table to organize records.

    Args:
        description: Folder/section title shown in the cheat table.
        parent_id: Optional ID of a parent group header for nested groups.

    Returns JSON with: success, id, record.
    """
    params = {"description": description}
    if parent_id is not None:
        params["parent_id"] = parent_id
    return format_result(ce_client.send_command("create_group_header", params))

@mcp.tool()
def set_memory_record_active(id: int, active: bool) -> str:
    """Enable or disable a cheat table memory record (toggles Auto Assembler scripts or value freezes).

    Args:
        id: Unique numeric ID of the memory record.
        active: True to enable/activate, False to disable/deactivate.

    Returns JSON with: success, id, requested, active, record.
    """
    return format_result(ce_client.send_command("set_memory_record_active", {"id": id, "active": active}))

# >>> END UNIT-18 <<<
# --- INPUT AUTOMATION (Unit-17): system-wide, no process guard required ---

@mcp.tool()
def get_pixel(x: int, y: int) -> str:
    """Get the colour of a screen pixel at (x, y). Returns r, g, b channels and the raw COLORREF integer."""
    return format_result(ce_client.send_command("get_pixel", {"x": x, "y": y}))

@mcp.tool()
def get_mouse_pos() -> str:
    """Get the current mouse cursor position. Returns x and y screen coordinates."""
    return format_result(ce_client.send_command("get_mouse_pos"))

@mcp.tool()
def set_mouse_pos(x: int, y: int) -> str:
    """Move the mouse cursor to screen position (x, y)."""
    return format_result(ce_client.send_command("set_mouse_pos", {"x": x, "y": y}))

@mcp.tool()
def is_key_pressed(vk: int) -> str:
    """Check whether a key is currently held down.
    vk is a Windows virtual-key code (e.g. 0x41 for 'A', 0x20 for Space, 0x01 for left mouse button).
    Returns pressed: bool."""
    return format_result(ce_client.send_command("is_key_pressed", {"vk": vk}))

@mcp.tool()
def key_down(vk: int) -> str:
    """Simulate pressing a key down (does NOT release it automatically).
    vk is a Windows virtual-key code (e.g. 0x41 for 'A', 0x20 for Space)."""
    return format_result(ce_client.send_command("key_down", {"vk": vk}))

@mcp.tool()
def key_up(vk: int) -> str:
    """Release a key that was pressed with key_down.
    vk is a Windows virtual-key code (e.g. 0x41 for 'A', 0x20 for Space)."""
    return format_result(ce_client.send_command("key_up", {"vk": vk}))

@mcp.tool()
def do_key_press(vk: int) -> str:
    """Simulate a full key press (down + up) for the given key.
    vk is a Windows virtual-key code (e.g. 0x41 for 'A', 0x20 for Space)."""
    return format_result(ce_client.send_command("do_key_press", {"vk": vk}))

@mcp.tool()
def get_screen_info() -> str:
    """Get the primary screen dimensions and DPI. Returns width, height (pixels) and dpi."""
    return format_result(ce_client.send_command("get_screen_info"))
# --- WINDOW / GUI TOOLS (Unit-16) ---

@mcp.tool()
def find_window(title: str | None = None, class_name: str | None = None) -> str:
    """Find a top-level window by title and/or class name (system-wide, no process required).

    At least one of title or class_name must be provided.
    Returns {success, handle} on success or {success=false, error_code="NOT_FOUND"} when
    no matching window exists.
    """
    params = {}
    if title is not None:
        params["title"] = title
    if class_name is not None:
        params["class_name"] = class_name
    return format_result(ce_client.send_command("find_window", params))

@mcp.tool()
def get_window_caption(handle: str) -> str:
    """Return the caption (title bar text) of a window given its handle (hex string)."""
    return format_result(ce_client.send_command("get_window_caption", {"handle": handle}))

@mcp.tool()
def get_window_class_name(handle: str) -> str:
    """Return the window class name of a window given its handle (hex string)."""
    return format_result(ce_client.send_command("get_window_class_name", {"handle": handle}))

@mcp.tool()
def get_window_process_id(handle: str) -> str:
    """Return the process ID that owns a window given its handle (hex string)."""
    return format_result(ce_client.send_command("get_window_process_id", {"handle": handle}))

@mcp.tool()
def send_window_message(handle: str, msg: int, wparam: int = 0, lparam: int = 0) -> str:
    """Send a Windows message (WM_*) to a window.

    handle  -- hex window handle string
    msg     -- message ID (e.g. 0x000F for WM_PAINT)
    wparam  -- WPARAM value (default 0)
    lparam  -- LPARAM value (default 0)

    Returns {success, result} where result is the integer return value of SendMessage.
    """
    return format_result(ce_client.send_command("send_window_message", {
        "handle": handle,
        "msg": msg,
        "wparam": wparam,
        "lparam": lparam,
    }))

@mcp.tool()
def show_message(message: str) -> str:
    """Show a modal message dialog in Cheat Engine.

    WARNING: NOT SAFE FOR AUTOMATED WORKFLOWS:
    This call BLOCKS the CE main thread until the user dismisses the dialog by
    clicking OK.  Do not invoke from automation that expects a timely response.

    Returns {success} after the user closes the dialog.
    """
    return format_result(ce_client.send_command("show_message", {"message": message}))

@mcp.tool()
def input_query(caption: str, prompt: str, default: str = "") -> str:
    """Show a modal text-input dialog in Cheat Engine and return what the user typed.

    WARNING: NOT SAFE FOR AUTOMATED WORKFLOWS:
    This call BLOCKS the CE main thread until the user submits or cancels the dialog.
    Do not invoke from automation that expects a timely response.

    Returns {success, value, cancelled}.  If cancelled is true, value is an empty string.
    """
    return format_result(ce_client.send_command("input_query", {
        "caption": caption,
        "prompt": prompt,
        "default": default,
    }))

@mcp.tool()
def show_selection_list(caption: str, prompt: str, options: list) -> str:
    """Show a modal list-selection dialog in Cheat Engine.

    WARNING: NOT SAFE FOR AUTOMATED WORKFLOWS:
    This call BLOCKS the CE main thread until the user picks an item or cancels.
    Do not invoke from automation that expects a timely response.

    options -- list of strings to display
    Returns {success, selected_index, selected_value, cancelled}.
    selected_index is -1 and cancelled is true when the user dismisses without selecting.
    """
    return format_result(ce_client.send_command("show_selection_list", {
        "caption": caption,
        "prompt": prompt,
        "options": options,
    }))

# --- UNIT 15: ADVANCED SCANNING ---

@mcp.tool()
def aob_scan_unique(pattern: str, protection: str = "+X") -> str:
    """Scan for an AOB pattern that must match exactly once. Returns {success, address} or error with count.
    Use this when you expect a signature to be unique in the process."""
    return format_result(ce_client.send_command("aob_scan_unique", {"pattern": pattern, "protection": protection}))

@mcp.tool()
def aob_scan_module(pattern: str, module_name: str, protection: str = "+X", limit: int = 1000) -> str:
    """Scan for an AOB pattern restricted to a specific module's memory range.
    Returns {success, count, addresses: [str]}."""
    return format_result(ce_client.send_command("aob_scan_module", {
        "pattern": pattern,
        "module_name": module_name,
        "protection": protection,
        "limit": limit,
    }))

@mcp.tool()
def aob_scan_module_unique(pattern: str, module_name: str, protection: str = "+X") -> str:
    """Scan for an AOB pattern in a specific module that must match exactly once.
    Returns {success, address} or error with count."""
    return format_result(ce_client.send_command("aob_scan_module_unique", {
        "pattern": pattern,
        "module_name": module_name,
        "protection": protection
    }))

@mcp.tool()
def pointer_rescan(value: str, previous_results_file: str | None = None) -> str:
    """Blocks the GUI and requires a prior pointer scan. Prefer validate_pointer_chains. May return CE_API_UNAVAILABLE.
    Returns {success, result_count}. Run a Pointer Scanner scan in CE first."""
    params = {"value": value}
    if previous_results_file:
        params["previous_results_file"] = previous_results_file
    return format_result(ce_client.send_command("pointer_rescan", params))

@mcp.tool()
def create_persistent_scan(name: str) -> str:
    """Create a named, stateful memory scan session. Use the name with persistent_scan_* tools.
    Returns {success, scan_name}."""
    return format_result(ce_client.send_command("create_persistent_scan", {"name": name}))

@mcp.tool()
def persistent_scan_first_scan(name: str, value: str | None = None, type: str = "dword", scan_option: str = "exact", value2: str | None = None) -> str:
    """Run the first scan on a named persistent scan session.
    Types: byte, word, dword, qword, float, double, string.
    Scan options: exact, unknown, between, bigger, smaller.
    'between' needs two bounds: pass value2, or put both in value as "min,max" (e.g. value="0,1").
    'unknown' takes no value.
    Returns {success, scan_name, count}."""
    params = {"name": name, "type": type, "scan_option": scan_option}
    if value is not None:
        params["value"] = value
    if value2 is not None:
        params["value2"] = value2
    return format_result(ce_client.send_command("persistent_scan_first_scan", params))

@mcp.tool()
def persistent_scan_next_scan(name: str, value: str | None = None, scan_option: str = "exact", value2: str | None = None) -> str:
    """Narrow down results with a next scan on a named persistent scan session.
    Scan options: exact, between, bigger, smaller, increased, decreased, increased_by, decreased_by, changed, unchanged.
    'between' needs two bounds: pass value2, or put both in value as "min,max".
    Returns {success, scan_name, count}."""
    params = {"name": name, "scan_option": scan_option}
    if value is not None:
        params["value"] = value
    if value2 is not None:
        params["value2"] = value2
    return format_result(ce_client.send_command("persistent_scan_next_scan", params))

@mcp.tool()
def persistent_scan_get_results(name: str, offset: int = 0, limit: int = 100) -> str:
    """Get paginated results from a named persistent scan session.
    Returns {success, total, offset, limit, results: [{address, value}]}."""
    return format_result(ce_client.send_command("persistent_scan_get_results", {
        "name": name,
        "offset": offset,
        "limit": limit
    }))

@mcp.tool()
def persistent_scan_destroy(name: str) -> str:
    """Destroy a named persistent scan session and free its memory.
    Returns {success, scan_name, destroyed}."""
    return format_result(ce_client.send_command("persistent_scan_destroy", {"name": name}))
# --- MEMORY OPERATIONS (Unit 14) ---

@mcp.tool()
def copy_memory(source: str, size: int, dest: str | None = None, method: int = 0) -> str:
    """Copy memory between addresses. Methods: 0=target→target, 1=target→CE, 2=CE→target, 3=CE→CE. Returns dest_address allocated by CE if dest is None."""
    return format_result(ce_client.send_command("copy_memory", {
        "source": source, "size": size, "dest": dest, "method": method
    }))

@mcp.tool()
def compare_memory(addr1: str, addr2: str, size: int, method: int = 0) -> str:
    """Compare two memory regions. Methods: 0=target/target, 1=addr1=target addr2=CE, 2=both CE. Returns equal flag and first_diff byte index (-1 if equal)."""
    return format_result(ce_client.send_command("compare_memory", {
        "addr1": addr1, "addr2": addr2, "size": size, "method": method
    }))

@mcp.tool()
def write_region_to_file(address: str, size: int, filename: str) -> str:
    """Write a memory region to a file. Filename must be an absolute path and must not contain '..' components."""
    return format_result(ce_client.send_command("write_region_to_file", {
        "address": address, "size": size, "filename": filename
    }))

@mcp.tool()
def read_region_from_file(filename: str, destination: str) -> str:
    """Read a file into memory at the given destination address. Filename must be an absolute path and must not contain '..' components."""
    return format_result(ce_client.send_command("read_region_from_file", {
        "filename": filename, "destination": destination
    }))

@mcp.tool()
def md5_memory(address: str, size: int) -> str:
    """Calculate the MD5 hash of a memory region. Returns the hash as a hex string."""
    return format_result(ce_client.send_command("md5_memory", {
        "address": address, "size": size
    }))

@mcp.tool()
def md5_file(filename: str) -> str:
    """Calculate the MD5 hash of a file on the CE host. Filename must not contain '..' components."""
    return format_result(ce_client.send_command("md5_file", {"filename": filename}))

@mcp.tool()
def create_section(size: int) -> str:
    """Create a Windows section (shared memory) of the given size. Returns a handle as a hex string."""
    return format_result(ce_client.send_command("create_section", {"size": size}))

@mcp.tool()
def map_view_of_section(handle: str, address: str | None = None, size: int = 0) -> str:
    """Map a section into the target process. 'handle' is from create_section. 'address' is optional preferred base. Returns mapped_address."""
    return format_result(ce_client.send_command("map_view_of_section", {
        "handle": handle, "address": address, "size": size
    }))

# >>> BEGIN UNIT-12 Symbol Management <<<
@mcp.tool()
def register_symbol(name: str, address: str, do_not_save: bool = False) -> str:
    """Register a user-defined symbol with a given name and address.

    Args:
        name: Symbol name to register.
        address: Address to bind to the symbol (hex string or decimal).
        do_not_save: If True, this symbol is not persisted when the CE table is saved.

    Returns JSON with: success, name, address.
    """
    return format_result(ce_client.send_command("register_symbol", {
        "name": name, "address": address, "do_not_save": do_not_save
    }))

@mcp.tool()
def unregister_symbol(name: str) -> str:
    """Remove a previously registered user-defined symbol.

    Args:
        name: Symbol name to unregister.

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("unregister_symbol", {"name": name}))

@mcp.tool()
def enum_registered_symbols() -> str:
    """List all user-registered symbols.

    Returns JSON with: success, count, symbols (list of {name, address, module}).
    """
    return format_result(ce_client.send_command("enum_registered_symbols"))

@mcp.tool()
def delete_all_registered_symbols() -> str:
    """Delete every user-registered symbol (both AA and Lua).

    Returns JSON with: success, deleted_count.
    """
    return format_result(ce_client.send_command("delete_all_registered_symbols"))

@mcp.tool()
def enable_windows_symbols() -> str:
    """Trigger download and load of Windows PDB symbol files.

    Note: The actual PDB download and indexing is asynchronous; this call returns
    immediately once the process has been initiated by Cheat Engine.

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("enable_windows_symbols"))

@mcp.tool()
def enable_kernel_symbols() -> str:
    """Enable kernel-mode symbol resolution (requires DBK driver).

    Returns JSON with: success.
    On failure returns error_code DBK_NOT_LOADED if the kernel driver is absent.
    """
    return format_result(ce_client.send_command("enable_kernel_symbols"))

@mcp.tool()
def get_symbol_info(name: str) -> str:
    """Retrieve detailed information about a known symbol.

    Requires an attached process.

    Args:
        name: Symbol or export name to look up.

    Returns JSON with: success, name, address, module, size.
    Returns error_code NOT_FOUND if the symbol is unknown.
    """
    return format_result(ce_client.send_command("get_symbol_info", {"name": name}))

@mcp.tool()
def get_module_size(module_name: str) -> str:
    """Get the in-memory size of a loaded module.

    Requires an attached process.

    Args:
        module_name: Module filename (e.g. 'kernel32.dll').

    Returns JSON with: success, size.
    """
    return format_result(ce_client.send_command("get_module_size", {"module_name": module_name}))

@mcp.tool()
def load_new_symbols() -> str:
    """Scan for newly loaded modules and import their symbols.

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("load_new_symbols"))

@mcp.tool()
def reinitialize_symbol_handler() -> str:
    """Perform a full reset and reload of the Cheat Engine symbol handler.

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("reinitialize_symbol_handler"))
# >>> END UNIT-12 <<<
# --- UNIT-11: DEBUG CONTEXT + PER-THREAD BREAKPOINTS ---

@mcp.tool()
def debug_get_context(extra_regs: bool = False) -> str:
    """Get the current thread's CPU register context. Set extra_regs=True to include XMM0-15 and FP0-7."""
    return format_result(ce_client.send_command("debug_get_context", {"extra_regs": extra_regs}))

@mcp.tool()
def debug_set_context(registers: dict) -> str:
    """Set CPU register values in the paused thread. Pass a dict like {\"RAX\": \"0x1234\", \"RIP\": \"0x140001000\"}."""
    return format_result(ce_client.send_command("debug_set_context", {"registers": registers}))

@mcp.tool()
def debug_get_xmm_pointer(xmm_nr: int = 0) -> str:
    """Return the CE-local memory address of an XMM register (0-15) for the currently broken thread."""
    return format_result(ce_client.send_command("debug_get_xmm_pointer", {"xmm_nr": xmm_nr}))

@mcp.tool()
def debug_set_last_branch_recording(enable: bool) -> str:
    """Enable or disable Intel LBR (Last Branch Recording). Requires kernel-mode debugger."""
    return format_result(ce_client.send_command("debug_set_last_branch_recording", {"enable": enable}))

@mcp.tool()
def debug_get_last_branch_record(index: int) -> str:
    """Get the from/to addresses of a Last Branch Record entry at the given index."""
    return format_result(ce_client.send_command("debug_get_last_branch_record", {"index": index}))

@mcp.tool()
def debug_set_breakpoint_for_thread(thread_id: int, address: str, size: int = 1, trigger: str = "execute", timeout_ms: int = 60000) -> str:
    """Set a breakpoint that fires only on a specific thread. trigger: execute|write|read|access."""
    if not _between(timeout_ms, 1000, 600000):
        return _invalid("timeout_ms must be 1000..600000")
    return format_result(ce_client.send_command("debug_set_breakpoint_for_thread", {
        "timeout_ms": timeout_ms,
        "thread_id": thread_id,
        "address": address,
        "size": size,
        "trigger": trigger,
    }))

@mcp.tool()
def debug_remove_breakpoint_for_thread(thread_id: int, address: str) -> str:
    """Remove a per-thread breakpoint at the given address for the given thread."""
    return format_result(ce_client.send_command("debug_remove_breakpoint_for_thread", {
        "thread_id": thread_id,
        "address": address,
    }))

# --- DEBUGGER CONTROL (Unit 10) ---

@mcp.tool()
def debug_process(interface: int = 0) -> str:
    """Start the CE debugger for the currently opened process.

    interface: CE debugger interface enum.
      0 = default, 1 = Windows native, 2 = VEH debugger,
      3 = kernel debugger (DBK), 4 = DBVM.
    Requires a process to be attached. Returns {success, interface_used, interface_name}.
    """
    return format_result(ce_client.send_command("debug_process", {"interface": interface}))

@mcp.tool()
def debug_is_debugging() -> str:
    """Check whether the CE debugger has been started.

    Always safe to call; no process guard. Returns {success, is_debugging: bool}.
    """
    return format_result(ce_client.send_command("debug_is_debugging"))

@mcp.tool()
def debug_get_current_debugger_interface() -> str:
    """Return the active debugger interface used by CE.

    Returns {success, interface: int | null, interface_name: str}.
    interface_name values: 'windows_native', 'veh', 'kernel', 'mac_native', 'gdb', 'none'.
    """
    return format_result(ce_client.send_command("debug_get_current_debugger_interface"))

@mcp.tool()
def debug_break_thread(thread_id: int) -> str:
    """Break a specific thread by its thread ID.

    The thread may not stop instantly: it must be scheduled to run first.
    Requires the debugger to be attached. Returns {success}.
    """
    return format_result(ce_client.send_command("debug_break_thread", {"thread_id": thread_id}))

@mcp.tool()
def debug_continue(method: str = "run") -> str:
    """Continue execution from a breakpoint.

    method: one of 'run' (co_run), 'step_into' (co_stepinto), 'step_over' (co_stepover).
    Requires the debugger to be attached. Returns {success}.
    """
    return format_result(ce_client.send_command("debug_continue", {"method": method}))

@mcp.tool()
def debug_detach() -> str:
    """Detach the debugger from the target process if possible.

    Returns {success, detached: bool}. Safe to call when no debugger is active.
    """
    return format_result(ce_client.send_command("debug_detach"))

@mcp.tool()
def pause_process() -> str:
    """Pause (freeze) the currently opened process using CE's global pause() function.

    Requires a process to be attached. Returns {success}.
    """
    return format_result(ce_client.send_command("pause_process"))

@mcp.tool()
def unpause_process() -> str:
    """Resume (unfreeze) the currently opened process using CE's global unpause() function.

    Requires a process to be attached. Returns {success}.
    """
    return format_result(ce_client.send_command("unpause_process"))
# --- CODE INJECTION & EXECUTION ---

@mcp.tool()
def inject_dll(filepath: str, skip_symbol_reload: bool = False) -> str:
    """Inject a DLL into the currently attached target process.

    Security warning: Executes arbitrary code in the target process. Use with caution.

    Args:
        filepath: Absolute path to the DLL or dylib to inject.
        skip_symbol_reload: If True, skips waiting for symbol reload after injection.

    Returns:
        JSON with {success}.
    """
    return format_result(ce_client.send_command("inject_dll", {
        "filepath": filepath,
        "skip_symbol_reload": skip_symbol_reload,
    }))

@mcp.tool()
def inject_dotnet_dll(
    filepath: str,
    class_name: str,
    method_name: str,
    param: str = "",
    timeout: int = -1,
) -> str:
    """Inject a .NET DLL and invoke a static method in the target process.

    Security warning: Executes arbitrary code in the target process. Use with caution.

    The method must be declared as: public static int MethodName(string parameters).

    Args:
        filepath: Absolute path to the managed (.NET) DLL.
        class_name: Fully-qualified class name (e.g. 'MyNamespace.MyClass').
        method_name: Name of the static method to call.
        param: String parameter passed to the method.
        timeout: Milliseconds to wait for return (-1 = wait indefinitely).

    Returns:
        JSON with {success, result} where result is the integer return value.
    """
    return format_result(ce_client.send_command("inject_dotnet_dll", {
        "filepath":    filepath,
        "class_name":  class_name,
        "method_name": method_name,
        "param":       param,
        "timeout":     timeout,
    }))

@mcp.tool()
def execute_code(address: str, param: int = 0, timeout: int = -1) -> str:
    """Call a stdcall function with one argument at the given address in the target process.

    Security warning: Executes arbitrary code in the target process. Use with caution.

    Args:
        address: Address (hex string or symbol) of the function to call.
        param: Integer argument passed as the single parameter.
        timeout: Milliseconds to wait (-1 = indefinitely).

    Returns:
        JSON with {success, return_value}.
    """
    return format_result(ce_client.send_command("execute_code", {
        "address": address,
        "param":   param,
        "timeout": timeout,
    }))

@mcp.tool()
def execute_code_ex(
    call_method: int,
    timeout: int,
    address: str,
    args: list | None = None,
) -> str:
    """Call a function with an explicit calling convention and multiple arguments.

    Security warning: Executes arbitrary code in the target process. Use with caution.

    call_method values:
        0 = stdcall
        1 = cdecl
        2 = thiscall
        3 = fastcall

    Args:
        call_method: Integer calling convention identifier.
        timeout: Milliseconds to wait (-1 = indefinitely, 0 = fire-and-forget).
        address: Address (hex string or symbol) of the function to call.
        args: List of arguments. Each element can be a raw value (CE guesses type)
              or a dict with keys 'type' and 'value'.

    Returns:
        JSON with {success, return_value}.
    """
    return format_result(ce_client.send_command("execute_code_ex", {
        "call_method": call_method,
        "timeout":     timeout,
        "address":     address,
        "args":        args or [],
    }))

@mcp.tool()
def execute_method(
    address: str,
    instance: str,
    args: list | None = None,
    call_method: int = 0,
    timeout: int = -1,
) -> str:
    """Call a C++ instance method with an implicit 'this' pointer in the target process.

    Security warning: Executes arbitrary code in the target process. Use with caution.

    The instance pointer is placed into the register selected by call_method (ECX by default
    for thiscall). If instance is None the call behaves like execute_code_ex.

    Args:
        address: Address (hex string or symbol) of the method to call.
        instance: Address of the object instance ('this' pointer).
        args: List of additional arguments passed after 'this'.
        call_method: Calling convention (0=stdcall, 1=cdecl, 2=thiscall, 3=fastcall).
        timeout: Milliseconds to wait (-1 = indefinitely).

    Returns:
        JSON with {success, return_value}.
    """
    return format_result(ce_client.send_command("execute_method", {
        "address":     address,
        "instance":    instance,
        "args":        args or [],
        "call_method": call_method,
        "timeout":     timeout,
    }))

@mcp.tool()
def execute_code_local(address: str, param: int = 0) -> str:
    """Call a stdcall function inside Cheat Engine's own process (NOT the target).

    Security warning: Executes arbitrary code in the CE process. Use with caution.

    Useful for calling CE internal helpers or code loaded into CE itself.

    Args:
        address: Address within CE's memory space to call.
        param: Integer argument passed as the single parameter.

    Returns:
        JSON with {success, return_value}.
    """
    return format_result(ce_client.send_command("execute_code_local", {
        "address": address,
        "param":   param,
    }))

@mcp.tool()
def execute_code_local_ex(
    address: str,
    args: list | None = None,
    call_method: int = 0,
) -> str:
    """Call a function inside Cheat Engine's own process with explicit calling convention.

    Security warning: Executes arbitrary code in the CE process. Use with caution.

    call_method values:
        0 = stdcall
        1 = cdecl
        2 = thiscall
        3 = fastcall

    Args:
        address: Address within CE's memory space to call.
        args: List of arguments passed to the function.
        call_method: Integer calling convention identifier.

    Returns:
        JSON with {success, return_value}.
    """
    return format_result(ce_client.send_command("execute_code_local_ex", {
        "address":     address,
        "args":        args or [],
        "call_method": call_method,
    }))

# >>> BEGIN UNIT-08 Memory Allocation <<<

@mcp.tool()
def allocate_memory(size: int, base_address: str | None = None, protection: str = "rwx") -> str:
    """Allocate memory in the target process.

    Args:
        size: Number of bytes to allocate.
        base_address: Preferred base address as hex string (e.g. "0x140000000"). Optional.
        protection: Access flags: "r" (read-only), "rw" (read-write),
                    "rx" (read-execute), "rwx" (read-write-execute, default).

    Returns JSON with: success, address.
    """
    params = {"size": size, "protection": protection}
    if base_address is not None:
        params["base_address"] = base_address
    return format_result(ce_client.send_command("allocate_memory", params))

@mcp.tool()
def free_memory(address: str, size: int = 0) -> str:
    """Free memory previously allocated in the target process.

    Args:
        address: Address of the region to free as hex string.
        size: Size of the region in bytes. Use 0 to let the OS determine it (default).

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("free_memory", {"address": address, "size": size}))

@mcp.tool()
def allocate_shared_memory(name: str, size: int) -> str:
    """Create and map a shared memory region in the target process.

    The region is allocated with non-executable protection by default.

    Args:
        name: Unique name for the shared memory object.
        size: Size in bytes. Defaults to 4096 if the region does not yet exist.

    Returns JSON with: success, address.
    """
    return format_result(ce_client.send_command("allocate_shared_memory", {"name": name, "size": size}))

@mcp.tool()
def get_memory_protection(address: str) -> str:
    """Query the protection flags of a memory page in the target process.

    Args:
        address: Address to query as hex string.

    Returns JSON with: success, read (bool), write (bool), execute (bool), raw (PAGE_* name).
    """
    return format_result(ce_client.send_command("get_memory_protection", {"address": address}))

@mcp.tool()
def set_memory_protection(address: str, size: int, read: bool = True, write: bool = True, execute: bool = True) -> str:
    """Change the protection flags of a memory region in the target process.

    Args:
        address: Start address as hex string.
        size: Size in bytes of the region to protect.
        read: Allow read access (default True).
        write: Allow write access (default True).
        execute: Allow execute access (default True).

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("set_memory_protection", {
        "address": address, "size": size, "read": read, "write": write, "execute": execute
    }))

@mcp.tool()
def full_access(address: str, size: int) -> str:
    """Grant full read-write-execute access to a memory region (convenience wrapper).

    Args:
        address: Start address as hex string.
        size: Size in bytes of the region.

    Returns JSON with: success.
    """
    return format_result(ce_client.send_command("full_access", {"address": address, "size": size}))

@mcp.tool()
def allocate_kernel_memory(size: int) -> str:
    """Allocate non-paged kernel memory via the DBK driver.

    Requires the Cheat Engine kernel driver (DBK) to be loaded.

    Args:
        size: Number of bytes to allocate.

    Returns JSON with: success, address.
    Error codes: DBK_NOT_LOADED if the kernel driver is not active.
    """
    return format_result(ce_client.send_command("allocate_kernel_memory", {"size": size}))

# >>> END UNIT-08 <<<
# >>> BEGIN UNIT-07 Process Lifecycle <<<

@mcp.tool()
def open_process(process_id_or_name: str) -> str:
    """Open a process by PID or name and attach Cheat Engine to it.

    Args:
        process_id_or_name: Numeric PID as string (e.g. "12345") or process name (e.g. "notepad.exe").

    Returns:
        JSON with {success, process_id, process_name}.
    """
    return format_result(ce_client.send_command("open_process", {"process_id_or_name": process_id_or_name}))

@mcp.tool()
def get_process_list() -> str:
    """Get the list of running processes on the system.

    Returns:
        JSON with {success, count, processes: [{pid: int, name: str}, ...]}.
    """
    return format_result(ce_client.send_command("get_process_list"))

@mcp.tool()
def get_processid_from_name(name: str) -> str:
    """Look up the PID of a process by its executable name.

    Args:
        name: Process name to search for (e.g. "notepad.exe").

    Returns:
        JSON with {success, process_id} or {success=false, error, error_code="NOT_FOUND"}.
    """
    return format_result(ce_client.send_command("get_processid_from_name", {"name": name}))

@mcp.tool()
def get_foreground_process() -> str:
    """Get the PID and window handle of the process currently in the foreground.

    Returns:
        JSON with {success, process_id, window_handle}.
    """
    return format_result(ce_client.send_command("get_foreground_process"))

@mcp.tool()
def create_process(path: str, args: str = "", debug: bool = False, break_on_entry: bool = False) -> str:
    """Create and optionally debug a new process.

    Args:
        path: Full path to the executable.
        args: Command-line arguments string (default empty).
        debug: Attach Windows debugger if True.
        break_on_entry: Break on entry point if True (requires debug=True).

    Returns:
        JSON with {success, process_id}.
    """
    return format_result(ce_client.send_command("create_process", {
        "path": path,
        "args": args,
        "debug": debug,
        "break_on_entry": break_on_entry,
    }))

@mcp.tool()
def get_opened_process_id() -> str:
    """Get the PID of the process currently attached to Cheat Engine.

    Returns:
        JSON with {success, process_id} or {success=false, error_code="NO_PROCESS"}.
    """
    return format_result(ce_client.send_command("get_opened_process_id"))

@mcp.tool()
def get_opened_process_handle() -> str:
    """Get the OS handle of the process currently attached to Cheat Engine as a hex string.

    Returns:
        JSON with {success, handle} where handle is a hex string.
    """
    return format_result(ce_client.send_command("get_opened_process_handle"))

# >>> END UNIT-07 <<<

# ============================================================================
# BUILT-IN KNOWLEDGE SYSTEM (MCP RESOURCES + LOCAL SEARCH/RETRIEVAL TOOLS)
# ============================================================================

@mcp.resource(
    "ce://knowledge/index",
    name="knowledge_index",
    title="Cheat Engine & Windows Knowledge Index",
    description="Catalog of all built-in Cheat Engine and Windows memory-management knowledge topics, categories, related MCP tools, and source URLs.",
    mime_type="application/json",
)
def resource_knowledge_index() -> str:
    reg = get_knowledge_registry()
    return json.dumps({
        "categories": reg.list_categories(),
        "topics": reg.list_topics(),
        "resource_templates": [
            "ce://knowledge/topic/{topic_id}",
            "ce://knowledge/category/{category}",
            "ce://knowledge/tool/{tool_name}",
        ],
    }, indent=2, ensure_ascii=False)


@mcp.resource(
    "ce://knowledge/topic/{topic_id}",
    name="knowledge_topic",
    title="Knowledge Topic (Markdown)",
    description="Retrieve a full built-in Cheat Engine or Windows memory-management knowledge topic in Markdown format with source attribution and mapped MCP tools.",
    mime_type="text/markdown",
)
def resource_knowledge_topic(topic_id: str) -> str:
    md = get_knowledge_registry().render_topic_markdown(topic_id)
    if md is None:
        available = ", ".join(t["id"] for t in get_knowledge_registry().list_topics())
        raise ResourceNotFoundError(f"Unknown knowledge topic '{topic_id}'. Available topics: {available}")
    return md


@mcp.resource(
    "ce://knowledge/category/{category}",
    name="knowledge_category",
    title="Knowledge Topics by Category",
    description="List built-in knowledge topics in a category (cheat-engine, windows-memory, windows-debugging).",
    mime_type="application/json",
)
def resource_knowledge_category(category: str) -> str:
    reg = get_knowledge_registry()
    topics = reg.list_topics(category=category)
    if not topics:
        cats = ", ".join(c["category"] for c in reg.list_categories())
        raise ResourceNotFoundError(f"Unknown knowledge category '{category}'. Available categories: {cats}")
    return json.dumps({"category": category.strip().lower(), "count": len(topics), "topics": topics}, indent=2, ensure_ascii=False)


@mcp.resource(
    "ce://knowledge/tool/{tool_name}",
    name="knowledge_for_tool",
    title="Contextual Knowledge for MCP Tool",
    description="Retrieve built-in Cheat Engine & Windows documentation topics relevant to a specific MCP tool name.",
    mime_type="application/json",
)
def resource_knowledge_for_tool(tool_name: str) -> str:
    reg = get_knowledge_registry()
    topics = reg.get_topics_for_tool(tool_name)
    return json.dumps({
        "tool_name": tool_name,
        "count": len(topics),
        "topics": [t.to_catalog_entry() for t in topics],
    }, indent=2, ensure_ascii=False)


def _register_static_knowledge_resources() -> None:
    """Register concrete ce://knowledge/topic/<id> resources for direct resources/list discovery."""
    reg = get_knowledge_registry()
    for entry in reg.list_topics():
        tid = entry["id"]

        def _make_reader(topic_id: str):
            def _read_topic() -> str:
                return resource_knowledge_topic(topic_id)
            _read_topic.__name__ = f"resource_topic_{topic_id.replace('-', '_')}"
            return _read_topic

        mcp.resource(
            entry["uri"],
            name=f"topic_{tid.replace('-', '_')}",
            title=entry["title"],
            description=entry["summary"],
            mime_type="text/markdown",
        )(_make_reader(tid))


_register_static_knowledge_resources()


@mcp.tool()
def search_knowledge(
    query: str,
    category: str | None = None,
    tool_name: str | None = None,
    limit: int = 5,
) -> str:
    """Search the built-in Cheat Engine and Windows memory-management knowledge base.

    Runs locally in the MCP server (no Cheat Engine connection required). Returns ranked
    topics with matched section excerpts, related MCP tools, source URLs, and MCP resource URIs.

    Args:
        query: Keywords, concepts, API names, or workflows (e.g. 'pointer walk-back', 'PAGE_GUARD', 'aobscanmodule').
        category: Optional filter: 'cheat-engine', 'windows-memory', or 'windows-debugging'.
        tool_name: Optional MCP tool name filter (e.g. 'start_dbvm_watch', 'scan_all').
        limit: Maximum matches to return (1..25, default 5).
    """
    reg = get_knowledge_registry()
    matches = reg.search(query=query, category=category, tool_name=tool_name, limit=limit)
    return format_result({
        "success": True,
        "query": query,
        "count": len(matches),
        "matches": matches,
        "index_uri": "ce://knowledge/index",
    })


@mcp.tool()
def get_knowledge_topic(topic_id: str, section_id: str | None = None) -> str:
    """Retrieve a structured Cheat Engine or Windows memory-management knowledge topic.

    Runs locally in the MCP server (no Cheat Engine connection required). Omit section_id
    to get the full topic (sections, workflows, pitfalls, source attribution), or pass
    section_id to fetch a single section concisely.

    Args:
        topic_id: Topic identifier from search_knowledge or ce://knowledge/index (e.g. 'ce-memory-scanning', 'win-working-with-pages').
        section_id: Optional section identifier within the topic to retrieve a single section.
    """
    reg = get_knowledge_registry()
    if section_id:
        sec = reg.get_section(topic_id, section_id)
        if sec is None:
            topic = reg.get_topic(topic_id)
            if topic is None:
                return format_result({
                    "success": False,
                    "error": f"Unknown knowledge topic '{topic_id}'",
                    "error_code": "NOT_FOUND",
                    "available_topics": [t["id"] for t in reg.list_topics()],
                })
            return format_result({
                "success": False,
                "error": f"Unknown section '{section_id}' in topic '{topic_id}'",
                "error_code": "NOT_FOUND",
                "available_sections": [s.id for s in topic.sections],
            })
        return format_result({"success": True, **sec})

    topic = reg.get_topic(topic_id)
    if topic is None:
        return format_result({
            "success": False,
            "error": f"Unknown knowledge topic '{topic_id}'",
            "error_code": "NOT_FOUND",
            "available_topics": [t["id"] for t in reg.list_topics()],
        })
    return format_result({"success": True, "topic": topic.to_dict()})

# ============================================================================
# REUSABLE MCP WORKFLOW PROMPTS
# ============================================================================

@mcp.prompt(
    name="workflow_find_and_trace_value",
    description="Step-by-step workflow to locate a dynamic value in memory and trace the instructions accessing it.",
)
def workflow_find_and_trace_value(target_description: str, value_type: str = "dword") -> str:
    return workflow(
        "workflow_find_and_trace_value", {"target_description": target_description, "value_type": value_type},
        "Locate and trace the described value in the attached process.\n"
        "1. Check ping() and the authorized PID. Use the triage or re preset.\n"
        "2. Use start_scan with the supplied value_type and the observed value, then poll_scan with its scan_id. "
        "Use scan_option='unknown' without a value when necessary. Use alignment='1' for packed fields.\n"
        "3. Change the test value and refine with next_scan(scan_id=...). Pass its new scan_id to get_scan_results(limit=20).\n"
        "4. Compare numeric entries with batch_read or sample_addresses.\n"
        "5. Use trace_access_once for an aligned four-byte candidate. A reported IP may follow the access.\n"
        "6. Verify the instruction with disassemble before interpreting registers."
    )


@mcp.prompt(
    name="workflow_pointer_walkback",
    description="Step-by-step workflow to resolve a stable static pointer chain from a dynamic address without GUI-blocking pointer_rescan.",
)
def workflow_pointer_walkback(target_address: str, max_depth: int = 4) -> str:
    return workflow(
        "workflow_pointer_walkback", {"target_address": target_address, "max_depth": str(max_depth)},
        "Perform a deterministic pointer walk-back from target_address.\n"
        "1. Use triage or re. Avoid GUI-blocking pointer_rescan.\n"
        "2. Find storage candidates with scan_pointers_to using target_address.\n"
        "3. Use analyze_pointer_access only with a verified access instruction and its register snapshot.\n"
        "4. Walk back from each storage address up to max_depth levels. Record offsets in top-down order.\n"
        "5. Validate module-relative chains with validate_pointer_chains against a reacquired target after restart."
    )


@mcp.prompt(
    name="workflow_author_cheat_table",
    description="Step-by-step workflow to build, validate, and organize a Cheat Engine table (.CT) with pointer records and update-resilient AA scripts.",
)
def workflow_author_cheat_table(feature_name: str, target_process: str = "") -> str:
    return workflow(
        "workflow_author_cheat_table", {"feature_name": feature_name, "target_process": target_process},
        "Author an update-resilient Cheat Engine table entry for the given feature and optional process.\n"
        "1. Use safe for table tools. Create a group with create_group_header.\n"
        "2. Use create_pointer_record with validated offsets and the returned parent_id.\n"
        "3. Review x64 sites with prepare_hook. Switch to safe,injection for auto_assemble_check. "
        "Check both sections and permissions before creating any script record. "
        "On a disposable fixture verify exact byte restoration after disable.\n"
        "4. Use export_table_xml for a sensitive in-memory snapshot, or save_table with filesystem permission."
    )


if _INITIAL_ALLOWED_TOOLS is not None:
    _logger.info(
        "CE_MCP_TOOL_GROUPS=%s: active=%d, filtered=%d (filtered at registration)",
        CE_MCP_TOOL_GROUPS,
        mcp._registered_tool_count,
        mcp._filtered_tool_count,
    )

if __name__ == "__main__":
    try:
        debug_log("Starting MCP server (v12/v99 compatible)...")
        mcp.run()
    except Exception as e:
        debug_log(f"Fatal Crash: {e}")
        traceback.print_exc(file=sys.stderr)
        sys.exit(1)
