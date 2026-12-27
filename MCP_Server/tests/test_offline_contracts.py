"""Offline contract, security, transport, and static-invariant test suite.

Runs without Cheat Engine or a target process:
    python -m unittest discover -s MCP_Server/tests -v
"""

from __future__ import annotations

import ast
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import anyio

ROOT = Path(__file__).resolve().parents[2]
MCP_DIR = ROOT / "MCP_Server"
if str(MCP_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_DIR))

import bridge_protocol as proto  # noqa: E402
with mock.patch.dict(os.environ, CE_MCP_TOOL_GROUPS="all",
                CE_MCP_TRANSPORT="pipe" if sys.platform == "win32" else "tcp"):
    import mcp_cheatengine as srv

if sys.platform == "win32":
    import ce_tcp_relay as relay
else:
    relay = None


def _catalog():
    return {tool.name: tool for tool in anyio.run(srv.mcp.list_tools)}


def _call_text(name, arguments):
    """Exercise the SDK's public dispatch and both result channels."""
    result = anyio.run(srv.mcp.call_tool, name, arguments)
    raw = result.content[0].text
    if result.structured_content != {"result": raw}:
        raise AssertionError(f"{name}: structured result differs from the text")
    if result.is_error != (json.loads(raw).get("success") is False):
        raise AssertionError(f"{name}: incorrect MCP error status")
    return raw


class _FakeBridgeClient(srv.CEBridgeClient):
    """In-memory mock client for deterministic retry and framing tests."""

    def __init__(self, behaviors):
        super().__init__()
        self._behaviors = list(behaviors)
        self._connected = False
        self.write_calls = 0
        self.read_calls = 0
        self.connect_calls = 0
        self.close_calls = 0

    @property
    def connected(self):
        return self._connected

    def connect(self):
        self.connect_calls += 1
        self._connected = True
        return True

    def close(self):
        self.close_calls += 1
        self._connected = False

    def _write_frame(self, req_json, deadline, method):
        self.write_calls += 1
        step = self._behaviors.pop(0)
        if step[0] == "write_error":
            raise step[1]
        self._pending_step = step
        self._last_req = json.loads(req_json.decode("utf-8"))

    def _read_response(self, deadline, method):
        self.read_calls += 1
        step = self._pending_step
        if step[0] == "read_error":
            raise step[1]
        if step[0] == "raw_bytes":
            raw = step[1]
            header = struct.pack("<I", len(raw))
            return self._decode_response(header, raw)
        if step[0] == "ok":
            payload = dict(step[1])
            payload.setdefault("id", self._last_req["id"])
            return payload
        raise AssertionError(f"Unknown test step: {step}")


class _ToolDispatchTestCase(unittest.TestCase):
    def setUp(self):
        # The imported server outlives each test. Give each case its own
        # default burst and never depend on elapsed time for a refill.
        budget = srv.ToolBudget(16, 32, clock=lambda: 0.0)
        self.enterContext(mock.patch.object(srv.mcp, "_budget", budget))


class TestToolParityAndAnnotations(_ToolDispatchTestCase):
    def setUp(self):
        super().setUp()
        self.py_src = (MCP_DIR / "mcp_cheatengine.py").read_text(encoding="utf-8")
        self.lua_src = (MCP_DIR / "ce_mcp_bridge.lua").read_text(encoding="utf-8")

    def test_python_and_lua_1_to_1_parity(self):
        registered = set(_catalog())
        lua_backed = registered - srv._LOCAL_TOOLS
        self.assertEqual(len(lua_backed), 189)
        self.assertEqual(len(srv._LOCAL_TOOLS), 2)
        self.assertEqual(len(registered), 191)

        grouped = set().union(*srv._TOOL_GROUPS.values())
        self.assertEqual(registered, grouped, "Every MCP tool must appear in _TOOL_GROUPS")

        m = re.search(r"local commandHandlers\s*=\s*\{(.*?)\n\}", self.lua_src, re.S)
        self.assertIsNotNone(m)
        lua_handlers = {}
        for line in m.group(1).splitlines():
            hm = re.match(r"\s*([a-zA-Z0-9_]+)\s*=\s*(cmd_[a-zA-Z0-9_]+)", line)
            if hm:
                self.assertNotIn(hm.group(1), lua_handlers)
                lua_handlers[hm.group(1)] = hm.group(2)

        lua_defs = set(re.findall(r"^function\s+(cmd_[a-zA-Z0-9_]+)\s*\(", self.lua_src, re.M))
        self.assertEqual(set(lua_handlers.values()), lua_defs)
        expected = {name: "cmd_" + name for name in lua_backed}
        expected.update({
            "read_bytes": "cmd_read_memory", "pattern_scan": "cmd_aob_scan",
            "set_execution_breakpoint": "cmd_set_breakpoint", "set_write_breakpoint": "cmd_set_data_breakpoint",
            "find_what_writes_safe": "cmd_start_dbvm_watch", "find_what_accesses_safe": "cmd_start_dbvm_watch",
            "get_watch_results": "cmd_stop_dbvm_watch",
            "next_scan_by_id": "cmd_next_scan", "get_scan_results_by_id": "cmd_get_scan_results",
        })
        self.assertEqual(lua_handlers, expected)
        self.assertEqual(self.lua_src.count("pcall(ops.dispatch,"), 2)
        self.assertNotIn("pcall(handler, params)", self.lua_src)

    def test_all_tools_have_annotations(self):
        tools = _catalog()
        for name, tool in tools.items():
            self.assertIsNotNone(tool.annotations, f"Tool '{name}' must define MCP ToolAnnotations")
            self.assertIsNotNone(tool.annotations.read_only_hint)
            self.assertIsNotNone(tool.annotations.destructive_hint)
            if tool.annotations.read_only_hint:
                self.assertFalse(tool.annotations.destructive_hint, f"Read-only tool '{name}' cannot be destructive")

        # Spot-check critical read-only vs destructive annotations
        self.assertTrue(tools["read_memory"].annotations.read_only_hint)
        self.assertFalse(tools["write_memory"].annotations.read_only_hint)
        self.assertTrue(tools["write_memory"].annotations.destructive_hint)
        self.assertTrue(tools["run_command"].annotations.open_world_hint)

    def test_write_integer_accepts_float_and_signed_int(self):
        with mock.patch.object(srv.ce_client, "send_command", return_value={"success": True, "value": 3.14}) as m_send:
            res = _call_text(
                "write_integer",
                {"address": "0x1000", "value": 3.14, "type": "float"},
            )
            self.assertEqual(json.loads(res)["success"], True)
            m_send.assert_called_once_with(
                "write_integer", {"address": "0x1000", "value": 3.14, "type": "float"}
            )

        with mock.patch.object(srv.ce_client, "send_command", return_value={"success": True, "value": -42}) as m_send:
            res = _call_text(
                "write_integer",
                {"address": "0x1000", "value": -42, "type": "dword"},
            )
            self.assertEqual(json.loads(res)["success"], True)
            m_send.assert_called_once()

    def test_poll_dbvm_watch_exposes_clear_parameter(self):
        self.assertIn("clear", _catalog()["poll_dbvm_watch"].input_schema["properties"])
        with mock.patch.object(srv.ce_client, "send_command", return_value={"success": True, "hits": []}) as m_send:
            _call_text("poll_dbvm_watch", {"address": "0x1000", "clear": False})
            m_send.assert_called_once_with(
                "poll_dbvm_watch", {"address": "0x1000", "max_results": 1000, "clear": False}
            )

    def test_new_table_and_composite_analysis_tools_dispatch_and_annotations(self):
        # Read-only annotations on composite analysis tools
        for ro_name in ("inspect_address", "diff_instances"):
            ann = _catalog()[ro_name].annotations
            self.assertTrue(ann.read_only_hint)
            self.assertTrue(ann.idempotent_hint)
            self.assertFalse(ann.destructive_hint)

        # Destructive annotation on set_memory_record_active
        act_ann = _catalog()["set_memory_record_active"].annotations
        self.assertFalse(act_ann.read_only_hint)
        self.assertTrue(act_ann.destructive_hint)

        # Pointer record dispatch preserves top-down offsets and optional parent_id
        with mock.patch.object(srv.ce_client, "send_command", return_value={"success": True, "id": 5}) as m_send:
            res = json.loads(_call_text("create_pointer_record", {
                "description": "Player Health",
                "base": "game.exe+0x1234",
                "offsets": [0x10, 0x20, 0x8],
                "var_type": "float",
                "parent_id": 1,
            }))
            self.assertTrue(res["success"])
            m_send.assert_called_once_with("create_pointer_record", {
                "description": "Player Health",
                "base": "game.exe+0x1234",
                "offsets": [0x10, 0x20, 0x8],
                "type": "float",
                "parent_id": 1,
            })

        # diff_instances dispatch
        with mock.patch.object(srv.ce_client, "send_command", return_value={"success": True, "diffs": []}) as m_send:
            res = json.loads(_call_text("diff_instances", {"addr_a": "0x1000", "addr_b": "0x2000", "size": 128, "stride": 4}))
            self.assertTrue(res["success"])
            m_send.assert_called_once_with("diff_instances", {
                "addr_a": "0x1000", "addr_b": "0x2000", "size": 128, "stride": 4, "max_diffs": 100
            })


class TestSecurityProfilesAndGates(_ToolDispatchTestCase):
    def _run_tool(self, tool_name, arguments, env_overrides=None):
        clean_keys = [
            "CE_MCP_PROFILE",
            "CE_MCP_ALLOW_MEMORY_WRITE",
            "CE_MCP_ALLOW_TABLE_MODIFY",
            "CE_MCP_ALLOW_GUI_INPUT",
            "CE_MCP_ALLOW_KERNEL",
            "CE_MCP_ALLOW_SHELL",
            "CE_MCP_ALLOW_LUA_EXEC",
            "CE_MCP_ALLOW_INJECTION",
            "CE_MCP_ALLOW_FS_WRITE",
        ]
        env_patch = {k: "" for k in clean_keys}
        if env_overrides:
            env_patch.update(env_overrides)
        with mock.patch.dict(os.environ, env_patch, clear=False):
            with mock.patch.object(srv.ce_client, "send_command", return_value={"success": True}) as m_send:
                raw = _call_text(tool_name, arguments)
                return json.loads(raw), m_send

    def test_default_analyze_profile_blocks_host_escape_tools(self):
        blocked_cases = [
            ("run_command", {"command": "cmd.exe"}),
            ("shell_execute", {"command": "notepad.exe"}),
            ("create_process", {"path": "C:\\Windows\\System32\\cmd.exe"}),
            ("evaluate_lua", {"code": "return 1"}),
            ("create_thread", {"code": "return 1"}),
            ("queue_to_main_thread", {"code": "return 1"}),
            ("inject_dll", {"filepath": "C:\\tmp\\a.dll"}),
            ("execute_code_local", {"address": "0x1000"}),
            ("compile_c_code", {"source": "int f(){return 1;}"}),
            ("delete_file", {"filename": "C:\\tmp\\x.txt"}),
            ("write_region_to_file", {"address": "0x1000", "size": 16, "filename": "C:\\tmp\\x.bin"}),
            ("save_table", {"filename": "C:\\tmp\\t.ct"}),
        ]
        for tool_name, args in blocked_cases:
            res, m_send = self._run_tool(tool_name, args)
            self.assertFalse(res["success"], f"{tool_name} must be blocked under default analyze profile")
            self.assertEqual(res.get("error_code"), "PERMISSION_DENIED")
            m_send.assert_not_called()

    def test_default_analyze_profile_allows_target_writes_and_pure_asm(self):
        for tool_name, args in [
            ("write_memory", {"address": "0x1000", "bytes": [0x90]}),
            ("allocate_memory", {"size": 64}),
            ("auto_assemble", {"script": "globalalloc(mybuf, 16)"}),
        ]:
            res, m_send = self._run_tool(tool_name, args)
            self.assertTrue(res["success"], f"{tool_name} should be allowed under analyze profile")
            m_send.assert_called_once()

    def test_auto_assemble_blocks_embedded_lua_under_analyze(self):
        for tool_name, extra in (
            ("auto_assemble", {}),
            ("auto_assemble_check", {}),
            ("create_script_record", {"description": "Bad Script"}),
        ):
            for script in [
                "alloc(x,4)\n{$lua}\nos.execute('calc')\n{$asm}",
                "LuaCall(os.execute('calc'))",
            ]:
                args = {"script": script, **extra}
                res, m_send = self._run_tool(tool_name, args)
                self.assertFalse(res["success"], f"{tool_name} must block embedded Lua under analyze profile")
                self.assertEqual(res.get("error_code"), "PERMISSION_DENIED")
                m_send.assert_not_called()

    def test_readonly_profile_blocks_memory_writes(self):
        for tool_name, args in [
            ("write_memory", {"address": "0x1000", "bytes": [0x90]}),
            ("write_integer", {"address": "0x1000", "value": 1}),
            ("allocate_memory", {"size": 64}),
            ("auto_assemble", {"script": "globalalloc(mybuf, 16)"}),
            ("set_memory_record_active", {"id": 1, "active": True}),
        ]:
            res, m_send = self._run_tool(tool_name, args, {"CE_MCP_PROFILE": "readonly"})
            self.assertFalse(res["success"], f"{tool_name} must be blocked under readonly profile")
            self.assertEqual(res.get("error_code"), "PERMISSION_DENIED")
            m_send.assert_not_called()

    def test_full_profile_and_individual_overrides(self):
        res, m_send = self._run_tool("evaluate_lua", {"code": "return 2"}, {"CE_MCP_PROFILE": "full"})
        self.assertTrue(res["success"])
        m_send.assert_called_once()

        # Explicit opt-out overrides full profile
        res2, m_send2 = self._run_tool(
            "run_command",
            {"command": "cmd.exe"},
            {"CE_MCP_PROFILE": "full", "CE_MCP_ALLOW_SHELL": "0"},
        )
        self.assertFalse(res2["success"])
        self.assertEqual(res2.get("error_code"), "PERMISSION_DENIED")
        m_send2.assert_not_called()

    def test_new_capability_flags_across_profiles(self):
        # allow_table_modify: blocked in readonly, allowed in analyze and full
        table_cases = [
            ("load_table", {"filename": "C:\\tmp\\t.ct"}),
            ("create_group_header", {"description": "Stats"}),
            ("delete_memory_record", {"id": 1}),
            ("set_global_variable", {"name": "x", "value": "1"}),
        ]
        for tool_name, args in table_cases:
            res_ro, m_ro = self._run_tool(tool_name, args, {"CE_MCP_PROFILE": "readonly"})
            self.assertFalse(res_ro["success"], f"{tool_name} must be blocked under readonly")
            self.assertEqual(res_ro.get("error_code"), "PERMISSION_DENIED")
            m_ro.assert_not_called()

            res_an, m_an = self._run_tool(tool_name, args, {"CE_MCP_PROFILE": "analyze"})
            self.assertTrue(res_an["success"], f"{tool_name} should be allowed under analyze")
            m_an.assert_called_once()

        # allow_gui_input: blocked in readonly & analyze, allowed in full or explicit override
        gui_cases = [
            ("set_mouse_pos", {"x": 10, "y": 20}),
            ("write_clipboard", {"text": "hi"}),
            ("show_message", {"message": "hi"}),
        ]
        for tool_name, args in gui_cases:
            res_an, m_an = self._run_tool(tool_name, args, {"CE_MCP_PROFILE": "analyze"})
            self.assertFalse(res_an["success"], f"{tool_name} must be blocked under analyze")
            self.assertEqual(res_an.get("error_code"), "PERMISSION_DENIED")
            m_an.assert_not_called()

            res_ov, m_ov = self._run_tool(
                tool_name, args, {"CE_MCP_PROFILE": "analyze", "CE_MCP_ALLOW_GUI_INPUT": "1"}
            )
            self.assertTrue(res_ov["success"])
            m_ov.assert_called_once()

        # allow_kernel: blocked in readonly & analyze, allowed in full or explicit override
        kernel_cases = [
            ("map_memory", {"address": "0x1000", "size": 4096}),
            ("unmap_memory", {"mapped_address": "0x1000"}),
            ("create_section", {"size": 4096}),
        ]
        for tool_name, args in kernel_cases:
            res_an, m_an = self._run_tool(tool_name, args, {"CE_MCP_PROFILE": "analyze"})
            self.assertFalse(res_an["success"], f"{tool_name} must be blocked under analyze")
            self.assertEqual(res_an.get("error_code"), "PERMISSION_DENIED")
            m_an.assert_not_called()

            res_full, m_full = self._run_tool(tool_name, args, {"CE_MCP_PROFILE": "full"})
            self.assertTrue(res_full["success"])
            m_full.assert_called_once()

        # pause_process / debug_break_thread gated by allow_memory_write
        for tool_name, args in [
            ("pause_process", {}),
            ("debug_break_thread", {"thread_id": 1234}),
        ]:
            res_ro, m_ro = self._run_tool(tool_name, args, {"CE_MCP_PROFILE": "readonly"})
            self.assertFalse(res_ro["success"], f"{tool_name} must be blocked under readonly")
            self.assertEqual(res_ro.get("error_code"), "PERMISSION_DENIED")
            m_ro.assert_not_called()

            res_an, m_an = self._run_tool(tool_name, args, {"CE_MCP_PROFILE": "analyze"})
            self.assertTrue(res_an["success"], f"{tool_name} should be allowed under analyze")
            m_an.assert_called_once()

    def test_auto_assemble_blocks_injection_directives_under_analyze(self):
        injection_scripts = [
            "{$c}\nint f(){return 1;}\n{$asm}",
            "{$ccode}\nreturn 1;\n{$asm}",
            "loadlibrary(mydll.dll)",
            "createthread(myfunc)",
            "createthreadandwait(myfunc)",
            "loadbinary(0x1000, C:\\tmp\\blob.bin)",
        ]
        for tool_name, extra in (
            ("auto_assemble", {}),
            ("create_script_record", {"description": "Inject Script"}),
        ):
            for script in injection_scripts:
                args = {"script": script, **extra}
                res, m_send = self._run_tool(tool_name, args, {"CE_MCP_PROFILE": "analyze"})
                self.assertFalse(
                    res["success"],
                    f"{tool_name} must block injection directive {script!r} under analyze",
                )
                self.assertEqual(res.get("error_code"), "PERMISSION_DENIED")
                m_send.assert_not_called()

                res_ok, m_ok = self._run_tool(
                    tool_name,
                    args,
                    {"CE_MCP_PROFILE": "analyze", "CE_MCP_ALLOW_INJECTION": "1"},
                )
                self.assertTrue(
                    res_ok["success"],
                    f"{tool_name} should allow {script!r} when CE_MCP_ALLOW_INJECTION=1",
                )
                m_ok.assert_called_once()

    def test_python_and_lua_security_gate_parity(self):
        lua_src = (MCP_DIR / "ce_mcp_bridge.lua").read_text(encoding="utf-8")
        m_handlers = re.search(r"local commandHandlers\s*=\s*\{(.*?)\n\}", lua_src, re.S)
        self.assertIsNotNone(m_handlers)
        lua_handlers = {}
        for line in m_handlers.group(1).splitlines():
            hm = re.match(r"\s*([a-zA-Z0-9_]+)\s*=\s*(cmd_[a-zA-Z0-9_]+)", line)
            if hm:
                lua_handlers[hm.group(1)] = hm.group(2)

        for tool_name, gate in srv._TOOL_SECURITY_GATES.items():
            flag = gate[0]
            fn_name = lua_handlers.get(tool_name)
            self.assertIsNotNone(fn_name, f"Gated Python tool '{tool_name}' missing Lua handler")
            fn_m = re.search(rf"^function\s+{re.escape(fn_name)}\s*\(.*?\n(.*?)^end", lua_src, re.S | re.M)
            self.assertIsNotNone(fn_m, f"Lua function '{fn_name}' not found")
            body = fn_m.group(1)
            has_gate = f'"{flag}"' in body or (flag == "allow_injection" and "_checkInjectionAllowed()" in body)
            self.assertTrue(
                has_gate,
                f"Lua handler '{fn_name}' is missing security gate for '{flag}' (Python tool '{tool_name}')",
            )


class TestBoundedOperations(_ToolDispatchTestCase):
    def test_preset_membership_and_retries(self):
        for group, count in (("triage", 38), ("re", 109), ("safe", 122), ("readonly", 92)):
            names = srv._resolve_allowed_tools(group)
            self.assertEqual(len(names), count)
            self.assertNotIn("pointer_rescan", names)
        self.assertIn("pointer_rescan", srv._resolve_allowed_tools("gui"))
        self.assertIsNone(srv._resolve_allowed_tools("all"))
        for tool in srv._DEFERRED | {"start_scan", "export_table_xml"}:
            client = _FakeBridgeClient([("read_error", ConnectionError("lost reply"))])
            with self.assertRaises(ConnectionError):
                client.send_command(tool)
            self.assertEqual(client.write_calls, 1)
        for tool in ("poll_scan", "batch_read"):
            self.assertIn(tool, srv._IDEMPOTENT_METHODS)

    def test_invalid_requests_do_not_dispatch(self):
        entry = {"address": "0x1000", "type": "float"}
        with mock.patch.object(srv.ce_client, "send_command") as send:
            for name, args in (
                ("batch_read", {"entries": []}),
                ("batch_read", {"entries": [entry] * 101}),
                ("batch_read", {"entries": [dict(entry, extra=1)]}),
                ("sample_addresses", {"entries": [entry], "duration_ms": 10000, "interval_ms": 50}),
                ("start_scan", {"module": "fixture.exe", "start_address": "0x1000"}),
                ("scan_all", {"alignment": "3"}),
                ("scan_all", {"start_address": "-1"}),
                ("scan_all", {"stop_address": "0x10000000000000000"}),
                ("start_scan", {"start_address": "0x2000", "stop_address": "0x1FFF"}),
                ("get_scan_results", {"offset": -1}),
                ("next_scan", {"scan_type": "unknown"}),
                ("set_data_breakpoint", {"address": "1", "timeout_ms": 999}),
                ("trace_access_once", {"address": "1", "mode": "bad"}),
                ("poll_scan", {"scan_id": ""}),
                ("prepare_hook", {"address": "1", "min_bytes": 4}),
                ("scan_pointers_to", {"target": "1", "offset": -1}),
            ):
                with self.subTest(tool=name):
                    self.assertEqual(json.loads(_call_text(name, args))["error_code"], "INVALID_PARAMS")
            send.assert_not_called()

    def test_single_exchange_and_wire_budget(self):
        entries = [{"address": "0x1000", "type": "float"}] * 15
        for method in ("batch_read", "sample_addresses"):
            fake = _FakeBridgeClient([("ok", {"result": {"success": True}})])
            fake.timeout_seconds = 30
            with mock.patch.object(srv, "ce_client", fake):
                self.assertTrue(json.loads(_call_text(method, {"entries": entries}))["success"])
            self.assertEqual((fake.write_calls, fake.read_calls), (1, 1))
            self.assertEqual(fake._last_req["params"]["entries"], entries)
            budget = fake._last_req["params"].get("_budget_ms")
            self.assertEqual(budget, 20000 if method == "sample_addresses" else None)
        fake = _FakeBridgeClient([])
        fake.timeout_seconds = 1.5
        with self.assertRaises(TimeoutError):
            fake.send_command("sample_addresses", {"duration_ms": 1000})
        self.assertEqual(fake.write_calls, 0)
        self.assertFalse(fake._lock.locked())

    def test_deferred_duration_ms_validation(self):
        fake = _FakeBridgeClient([])
        fake.timeout_seconds = 30
        for bad in ("abc", -1, float("nan"), float("inf"), True):
            with self.subTest(duration_ms=bad):
                res = fake.send_command("sample_addresses", {"duration_ms": bad})
                self.assertFalse(res["success"])
                self.assertEqual(res["error_code"], "INVALID_PARAMS")
        self.assertEqual(fake.write_calls, 0)
        self.assertFalse(fake._lock.locked())

    def test_short_positive_scan_budget_is_forwarded(self):
        client = _FakeBridgeClient([("ok", {"result": {"success": False, "error_code": "TIMEOUT"}})])
        with mock.patch.object(client, "_remaining_timeout", return_value=1.008):
            result = client.send_command("scan_all", {"value": "7"})
        self.assertEqual(result["error_code"], "TIMEOUT")
        self.assertEqual(client._last_req["params"]["_budget_ms"], 8)
        self.assertEqual(client.write_calls, 1)

    def test_xml_content_and_failures(self):
        xml = "<CheatTable><CheatEntries>Ω</CheatEntries></CheatTable>"
        for value, code in ((xml, None), ("<wrong/>", "CE_API_ERROR"),
                            ("<!DOCTYPE x><CheatTable/>", "CE_API_ERROR"),
                            ("<CheatTable>", "CE_API_ERROR"), ("x" * 1048577, "OUT_OF_RESOURCES")):
            reply = {"success": True, "xml": value, "size_bytes": len(value.encode())}
            with mock.patch.object(srv.ce_client, "send_command", return_value=reply) as send:
                r = json.loads(_call_text("export_table_xml", {}))
                self.assertEqual(r.get("error_code"), code)
                if not code:
                    self.assertEqual(r, reply)
                send.assert_called_once_with("export_table_xml", {})


class TestRetryAndDecodingSafety(_ToolDispatchTestCase):
    def test_non_idempotent_command_never_retries_after_write(self):
        client = _FakeBridgeClient([
            ("read_error", ConnectionError("pipe dropped while reading response")),
            ("ok", {"result": {"success": True}}),
        ])
        with self.assertRaises(ConnectionError):
            client.send_command("write_memory", {"address": "0x1000", "bytes": [1]})
        self.assertEqual(client.write_calls, 1, "Mutating command MUST NOT be retried after write succeeded")

    def test_pre_write_stale_pipe_error_retries_once(self):
        client = _FakeBridgeClient([
            ("write_error", ConnectionError("stale pipe")),
            ("ok", {"result": {"success": True}}),
        ])
        res = client.send_command("write_memory", {"address": "0x1000", "bytes": [1]})
        self.assertTrue(res["success"])
        self.assertEqual(client.write_calls, 2)

    def test_idempotent_read_retries_once_on_post_write_drop(self):
        client = _FakeBridgeClient([
            ("read_error", ConnectionError("pipe dropped")),
            ("ok", {"result": {"success": True, "data": "4D 5A"}}),
        ])
        res = client.send_command("read_memory", {"address": "0x1000", "size": 2})
        self.assertTrue(res["success"])
        self.assertEqual(client.write_calls, 2)

    def test_invalid_utf8_raises_non_retryable_bridge_response_error(self):
        client = _FakeBridgeClient([
            ("raw_bytes", b'{"result": "\xff\xfe"}'),
            ("ok", {"result": {"success": True}}),
        ])
        with self.assertRaises(srv.BridgeResponseError):
            client.send_command("read_memory", {"address": "0x1000", "size": 2})
        self.assertEqual(client.write_calls, 1, "UTF-8 decode errors must never trigger a retry")

    def test_cancelled_before_write_never_dispatches(self):
        client = _FakeBridgeClient([("ok", {"result": {"success": True}})])

        async def run():
            with anyio.CancelScope() as scope:
                def cancel_during_connect():
                    anyio.from_thread.run_sync(scope.cancel)
                    return True

                with mock.patch.object(client, "connect", side_effect=cancel_during_connect):
                    await anyio.to_thread.run_sync(client.send_command, "ping")

        anyio.run(run)
        self.assertEqual(client.write_calls, 0)
        self.assertFalse(client._lock.locked())

    def test_response_id_mismatch_does_not_retry(self):
        client = _FakeBridgeClient([("ok", {"id": 999, "result": {"success": True}})])
        with self.assertRaises(srv.BridgeResponseError):
            client.send_command("ping")
        self.assertEqual(client.write_calls, 1)
        self.assertFalse(client.connected)

    def test_timeout_never_retries(self):
        client = _FakeBridgeClient([
            ("read_error", TimeoutError("timed out")),
            ("ok", {"result": {"success": True}}),
        ])
        with self.assertRaises(TimeoutError):
            client.send_command("read_memory", {"address": "0x1000", "size": 2})
        self.assertEqual(client.write_calls, 1)

    def test_modern_creation_checks_private_scan_identity(self):
        for method in ("scan_all", "start_scan", "next_scan"):
            client = _FakeBridgeClient([
                ("ok", {"result": {"success": True, "count": 1}}),
                ("ok", {"result": {"success": True, "scan_id": "generated"}}),
            ])
            args = {"scan_id": "previous"} if method == "next_scan" else {}
            with mock.patch.object(srv.secrets, "token_urlsafe", return_value="generated"):
                self.assertEqual(client.send_command(method, args)["error_code"], "BRIDGE_PROTOCOL_ERROR")
                self.assertEqual(client.send_command(method, args)["scan_id"], "generated")
                self.assertEqual(client._last_req["params"]["_scan_token"], "generated")
                self.assertNotIn("_scan_token", args)

    def test_scan_guard_survives_reconnect_and_fails_closed_with_old_lua(self):
        for method in ("next_scan", "get_scan_results"):
            client = _FakeBridgeClient([
                ("ok", {"error": {"code": -32601, "message": "Method not found"}}),
                ("ok", {"result": {"success": False, "error_code": "NOT_FOUND", "error": "Expired"}}),
                ("ok", {"result": {"success": True}}),
            ])
            args = {"scan_id": "opaque"}
            self.assertEqual(client.send_command(method, args)["error_code"], "METHOD_NOT_FOUND")
            self.assertEqual(client.write_calls, 1)
            self.assertEqual(client._last_req["method"], method + "_by_id")
            client.close()
            self.assertEqual(client.send_command(method, args)["error_code"], "NOT_FOUND")
            self.assertEqual(client._last_req["params"]["scan_id"], "opaque")
            self.assertEqual(client._last_req["method"], method + "_by_id")
            token = srv.LEGACY.set(True)
            try:
                self.assertTrue(client.send_command(method, {})["success"])
                self.assertEqual(client._last_req["method"], method)
                self.assertNotIn("_scan_token", client._last_req["params"])
            finally:
                srv.LEGACY.reset(token)

    def test_rpc_error_object_is_structured(self):
        client = _FakeBridgeClient([
            ("ok", {"error": {"code": -32601, "message": "Method not found: bogus"}}),
        ])
        res = client.send_command("ping")
        self.assertFalse(res["success"])
        self.assertEqual(res["error"], "Method not found: bogus")
        self.assertEqual(res["error_code"], "METHOD_NOT_FOUND")
        self.assertEqual(res["rpc_code"], -32601)

    def test_mcp_tool_normalizes_transport_errors_to_json(self):
        for exc, expected_code in [
            (ConnectionError("pipe unreachable"), "BRIDGE_UNAVAILABLE"),
            (TimeoutError("command timed out"), "TIMEOUT"),
            (srv.BridgeResponseError("bad utf8"), "BRIDGE_PROTOCOL_ERROR"),
        ]:
            with mock.patch.object(srv.ce_client, "send_command", side_effect=exc):
                raw = _call_text("ping", {})
                payload = json.loads(raw)
                self.assertFalse(payload["success"])
                self.assertEqual(payload["error_code"], expected_code)
                self.assertNotIn(str(exc), payload["error"])

    def test_bridge_busy_on_lock_timeout_and_internal_error_catch(self):
        # 1. Lock contention raises BridgeBusyError
        client = _FakeBridgeClient([("ok", {"result": {"success": True}})])
        client.timeout_seconds = 0.05
        locked = threading.Event()
        release = threading.Event()

        def hold_lock():
            with client._lock:
                locked.set()
                release.wait(2.0)

        t = threading.Thread(target=hold_lock, daemon=True)
        t.start()
        locked.wait(1.0)
        try:
            with self.assertRaises(srv.BridgeBusyError):
                client.send_command("ping")
        finally:
            release.set()
            t.join(timeout=1.0)

        # 2. async_wrapper maps BridgeBusyError -> BRIDGE_BUSY and unexpected errors -> INTERNAL_ERROR
        with mock.patch.object(srv.ce_client, "send_command", side_effect=srv.BridgeBusyError("busy")):
            payload = json.loads(_call_text("ping", {}))
            self.assertFalse(payload["success"])
            self.assertEqual(payload["error_code"], "BRIDGE_BUSY")

        with self.assertLogs("mcp_cheatengine", level="ERROR"), \
                mock.patch.object(srv.ce_client, "send_command", side_effect=RuntimeError("unexpected boom")):
            payload = json.loads(_call_text("ping", {}))
            self.assertFalse(payload["success"])
            self.assertEqual(payload["error_code"], "INTERNAL_ERROR")
            self.assertNotIn("unexpected boom", payload["error"])


@unittest.skipUnless(sys.platform == "win32", "Live client requires Windows named pipes")
class TestLiveClientConnection(unittest.TestCase):
    def setUp(self):
        # Keep simulated connection failures out of the offline test report.
        self.enterContext(mock.patch("test_mcp.print", create=True))

    def test_live_client_paces_pid_checks_and_never_replays_commands(self):
        import test_mcp as live

        with mock.patch.dict(os.environ, CE_MCP_TOOL_RATE="4"):
            client = live.MCPTestClient()
        client.handle = object()
        client.fixture_pid = 123
        frames = []
        for i, body in enumerate(({"process_id": 123}, {"success": False, "error_code": "RATE_LIMITED"}), 1):
            frame = json.dumps({"id": i, "result": body}).encode()
            frames.extend((struct.pack("<I", len(frame)), frame))
        with mock.patch.object(live.time, "monotonic", side_effect=[1.0, 1.0, 1.0625, 1.25]), \
                mock.patch.object(live.time, "sleep") as sleep, \
                mock.patch.object(live.win32file, "WriteFile") as write, \
                mock.patch.object(client, "_read_exact", side_effect=frames):
            reply = client.send_command("free_memory", {})
            self.assertEqual(reply["result"]["error_code"], "RATE_LIMITED")
            sleep.assert_called_once_with(0.1875)
            self.assertEqual([json.loads(call.args[1][4:])["method"] for call in write.call_args_list],
                             ["ping", "free_memory"])

    def test_pipe_recreated_after_diagnostic(self):
        import test_mcp as live

        errors = [live.pywintypes.error(code, "CreateFile", "pipe restarting")
                  for code in (live.winerror.ERROR_PIPE_BUSY, live.winerror.ERROR_FILE_NOT_FOUND)]
        client = live.MCPTestClient()
        handle = object()
        with mock.patch.object(live.win32file, "CreateFile", side_effect=[*errors, handle]), \
                mock.patch.object(live.time, "sleep") as sleep:
            self.assertTrue(client.connect())
            self.assertIs(client.handle, handle)
            self.assertEqual(sleep.call_count, 2)
            self.assertEqual(client.request_id, 0)

    def test_retry_is_bounded_and_access_denied_is_immediate(self):
        import test_mcp as live

        for code, attempts in ((live.winerror.ERROR_PIPE_BUSY, 5), (live.winerror.ERROR_ACCESS_DENIED, 1)):
            error = live.pywintypes.error(code, "CreateFile", "unavailable")
            with self.subTest(code=code), mock.patch.object(live.time, "sleep") as sleep, \
                    mock.patch.object(live.win32file, "CreateFile", side_effect=error) as create:
                self.assertFalse(live.MCPTestClient().connect())
                self.assertEqual(create.call_count, attempts)
                self.assertEqual(sleep.call_count, attempts - 1)


@unittest.skipUnless(sys.platform == "win32", "Relay requires Windows named pipes")
class TestTcpRelay(unittest.TestCase):
    def test_loopback_and_ipv6_family_detection(self):
        self.assertTrue(relay._is_loopback_host("127.0.0.1"))
        self.assertTrue(relay._is_loopback_host("127.0.0.2"))
        self.assertTrue(relay._is_loopback_host("localhost"))
        self.assertTrue(relay._is_loopback_host("::1"))
        self.assertFalse(relay._is_loopback_host("0.0.0.0"))
        self.assertEqual(relay._resolve_address_family("127.0.0.1"), socket.AF_INET)
        self.assertEqual(relay._resolve_address_family("::1"), socket.AF_INET6)

    def test_ipv6_loopback_bind(self):
        try:
            server = relay.create_relay_server("::1", 0)
        except OSError:
            self.skipTest("IPv6 loopback unavailable in this test environment")
        try:
            self.assertEqual(server.address_family, socket.AF_INET6)
        finally:
            server.server_close()

    def test_write_pipe_exact_handles_partial_writes(self):
        chunks_written = []

        def fake_write(handle, data):
            # Simulate writing at most 5 bytes per WriteFile call
            n = min(5, len(data))
            chunks_written.append(data[:n])
            return (0, n)

        with mock.patch.object(relay.win32file, "WriteFile", side_effect=fake_write):
            relay.write_pipe_exact("fake_handle", b"0123456789abcdef")

        self.assertEqual(b"".join(chunks_written), b"0123456789abcdef")
        self.assertGreater(len(chunks_written), 1)

    def test_auth_handshake_and_timeout(self):
        old_token = relay.AUTH_TOKEN
        old_auth_timeout = relay.AUTH_TIMEOUT_SECONDS
        old_idle = relay.IDLE_TIMEOUT
        relay.AUTH_TOKEN = "secret-token-123"
        relay.AUTH_TIMEOUT_SECONDS = 0.25
        relay.IDLE_TIMEOUT = 2.0
        server = relay.create_relay_server("127.0.0.1", 0)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # 1. Wrong token rejected promptly with JSON-RPC -32001 UNAUTHORIZED
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                payload = json.dumps({"auth_token": "wrong"}).encode("utf-8")
                s.sendall(struct.pack("<I", len(payload)) + payload)
                hdr = relay.read_socket_exact(s, 4)
                body = relay.read_socket_exact(s, struct.unpack("<I", hdr)[0])
                resp = json.loads(body.decode("utf-8"))
                self.assertFalse(resp["success"])
                self.assertEqual(resp.get("error", {}).get("code"), -32001)

            # 2. Silent unauthenticated client times out quickly (AUTH_TIMEOUT_SECONDS), not 120s
            t0 = time.monotonic()
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                data = s.recv(16)
                self.assertEqual(data, b"")
            self.assertLess(time.monotonic() - t0, 1.5)

            # 3. Repeated failed auth attempts trigger rate limiting
            with relay._AUTH_RATE_LOCK:
                relay._AUTH_FAILURES.clear()
            for _ in range(relay.AUTH_RATE_LIMIT_MAX_FAILURES):
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                    payload = json.dumps({"auth_token": "wrong"}).encode("utf-8")
                    s.sendall(struct.pack("<I", len(payload)) + payload)
                    hdr = relay.read_socket_exact(s, 4)
                    _ = relay.read_socket_exact(s, struct.unpack("<I", hdr)[0])
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
                # Rate-limited clients receive an immediate -32001 error frame on connect
                hdr = relay.read_socket_exact(s, 4)
                body = relay.read_socket_exact(s, struct.unpack("<I", hdr)[0])
                resp = json.loads(body.decode("utf-8"))
                self.assertFalse(resp["success"])
                self.assertEqual(resp.get("error", {}).get("code"), -32001)
                self.assertIn("Too many", resp.get("error", {}).get("message", ""))
        finally:
            server.shutdown()
            server.server_close()
            with relay._AUTH_RATE_LOCK:
                relay._AUTH_FAILURES.clear()
            relay.AUTH_TOKEN = old_token
            relay.AUTH_TIMEOUT_SECONDS = old_auth_timeout
            relay.IDLE_TIMEOUT = old_idle

    def test_auth_failure_map_is_bounded(self):
        with relay._AUTH_RATE_LOCK:
            relay._AUTH_FAILURES.clear()
        try:
            for i in range(relay.AUTH_RATE_LIMIT_MAX_ENTRIES + 50):
                relay._record_auth_failure(f"10.0.{i // 256}.{i % 256}")
            with relay._AUTH_RATE_LOCK:
                self.assertLessEqual(len(relay._AUTH_FAILURES), relay.AUTH_RATE_LIMIT_MAX_ENTRIES)
        finally:
            with relay._AUTH_RATE_LOCK:
                relay._AUTH_FAILURES.clear()

    def test_client_disconnected_ignores_blocking_io_error(self):
        with mock.patch.object(relay.select, "select", return_value=([object()], [], [])), \
                mock.patch.object(relay.socket.socket, "recv", side_effect=BlockingIOError):
            self.assertFalse(relay._client_disconnected(object()))

    def test_exchange_with_pipe_writes_header_and_body_separately(self):
        writes = []
        handler = relay.RelayHandler.__new__(relay.RelayHandler)
        handler.request = object()
        resp_body = b'{"jsonrpc":"2.0","result":{"success":true},"id":1}'
        resp_header = struct.pack("<I", len(resp_body))
        with mock.patch.object(relay, "_ensure_shared_pipe", return_value=("h", "e")), \
                mock.patch.object(relay, "write_pipe_exact", side_effect=lambda h, d, **kw: writes.append(d)), \
                mock.patch.object(relay, "read_pipe_exact", side_effect=[resp_header, resp_body]):
            out = handler._exchange_with_pipe(b"\x02\x00\x00\x00", b"{}")
        self.assertEqual(writes, [b"\x02\x00\x00\x00", b"{}"])
        self.assertEqual(out, resp_header + resp_body)

    def test_relay_server_drops_connections_at_cap(self):
        server = relay.create_relay_server("127.0.0.1", 0)
        server.max_connections = 1
        server._conn_semaphore = threading.BoundedSemaphore(1)
        server._conn_semaphore.acquire()
        try:
            with mock.patch.object(server, "shutdown_request") as drop, \
                    mock.patch.object(relay.socketserver.ThreadingTCPServer, "process_request") as super_proc:
                server.process_request("fake_sock", ("127.0.0.1", 12345))
                drop.assert_called_once_with("fake_sock")
                super_proc.assert_not_called()
        finally:
            server._conn_semaphore.release()
            server.server_close()


class TestLuaBridgeStaticInvariants(unittest.TestCase):
    def setUp(self):
        self.lua_src = (MCP_DIR / "ce_mcp_bridge.lua").read_text(encoding="utf-8")

    def test_reload_stop_hook_runs_before_local_server_state(self):
        stop_pos = self.lua_src.find("__CE_MCP_BRIDGE_STOP")
        state_pos = self.lua_src.find("local serverState = {")
        self.assertGreater(stop_pos, 0)
        self.assertGreater(state_pos, stop_pos, "Prior StopMCPBridge hook must execute before local serverState")

    def test_top_level_local_count_below_lua_200_limit(self):
        top_locals = re.findall(r"^local\s+(?:function\s+)?([a-zA-Z0-9_,\s]+)", self.lua_src, re.M)
        count = sum(len([x for x in line.split("=")[0].split(",") if x.strip()]) for line in top_locals)
        self.assertLess(count, 150, f"Top-level Lua locals ({count}) too close to Lua 5.3's 200-local chunk limit")

    def test_critical_handler_fixes_present(self):
        self.assertIn("pcall(readBytesLocal, xmmPtr, 16, true)", self.lua_src)
        self.assertNotIn("readBytes(xmmPtr, 16, true)", self.lua_src)
        self.assertIn("parseHexOrInt(hexStr)", self.lua_src)
        self.assertIn("handle = parseHexOrInt(handle)", self.lua_src)
        self.assertIn("struct.destroy()", self.lua_src)
        self.assertIn("formatHexDisp(offset)", self.lua_src)
        self.assertIn("and rttiRes.class_name or nil", self.lua_src)
        self.assertIn("sanitize_utf8", self.lua_src)
        worker_log = self.lua_src.split("local function workerLog(msg)", 1)[1].split("\nend", 1)[0]
        self.assertIn("pcall(synchronize,", worker_log)
        self.assertNotIn("pcall(queue,", worker_log)
        self.assertIn("if res == false then", self.lua_src)
        self.assertIn("if not okW1 or w1 ~= 4 or not okW2 or w2 ~= rLen then", self.lua_src)
        # Ensure cmd_auto_assemble_check delegates to _checkEmbeddedLuaSecurity (which enforces allow_lua_exec)
        aa_check_m = re.search(r"function cmd_auto_assemble_check\(params\)(.*?)^end", self.lua_src, re.S | re.M)
        self.assertIsNotNone(aa_check_m)
        self.assertIn("_checkEmbeddedLuaSecurity", aa_check_m.group(1))
        self.assertIn("local function _checkEmbeddedLuaSecurity(", self.lua_src)
        self.assertIn("local function _checkWriteResult(", self.lua_src)
        self.assertIn('tostring(v):match("^%s*(.-)%s*$"):lower()', self.lua_src)
        load_table_m = re.search(r"function cmd_load_table\(params\)(.*?)^end", self.lua_src, re.S | re.M)
        self.assertIsNotNone(load_table_m)
        self.assertIn("%.cetrainer$", load_table_m.group(1))
        self.assertIn("<luascript", load_table_m.group(1))
        self.assertIn("_checkEmbeddedLuaSecurity(scriptBody)", load_table_m.group(1))
        create_thread_m = re.search(r"function cmd_create_thread\(params\)(.*?)^end", self.lua_src, re.S | re.M)
        self.assertIsNotNone(create_thread_m)
        self.assertIn("entry.done = true", create_thread_m.group(1))
        self.assertIn("not existing.done and existing.thread", create_thread_m.group(1))
        self.assertIn("function getValidOpenedProcessID()", self.lua_src)
        self.assertIn("pid == 0xFFFFFFFF", self.lua_src)
        # Ensure _checkWriteResult is declared AFTER local function toHex for Lua lexical scope
        self.assertGreater(
            self.lua_src.find("local function _checkWriteResult("),
            self.lua_src.find("local function toHex("),
        )

    def test_tool_group_presets_cover_valid_tools(self):
        registered = set(_catalog())
        for preset, groups in srv._TOOL_GROUP_PRESETS.items():
            for g in groups:
                self.assertIn(g, srv._TOOL_GROUPS, f"Preset '{preset}' references unknown group '{g}'")
        re_tools = set().union(*(srv._TOOL_GROUPS[g] for g in srv._TOOL_GROUP_PRESETS["re"]))
        self.assertTrue(re_tools.issubset(registered))
        self.assertLess(len(re_tools), len(registered))

        # Verify triage preset (38 tools) and readonly preset (92 tools)
        triage_tools = set().union(*(srv._TOOL_GROUPS[g] for g in srv._TOOL_GROUP_PRESETS["triage"]))
        self.assertEqual(len(triage_tools), 38)
        self.assertTrue(triage_tools.issubset(registered))

        readonly_tools = set(srv._READ_ONLY_TOOLS) | {"ping"} | set(srv._LOCAL_TOOLS)
        self.assertEqual(len(readonly_tools), 92)
        self.assertTrue(readonly_tools.issubset(registered))

        # Verify the 3 built-in @mcp.prompt() workflow templates are registered
        prompts = anyio.run(srv.mcp.list_prompts)
        prompt_names = {p.name for p in prompts}
        self.assertTrue(
            {
                "workflow_find_and_trace_value",
                "workflow_pointer_walkback",
                "workflow_author_cheat_table",
            }.issubset(prompt_names)
        )

    def test_restricted_lua_env_and_hardening_invariants(self):
        m = re.search(r"local function makeRestrictedLuaEnv\(\)(.*?)^end", self.lua_src, re.S | re.M)
        self.assertIsNotNone(m, "makeRestrictedLuaEnv() not found in ce_mcp_bridge.lua")
        code_only = re.sub(r"--.*", "", m.group(1))
        self.assertIn("env._G = env", code_only)
        self.assertNotIn("__index = _G", code_only)
        self.assertNotIn("_G[", code_only)
        self.assertIsNone(re.search(r"\bio\b", code_only), "makeRestrictedLuaEnv must not expose io")
        self.assertNotIn("autoAssembleCheck", code_only)
        self.assertIn("readPointer", code_only)

        # Teardown generation counter, empty JSON object metatable, and decimal-safe parseHexOrInt
        self.assertIn("serverState.generation", self.lua_src)
        self.assertIn("EMPTY_OBJECT_MT", self.lua_src)
        self.assertIn("function parseHexOrInt(", self.lua_src)

    def test_lua_delimiter_balance(self):
        """Strip Lua comments/strings and verify balanced (), [], {} delimiters."""
        src = self.lua_src
        i, n = 0, len(src)
        stack = []
        pairs = {")": "(", "]": "[", "}": "{"}
        while i < n:
            ch = src[i]
            # Long comments --[=*[ ... ]=*]
            if src[i : i + 2] == "--":
                m = re.match(r"--\[(=*)\[", src[i:])
                if m:
                    end_tok = "]" + m.group(1) + "]"
                    end_idx = src.find(end_tok, i + len(m.group(0)))
                    self.assertNotEqual(end_idx, -1, "Unterminated Lua block comment")
                    i = end_idx + len(end_tok)
                else:
                    nl = src.find("\n", i)
                    i = n if nl == -1 else nl + 1
                continue
            # Long strings [=*[ ... ]=*]
            if ch == "[":
                m = re.match(r"\[(=*)\[", src[i:])
                if m:
                    end_tok = "]" + m.group(1) + "]"
                    end_idx = src.find(end_tok, i + len(m.group(0)))
                    self.assertNotEqual(end_idx, -1, "Unterminated Lua long string")
                    i = end_idx + len(end_tok)
                    continue
            # Quoted strings
            if ch in ('"', "'"):
                quote = ch
                i += 1
                while i < n and src[i] != quote:
                    if src[i] == "\\":
                        i += 2
                    else:
                        i += 1
                self.assertLess(i, n, "Unterminated Lua string literal")
                i += 1
                continue
            if ch in "([{":
                stack.append(ch)
            elif ch in ")]}":
                self.assertTrue(stack, f"Unmatched closing {ch!r}")
                top = stack.pop()
                self.assertEqual(top, pairs[ch], f"Mismatched delimiter {top!r} vs {ch!r}")
            i += 1
        self.assertEqual(stack, [], f"Unclosed delimiters in ce_mcp_bridge.lua: {stack}")


class TestSharedBridgeProtocol(unittest.TestCase):
    def test_server_and_relay_share_wire_constants(self):
        self.assertEqual(srv.PIPE_NAME, proto.PIPE_NAME)
        self.assertEqual(srv.MAX_RESPONSE_SIZE_BYTES, proto.MAX_FRAME_SIZE_BYTES)
        if relay is not None:
            self.assertEqual(relay.PIPE_NAME, proto.PIPE_NAME)
            self.assertEqual(relay.MAX_FRAME_SIZE_BYTES, proto.MAX_FRAME_SIZE_BYTES)
        self.assertEqual(srv.DEFAULT_TCP_HOST, proto.DEFAULT_TCP_HOST)
        self.assertEqual(srv.DEFAULT_TCP_PORT, proto.DEFAULT_TCP_PORT)

    def test_pack_frame_and_validate_frame_size(self):
        framed = proto.pack_frame(b'{"ok":true}')
        self.assertEqual(struct.unpack("<I", framed[:4])[0], 11)
        self.assertEqual(framed[4:], b'{"ok":true}')
        proto.validate_frame_size(1, "test")
        proto.validate_frame_size(proto.MAX_FRAME_SIZE_BYTES, "test")
        with self.assertRaises(ConnectionError):
            proto.validate_frame_size(0, "test")
        with self.assertRaises(srv.BridgeResponseError):
            proto.validate_frame_size(proto.MAX_FRAME_SIZE_BYTES + 1, "response", exc_type=srv.BridgeResponseError)

    def test_parse_bool_env(self):
        with mock.patch.dict(os.environ, {"_CE_TEST_BOOL": "yes"}):
            self.assertTrue(proto.parse_bool_env("_CE_TEST_BOOL", False))
        with mock.patch.dict(os.environ, {"_CE_TEST_BOOL": "0"}):
            self.assertFalse(proto.parse_bool_env("_CE_TEST_BOOL", True))
        with mock.patch.dict(os.environ, {"_CE_TEST_BOOL": "invalid"}):
            self.assertTrue(proto.parse_bool_env("_CE_TEST_BOOL", True))


class TestKnowledgeSystem(_ToolDispatchTestCase):
    EXPECTED_SOURCE_URLS = {
        "https://wiki.cheatengine.org/index.php?title=Tutorials:Cheat_Engine_Tutorial_Guide_x64",
        "https://wiki.cheatengine.org/index.php?title=Cheat_Engine:Memory_Scanning",
        "https://wiki.cheatengine.org/index.php?title=Help_File:Pointer_scan",
        "https://wiki.cheatengine.org/index.php?title=Help_File:Dissect_data/structures",
        "https://wiki.cheatengine.org/index.php?title=Help_File:Break_and_trace",
        "https://wiki.cheatengine.org/index.php?title=Cheat_Engine:Auto_Assembler",
        "https://wiki.cheatengine.org/index.php?title=Lua",
        "https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces",
        "https://learn.microsoft.com/en-us/windows/win32/memory/working-with-pages",
        "https://learn.microsoft.com/en-us/windows/win32/debug/process-functions-for-debugging",
    }

    def test_all_required_reference_topics_loaded_with_attribution(self):
        reg = srv.get_knowledge_registry()
        topics = reg.list_topics()
        self.assertGreaterEqual(len(topics), 10)
        urls = {t["source"]["url"] for t in topics}
        self.assertTrue(
            self.EXPECTED_SOURCE_URLS.issubset(urls),
            f"Missing reference source URLs: {self.EXPECTED_SOURCE_URLS - urls}",
        )
        registered_tools = set(_catalog())
        for topic in topics:
            unknown_refs = [rt for rt in topic["related_tools"] if rt not in registered_tools]
            self.assertEqual(
                unknown_refs,
                [],
                f"Knowledge topic '{topic['id']}' references unknown MCP tools: {unknown_refs}",
            )

    def test_search_relevance_and_filters(self):
        reg = srv.get_knowledge_registry()
        res_pages = reg.search("PAGE_GUARD copy-on-write MEM_COMMIT")
        self.assertTrue(res_pages)
        self.assertEqual(res_pages[0]["id"], "win-working-with-pages")

        res_ptr = reg.search("multi-level pointer walk-back static base")
        self.assertTrue(res_ptr)
        self.assertEqual(res_ptr[0]["id"], "ce-pointer-scanning")

        res_aa = reg.search("aobscanmodule near jump 14-byte", category="cheat-engine")
        self.assertTrue(res_aa)
        self.assertEqual(res_aa[0]["id"], "ce-auto-assembler")

        res_tool = reg.get_topics_for_tool("start_dbvm_watch")
        self.assertIn("ce-break-and-trace", [t.id for t in res_tool])

    def test_mcp_knowledge_tools_and_resources(self):
        # 1. Server instructions advertise the knowledge system
        self.assertIn("ce://knowledge/index", srv.mcp.instructions or "")

        # 2. Local MCP tools run without touching ce_client
        with mock.patch.object(srv.ce_client, "send_command", side_effect=AssertionError("Must not call CE pipe")):
            raw = _call_text("search_knowledge", {"query": "CR3 page table virtual address", "limit": 3})
            payload = json.loads(raw)
            self.assertTrue(payload["success"])
            self.assertGreaterEqual(payload["count"], 1)
            self.assertEqual(payload["matches"][0]["id"], "win-virtual-address-spaces")

            raw_topic = _call_text("get_knowledge_topic", {"topic_id": "ce-memory-scanning"})
            t_payload = json.loads(raw_topic)
            self.assertTrue(t_payload["success"])
            self.assertEqual(t_payload["topic"]["id"], "ce-memory-scanning")

            raw_sec = _call_text(
                "get_knowledge_topic",
                {"topic_id": "ce-memory-scanning", "section_id": "protection-filters-and-alignment"},
            )
            s_payload = json.loads(raw_sec)
            self.assertTrue(s_payload["success"])
            self.assertEqual(s_payload["section"]["id"], "protection-filters-and-alignment")

            raw_missing = _call_text("get_knowledge_topic", {"topic_id": "does-not-exist"})
            m_payload = json.loads(raw_missing)
            self.assertFalse(m_payload["success"])
            self.assertEqual(m_payload["error_code"], "NOT_FOUND")

        # 3. MCP resources & resource templates resolve cleanly
        resources = anyio.run(srv.mcp.list_resources)
        uris = {str(r.uri) for r in resources}
        self.assertIn("ce://knowledge/index", uris)
        self.assertIn("ce://knowledge/topic/ce-memory-scanning", uris)
        self.assertIn("ce://knowledge/topic/win-working-with-pages", uris)

        templates = anyio.run(srv.mcp.list_resource_templates)
        template_uris = {str(t.uri_template) for t in templates}
        self.assertIn("ce://knowledge/topic/{topic_id}", template_uris)
        self.assertIn("ce://knowledge/category/{category}", template_uris)
        self.assertIn("ce://knowledge/tool/{tool_name}", template_uris)

        idx_contents = anyio.run(srv.mcp.read_resource, "ce://knowledge/index")
        idx_json = json.loads(idx_contents[0].content)
        self.assertGreaterEqual(len(idx_json["topics"]), 10)

        tool_contents = anyio.run(srv.mcp.read_resource, "ce://knowledge/tool/dissect_structure")
        tool_json = json.loads(tool_contents[0].content)
        self.assertIn("ce-dissect-structures", [t["id"] for t in tool_json["topics"]])

    def test_knowledge_registry_lazy_tfidf_indexing(self):
        from knowledge.registry import KnowledgeRegistry

        reg = KnowledgeRegistry()
        self.assertFalse(reg._indexed)
        topics = reg.list_topics()
        self.assertGreaterEqual(len(topics), 10)
        self.assertFalse(reg._indexed, "list_topics() must not eagerly build the TF-IDF index")
        self.assertIsNotNone(reg.get_topic("ce-memory-scanning"))
        self.assertFalse(reg._indexed, "get_topic() must not eagerly build the TF-IDF index")
        matches = reg.search("pointer walk-back")
        self.assertTrue(matches)
        self.assertTrue(reg._indexed, "search() must lazily build the TF-IDF index")


class TestDocsAndDiagnosticsContracts(unittest.TestCase):
    def test_workflows_doc_tool_call_parameters_match_schemas(self):
        wf_text = (ROOT / "docs" / "workflows.md").read_text(encoding="utf-8")
        self.assertIn("save_table(filename=", wf_text)
        self.assertNotIn("save_table(path=", wf_text)

        tools = _catalog()
        for idx, line in enumerate(wf_text.splitlines(), 1):
            for m in re.finditer(r"\b([a-z][a-z0-9_]+)\(([^)]*)\)", line):
                tname, argstr = m.group(1), m.group(2)
                if tname in tools:
                    props = set(tools[tname].input_schema.get("properties", {}).keys())
                    kw_args = re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=", argstr)
                    bad = [k for k in kw_args if k not in props]
                    self.assertEqual(
                        bad,
                        [],
                        f"docs/workflows.md:{idx}: {tname}() uses unknown param(s) {bad}; valid={sorted(props)}",
                    )

    def test_diagnostic_and_server_resolve_the_same_flags(self):
        import check_connection as cc

        for profile, expected in (("readonly", "readonly"), (" analyze ", "analyze"),
                                  ("FULL", "full"), ("unknown", "analyze")):
            env = {"CE_MCP_PROFILE": profile, "CE_MCP_ALLOW_SHELL": "No",
                   "CE_MCP_ALLOW_GUI_INPUT": " YES ", "CE_MCP_ALLOW_KERNEL": "invalid"}
            with self.subTest(profile=profile), mock.patch.dict(os.environ, env, clear=True):
                diagnostic = cc.resolve_python_security_policy(env)
                self.assertEqual(diagnostic, srv._resolve_security_policy())
                self.assertEqual(diagnostic["profile"], expected)
                self.assertTrue(diagnostic["allow_gui_input"])
                self.assertFalse(diagnostic["allow_shell"])
                self.assertEqual(diagnostic["allow_kernel"], profile == "FULL")
                self.assertEqual(diagnostic["allow_table_modify"], profile != "readonly")

    def test_policy_match_requires_complete_typed_flags_and_profile(self):
        import check_connection as cc

        policy = cc.resolve_python_security_policy({})
        self.assertEqual(cc.diff_security_policies(policy, policy.copy()), {})
        for key in policy:
            with self.subTest(key=key):
                missing = policy.copy()
                del missing[key]
                self.assertEqual(cc.diff_security_policies(policy, missing),
                                 {key: {"python": policy[key], "lua": None}})
        for key, value in (("allow_shell", 0), ("allow_memory_write", "false"),
                           ("profile", "readonly"), ("allow_new", False)):
            with self.subTest(key=key, value=value):
                self.assertEqual(cc.diff_security_policies(policy, {**policy, key: value}),
                                 {key: {"python": policy.get(key), "lua": value}})
        for invalid in (None, {}, "invalid"):
            self.assertEqual(set(cc.diff_security_policies(policy, invalid)), set(policy))

    def test_check_connection_shim_and_policy_diff(self):
        import check_connection as cc_shim

        mod = cc_shim._load_root_module()
        req_ro = mod.compute_required_tools("readonly")
        self.assertIn("ping", req_ro)
        self.assertIn("search_knowledge", req_ro)
        self.assertNotIn("write_memory", req_ro)
        self.assertNotIn("open_process", req_ro)

        diffs = mod.diff_security_policies(
            {"allow_fs_write": True, "allow_shell": False},
            {"allow_fs_write": False, "allow_shell": False},
        )
        self.assertEqual(diffs, {"allow_fs_write": {"python": True, "lua": False}})


if __name__ == "__main__":
    unittest.main()
