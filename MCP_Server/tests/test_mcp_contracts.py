"""Public SDK contracts, with a fully mocked CE backend."""
import asyncio
import json
import os
import sys
import threading
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator
from mcp import Client, MCPError

MCP_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MCP_DIR))
with patch.dict(os.environ, CE_MCP_TOOL_GROUPS="all",
                CE_MCP_TRANSPORT="pipe" if sys.platform == "win32" else "tcp"):
    import mcp_cheatengine as srv


class TestCatalog(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(srv.mcp, "_budget", srv.ToolBudget(1000, 1000)))

    async def test_catalog(self):
        fixture = Path(__file__).parent / "fixtures" / "catalog.json"
        expected = json.loads(fixture.read_text(encoding="utf-8"))
        project = tomllib.loads((MCP_DIR.parent / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(srv.mcp.version, project["project"]["version"])
        self.assertIn(f'local VERSION = "{srv.mcp.version}"', (MCP_DIR / "ce_mcp_bridge.lua").read_text("utf-8"))
        tools = await srv.mcp.list_tools()
        self.assertEqual([x.name for x in tools], list(expected["tools"]))
        for tool in tools:
            with self.subTest(tool=tool.name):
                for schema in (tool.input_schema, tool.output_schema):
                    Draft202012Validator.check_schema(schema)
                    self.assertNotIn('"$ref"', json.dumps(schema))
                self.assertEqual(tool.output_schema, {
                    "type": "object", "properties": {"result": {"type": "string"}}, "required": ["result"],
                })
                self.assertEqual(
                    [tool.input_schema, tool.annotations.model_dump(by_alias=True, exclude_none=True)],
                    expected["tools"][tool.name],
                )
        for group, names in expected["groups"].items():
            self.assertEqual(sorted(srv._resolve_allowed_tools(group)), names)
        self.assertEqual({str(r.uri): r.mime_type for r in await srv.mcp.list_resources()}, expected["resources"])
        self.assertEqual({r.uri_template: r.mime_type for r in await srv.mcp.list_resource_templates()},
                         expected["templates"])
        self.assertEqual({
            p.name: [arg.model_dump(by_alias=True, exclude_none=True) for arg in p.arguments]
            for p in await srv.mcp.list_prompts()
        }, expected["prompts"])

    async def test_all_nullable_arguments(self):
        samples = {"string": "example", "array": [1], "object": {}, "integer": 1, "boolean": False}
        nullable = {
            "read_memory": "include_bytes", "read_pointer": "offsets",
            "analyze_pointer_access": "accessed_address is_64bit",
            "scan_all": "value value2 alignment start_address stop_address module",
            "start_scan": "value value2 alignment start_address stop_address module",
            "get_scan_results": "max", "next_scan": "value value2", "enum_memory_regions_full": "max",
            "set_breakpoint": "id", "set_data_breakpoint": "id", "get_breakpoint_hits": "id",
            "assemble_instruction": "address", "compile_c_code": "address",
            "compile_cs_code": "references core_assembly", "shell_execute": "showcommand",
            "get_memory_record": "id description", "create_pointer_record": "parent_id",
            "create_script_record": "parent_id", "create_group_header": "parent_id",
            "find_window": "title class_name", "pointer_rescan": "previous_results_file",
            "persistent_scan_first_scan": "value value2", "persistent_scan_next_scan": "value value2",
            "copy_memory": "dest", "map_view_of_section": "address",
            "execute_code_ex": "args", "execute_method": "args", "execute_code_local_ex": "args",
            "allocate_memory": "base_address", "search_knowledge": "category tool_name",
            "get_knowledge_topic": "section_id",
        }
        checked = set()
        with patch.dict(os.environ, {"CE_MCP_PROFILE": "full", **dict.fromkeys(srv._FLAG_ENV_VARS.values(), "")}), \
                patch.object(srv.ce_client, "send_command", return_value={"success": True}) as send:
            for tool in await srv.mcp.list_tools():
                schema = tool.input_schema
                props = schema["properties"]
                for key, prop in props.items():
                    if prop.get("default", False) is not None:
                        continue
                    checked.add((tool.name, key))
                    with self.subTest(tool=tool.name, key=key):
                        args = {k: samples[props[k]["type"]] for k in schema.get("required", [])}
                        if "topic_id" in args:
                            args["topic_id"] = "ce-memory-scanning"
                        if tool.name == "search_knowledge":
                            args["query"] = "scan"
                        sample = samples[next(v["type"] for v in prop["anyOf"] if v["type"] != "null")]
                        if tool.name in {"scan_all", "start_scan"}:
                            args["scan_option"] = "unknown"
                            sample = {"alignment": "4", "module": "fixture.exe"}.get(key, "0x1000")
                        if key == "section_id":
                            sample = "protection-filters-and-alignment"
                        validator = Draft202012Validator(schema)
                        observations = []
                        for call in (args, {**args, key: None}, {**args, key: sample}):
                            validator.validate(call)
                            send.reset_mock()
                            result = await srv.mcp.call_tool(tool.name, call)
                            self.assertFalse(result.is_error, result.content)
                            self.assertEqual(send.call_count, int(tool.name not in srv._LOCAL_TOOLS))
                            observations.append((send.call_args, result.content[0].text))
                        self.assertEqual(observations[0], observations[1])
                        invalid = {**args, key: {"invalid": True}}
                        self.assertFalse(validator.is_valid(invalid))
                        send.reset_mock()
                        failure = await srv.mcp.call_tool(tool.name, invalid)
                        self.assertTrue(failure.is_error)
                        Draft202012Validator(tool.output_schema).validate(failure.structured_content)
                        self.assertEqual(json.loads(failure.content[0].text)["error_code"], "INVALID_PARAMS")
                        send.assert_not_called()
        self.assertEqual(checked, {(name, k) for name, keys in nullable.items() for k in keys.split()})

    async def test_backend_failures_and_thread_offload(self):
        main_thread = threading.get_ident()
        worker_ids = set()

        def mock_send(*args):
            worker_ids.add(threading.get_ident())
            return response

        with patch.object(srv.ce_client, "send_command", side_effect=mock_send):
            async with Client(srv.mcp) as client:
                for response in (
                    {"success": True, "count": 0},
                    {"success": False, "error": "No process", "error_code": "NO_PROCESS"},
                    {"success": False, "error": "Unknown symbol", "details": [1, 2]},
                ):
                    result = await client.call_tool("ping", {})
                    self.assertEqual(result.is_error, not response["success"])
                    raw = result.content[0].text
                    self.assertEqual(result.structured_content, {"result": raw})
                    self.assertEqual(json.loads(raw), response)
        self.assertTrue(worker_ids)
        self.assertNotIn(main_thread, worker_ids)

    async def test_all_capability_gates_deny_before_dispatch(self):
        tools = {tool.name: tool.input_schema for tool in await srv.mcp.list_tools()}
        values = {"integer": 1, "number": 1.5, "string": "test", "array": [1], "boolean": True, "object": {}}
        self.assertEqual(len(srv._TOOL_SECURITY_GATES), 63)
        self.assertEqual({gate[0] for gate in srv._TOOL_SECURITY_GATES.values()}, set(srv._FLAG_ENV_VARS))
        with patch.object(srv.ce_client, "send_command") as send:
            for name, (_, flag, _) in srv._TOOL_SECURITY_GATES.items():
                schema = tools[name]
                args = {}
                for key in schema.get("required", []):
                    prop = schema["properties"][key]
                    args[key] = values[prop.get("anyOf", [prop])[0]["type"]]
                with self.subTest(tool=name), patch.dict(os.environ, {"CE_MCP_PROFILE": "full", flag: "0"}):
                    result = await srv.mcp.call_tool(name, args)
                    self.assertTrue(result.is_error)
                    self.assertEqual(json.loads(result.content[0].text)["error_code"], "PERMISSION_DENIED")
                    send.assert_not_called()

    async def test_budget_is_shared_refills_and_rejects_before_dispatch(self):
        now = 0.0
        with patch.object(srv.mcp, "_budget", srv.ToolBudget(2, 2, lambda: now)), \
                patch.object(srv.ce_client, "send_command", return_value={"success": True}) as send:
            results = await asyncio.gather(*(srv.mcp.call_tool("ping", {}) for _ in range(10)))
            self.assertEqual(send.call_count, 2)
            self.assertEqual(sum(r.is_error for r in results), 8)
            now = 0.499
            with patch.object(srv, "get_knowledge_registry") as registry:
                denied = await srv.mcp.call_tool("search_knowledge", {"query": "scan"})
                self.assertEqual(json.loads(denied.content[0].text)["error_code"], "RATE_LIMITED")
                registry.assert_not_called()
            now = 0.5
            self.assertFalse((await srv.mcp.call_tool("ping", {})).is_error)
            self.assertEqual(send.call_count, 3)
        for setting in ("0", "10001", "bad"):
            with patch.dict(os.environ, CE_MCP_TOOL_RATE=setting), self.assertRaises(ValueError):
                srv.ToolBudget.from_env()

    async def test_schema_blocks_coercion_before_any_backend_call(self):
        tools = {t.name: t for t in await srv.mcp.list_tools()}
        with patch.object(srv.ce_client, "send_command") as send:
            for name, args in (
                ("set_memory_record_active", {"id": "1", "active": True}),
                ("set_memory_record_active", {"id": 1, "active": 0}),
                ("read_pointer", {"address": "fixture", "offsets": [0, True]}),
                ("create_pointer_record", {"base": "fixture", "description": "test", "offsets": ["1"]}),
                ("batch_read", {"entries": [["not-an-object"]]}),
            ):
                with self.subTest(tool=name):
                    self.assertFalse(Draft202012Validator(tools[name].input_schema).is_valid(args))
                    failure = await srv.mcp.call_tool(name, args)
                    self.assertTrue(failure.is_error)
                    self.assertEqual(failure.structured_content, {"result": failure.content[0].text})
                    Draft202012Validator(tools[name].output_schema).validate(failure.structured_content)
                    self.assertEqual(json.loads(failure.content[0].text)["error_code"], "INVALID_PARAMS")
            send.assert_not_called()

    async def test_internal_information_stays_out_of_results_and_logs(self):
        private = "C:/private/marker\nsecret-123"
        for reply in (
            {"success": False, "error_code": "INTERNAL_ERROR", "error": private, "details": private},
            {"success": False, "error_code": "CE_API_ERROR", "error": "private/marker.lua:8: secret-123"},
            {"success": False, "error_code": "SCAN_ERROR", "error": "C:/private/marker"},
            srv._format_rpc_error({"code": -32603, "message": private, "data": private}),
            srv._format_rpc_error({"code": [], "message": private}),
            ConnectionError(private), TimeoutError(private), RuntimeError(private),
        ):
            with self.subTest(kind=type(reply)), patch.object(srv.ce_client, "send_command", side_effect=[reply]), \
                    self.assertLogs("mcp_cheatengine", level="INFO") as logs:
                srv._logger.info("Testing sanitized result")
                result = await srv.mcp.call_tool("ping", {})
                self.assertTrue(result.is_error)
                self.assertEqual(result.structured_content, {"result": result.content[0].text})
                for marker in ("private/marker", "secret-123"):
                    self.assertNotIn(marker, result.model_dump_json())
                    self.assertNotIn(marker, str(logs.output))

    async def test_resource_failure_is_sanitized(self):
        with self.assertLogs("mcp.server.mcpserver.server", level="ERROR"), \
                patch.object(srv, "get_knowledge_registry", side_effect=RuntimeError("private path")):
            async with Client(srv.mcp) as client:
                with self.assertRaises(MCPError) as caught:
                    await client.read_resource("ce://knowledge/index")
        self.assertEqual(caught.exception.code, -32603)
        self.assertNotIn("private path", str(caught.exception))
