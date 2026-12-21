"""Public SDK contracts, with a fully mocked CE backend."""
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
from mcp.server.mcpserver.exceptions import ToolError

MCP_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MCP_DIR))
with patch.dict(os.environ, CE_MCP_TOOL_GROUPS="all",
                CE_MCP_TRANSPORT="pipe" if sys.platform == "win32" else "tcp"):
    import mcp_cheatengine as srv


class TestCatalog(unittest.IsolatedAsyncioTestCase):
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
                        with self.assertRaises(ToolError):
                            await srv.mcp.call_tool(tool.name, invalid)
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

    async def test_resource_failure_is_sanitized(self):
        with self.assertLogs("mcp.server.mcpserver.server", level="ERROR"), \
                patch.object(srv, "get_knowledge_registry", side_effect=RuntimeError("private path")):
            async with Client(srv.mcp) as client:
                with self.assertRaises(MCPError) as caught:
                    await client.read_resource("ce://knowledge/index")
        self.assertEqual(caught.exception.code, -32603)
        self.assertNotIn("private path", str(caught.exception))
