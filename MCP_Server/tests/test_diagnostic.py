"""Independent stdio peer to exercise the actual diagnostic, with no CE process."""
import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mcp

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_connection as diagnostic

PEER = """
import json, sys
mode, path = sys.argv[1:]
probes = 0
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    method = msg["method"]
    with open(path, "a") as log:
        print(method, file=log)
    params = msg.get("params", {})
    reply = {"jsonrpc": "2.0", "id": msg["id"]}
    info = {"name": "fixture", "version": "1"}
    caps = {"tools": {}, "resources": {}}
    result = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private",
              "_meta": {"io.modelcontextprotocol/serverInfo": info}}
    if method == "server/discover":
        probes += 1
        if mode == "mixed":
            reply["error"] = {"code": -32022, "message": "unsupported",
                              "data": {"requested": "2026-07-28", "supported": ["2099-01-01", "2025-11-25"]}}
        elif mode == "twice" or (mode == "mutual" and probes == 1):
            reply["error"] = {"code": -32022, "message": "retry",
                              "data": {"requested": "2026-07-28", "supported": ["2026-07-28", "2025-11-25"]}}
        elif mode == "capability":
            reply["error"] = {"code": -32021, "message": "missing capability"}
        elif mode.startswith("202"):
            reply["error"] = {"code": -32602, "message": "legacy"}
        else:
            result.update(supportedVersions=["2026-07-28"], capabilities=caps)
    elif method == "initialize":
        result = {"protocolVersion": mode, "serverInfo": info, "capabilities": caps}
    elif method == "tools/list":
        t = {"name": "ping", "inputSchema": {"type": "object"},
             "outputSchema": {"type": "object", "required": ["result"],
                              "$schema": "https://json-schema.org/draft/2020-12/schema",
                              "$defs": {"value": {"type": "string"}},
                              "properties": {"result": {"$ref": "#/$defs/value"}}}}
        if mode in ("inputSchema", "outputSchema"):
            t[mode]["$schema"] = "urn:fixture:unsupported"
        if mode == "invalid":
            t["outputSchema"]["required"] = True
        if mode in ("relative", "absolute"):
            t["outputSchema"]["$id"] = "https://example.invalid/test"
            t["outputSchema"]["$ref"] = "other" if mode == "relative" else "https://example.invalid/other"
        if mode == "bad-output":
            t["outputSchema"]["required"] = ["missing"]
        if "cursor" not in params:
            result.update(tools=[t], nextCursor="")
        else:
            assert params["cursor"] == ""
            result["tools"] = [{"name": "search_knowledge", "inputSchema": {"type": "object"}}]
            if mode == "cycle":
                result["nextCursor"] = ""
    elif method == "resources/list":
        if "cursor" not in params:
            result.update(resources=[], nextCursor="opaque+%")
        else:
            assert params["cursor"] == "opaque+%"
            result["resources"] = [{"name": "index", "uri": "ce://knowledge/index"}]
    elif method == "tools/call":
        assert params["name"] == "ping"
        if mode == "incomplete":
            result = {"resultType": "input_required"}
        elif mode == "retry" and "requestState" not in params:
            result = {"resultType": "input_required", "requestState": "opaque"}
        else:
            data = json.dumps({"success": True, "state": params.get("requestState")})
            result = {"resultType": "complete", "content": [{"type": "text", "text": data}],
                      "structuredContent": {"result": data}}
    if mode.startswith("202") or mode == "missing-" + method:
        result.pop("resultType", None)
    if mode == method:
        result["resultType"] = "not-declared"
    if "error" not in reply:
        reply["result"] = result
    print(json.dumps(reply), flush=True)
"""


class TestDiagnostic(unittest.IsolatedAsyncioTestCase):
    async def run_peer(self, mode):
        asyncio.get_running_loop().set_debug(False)
        params = mcp.StdioServerParameters
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "methods.txt"

            def build(**kwargs):
                return params(command=sys.executable, args=["-B", "-c", PEER, mode, str(log)], env=kwargs["env"])

            with patch.object(mcp, "StdioServerParameters", side_effect=build):
                try:
                    return await diagnostic.diagnose(tool_groups="knowledge")
                except BaseExceptionGroup as exc:
                    while isinstance(exc, BaseExceptionGroup) and len(exc.exceptions) == 1:
                        exc = exc.exceptions[0]
                    raise exc
                finally:
                    self.methods = log.read_text().splitlines() if log.exists() else []

    async def test_pagination_local_schema_and_intermediate_result(self):
        report = await self.run_peer("retry")
        self.assertTrue(report["success"])
        self.assertEqual((report["tools"], report["resources"]), (2, 1))
        self.assertEqual(report["ping"]["state"], "opaque")
        self.assertEqual(self.methods.count("tools/call"), 2)
        with self.assertRaisesRegex(ValueError, "Repeated tools cursor"):
            await self.run_peer("cycle")

    async def test_disjoint_modern_error_prevents_initialize(self):
        with self.assertRaisesRegex(ValueError, "compatible modern"):
            await self.run_peer("mixed")
        self.assertEqual(self.methods, ["server/discover"])

    async def test_mutual_version_retry_cannot_downgrade(self):
        self.assertTrue((await self.run_peer("mutual"))["success"])
        self.assertEqual(self.methods[:2], ["server/discover"] * 2)
        for mode in ("twice", "capability"):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "Modern MCP"):
                await self.run_peer(mode)
            self.assertNotIn("initialize", self.methods)
        with self.assertRaisesRegex(ValueError, "Incomplete input_required"):
            await self.run_peer("incomplete")

    async def test_legacy_replies_without_result_type(self):
        for version in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"):
            with self.subTest(version=version):
                report = await self.run_peer(version)
                self.assertEqual(report["protocol_version"], version)
                self.assertTrue(report["success"])

    async def test_unknown_and_missing_tags(self):
        for method in ("server/discover", "tools/list", "resources/list", "tools/call"):
            for mode in (method, "missing-" + method):
                with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "resultType"):
                    await self.run_peer(mode)

    async def test_unusable_schemas_and_invalid_output(self):
        for mode in ("inputSchema", "outputSchema", "invalid"):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "dialect|Invalid outputSchema"):
                await self.run_peer(mode)
            self.assertNotIn("tools/call", self.methods)
        for mode in ("relative", "absolute", "bad-output"):
            with self.subTest(mode=mode), patch("socket.getaddrinfo", side_effect=AssertionError) as lookup:
                with self.assertRaisesRegex(RuntimeError, "Invalid schema|Invalid structured content"):
                    await self.run_peer(mode)
                lookup.assert_not_called()
