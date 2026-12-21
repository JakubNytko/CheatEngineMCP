"""Raw subprocess tests. Keep framing and protocol assertions independent of SDK models."""
import asyncio
import json
import os
import sys
import unittest
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import Client, MCPError, StdioServerParameters

SERVER = Path(__file__).resolve().parents[1] / "mcp_cheatengine.py"
MODERN = "2026-07-28"
VERSION = "io.modelcontextprotocol/protocolVersion"
SERVER_INFO = "io.modelcontextprotocol/serverInfo"
META = {VERSION: MODERN, "io.modelcontextprotocol/clientCapabilities": {}}
IDENTITY = {"name": "cheatengine", "version": "12.0.0"}
CACHEABLE = ("server/discover", "tools/list", "resources/list", "resources/templates/list",
             "prompts/list", "resources/read")


class TestStdio(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Keep asyncio's verbose subprocess diagnostics out of CI output.
        asyncio.get_running_loop().set_debug(False)

    @asynccontextmanager
    async def server(self, groups="all", bootstrap=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("CE_MCP_")}
        env.update(CE_MCP_PROFILE="analyze", CE_MCP_TOOL_GROUPS=groups, CE_MCP_TRANSPORT="tcp")
        args = ["-c", bootstrap] if bootstrap else [str(SERVER)]
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable, "-B", *args, cwd=SERVER.parent, env=env, limit=2**20,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        self.started = asyncio.Event()
        self.logs = bytearray()

        async def drain():
            async for line in self.proc.stderr:
                self.logs.extend(line)
                if line.strip() == b"worker-started":
                    self.started.set()

        reader = asyncio.create_task(drain())
        self.counter = 0
        try:
            async with asyncio.timeout(30):
                yield
            self.proc.stdin.close()
            async with asyncio.timeout(8):
                self.assertEqual(await self.proc.stdout.read(), b"", "Unexpected trailing stdout")
                self.assertEqual(await self.proc.wait(), 0, self.logs[-2000:])
        finally:
            if self.proc.returncode is None:
                self.proc.kill()
                await self.proc.wait()
            await reader

    async def send(self, method, params, *, notify=False):
        request = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.counter += 1
            request["id"] = self.counter
        self.proc.stdin.write(json.dumps(request, ensure_ascii=False).encode() + b"\n")
        await self.proc.stdin.drain()
        return request.get("id")

    async def receive(self):
        line = await asyncio.wait_for(self.proc.stdout.readline(), 15)
        self.assertTrue(line.endswith(b"\n"), self.logs[-2000:])
        self.assertNotIn(b"\r", line)
        reply = json.loads(line.decode("utf-8"))
        self.assertEqual(reply["jsonrpc"], "2.0")
        self.assertNotEqual("error" in reply, "result" in reply)
        return reply

    async def request(self, method, params=None, *, meta=META, error=None):
        body = dict(params or {})
        if meta is not None:
            body["_meta"] = meta
        request_id = await self.send(method, body)
        reply = await self.receive()
        self.assertEqual(reply["id"], request_id)
        if error is not None:
            self.assertEqual(reply.get("error", {}).get("code"), error, str(reply)[:500])
            return reply["error"]
        self.assertIn("result", reply)
        result = reply["result"]
        if meta is not None:
            self.assertEqual(result["resultType"], "complete")
            self.assertEqual(result["_meta"][SERVER_INFO], IDENTITY)
            if method in CACHEABLE:
                self.assertEqual((result["ttlMs"], result["cacheScope"]), (0, "private"))
        else:
            for field in ("ttlMs", "cacheScope", "resultType"):
                self.assertNotIn(field, result)
        return result

    def payload(self, result, failed=False):
        self.assertEqual(result.get("isError", False), failed)
        raw = result["content"][0]["text"]
        self.assertEqual(result["structuredContent"], {"result": raw})
        value = json.loads(raw)
        self.assertEqual(value["success"], not failed)
        return value

    async def test_modern_discovery_and_catalogs(self):
        async with self.server():
            discover = await self.request("server/discover")
            self.assertIn(MODERN, discover["supportedVersions"])
            # Discovery never makes the per-request version optional.
            await self.request("tools/list", meta={"io.modelcontextprotocol/clientCapabilities": {}}, error=-32602)
            self.proc.stdin.write(b'{"jsonrpc":"1.0","id":999,"method":"tools/list"}\n')
            await self.proc.stdin.drain()
            malformed = await self.receive()
            self.assertEqual((malformed["id"], malformed["error"]["code"]), (999, -32600))
            self.assertEqual(set(discover["capabilities"]), {"tools", "prompts", "resources"})
            for method, key, count in (
                ("tools/list", "tools", 191),
                ("prompts/list", "prompts", 3),
                ("resources/list", "resources", 11),
                ("resources/templates/list", "resourceTemplates", 3),
            ):
                listing = await self.request(method)
                self.assertEqual(len(listing[key]), count)
                self.assertEqual(listing, await self.request(method))
            prompt = await self.request("prompts/get", {
                "name": "workflow_find_and_trace_value", "arguments": {"target_description": "fixture"},
            })
            self.assertTrue(prompt["messages"])
            index = await self.request("resources/read", {"uri": "ce://knowledge/index"})
            self.assertEqual(len(json.loads(index["contents"][0]["text"])["topics"]), 10)
            empty = await self.request("resources/read", {"uri": "ce://knowledge/tool/zzznomappingzzz"})
            self.assertEqual(json.loads(empty["contents"][0]["text"])["count"], 0)

    async def test_direct_calls_and_errors(self):
        async with self.server("triage"):
            tools = await self.request("tools/list")
            self.assertEqual(len(tools["tools"]), 38)
            await self.request("tools/list", meta={VERSION: MODERN}, error=-32602)
            err = await self.request("tools/list", meta={**META, VERSION: "1999-01-01"}, error=-32022)
            self.assertEqual(err["data"]["requested"], "1999-01-01")
            self.assertIn(MODERN, err["data"]["supported"])
            await self.request("tools/call", {}, error=-32602)
            for name in ("does_not_exist", "run_command"):
                await self.request("tools/call", {"name": name}, error=-32602)
            invalid = await self.request("tools/call", {"name": "search_knowledge", "arguments": {}})
            self.assertTrue(invalid["isError"])
            for uri in ("ce://knowledge/topic/absent", "ce://knowledge/category/absent", "bad uri"):
                err = await self.request("resources/read", {"uri": uri}, error=-32602)
                self.assertNotIn("Error creating resource", err["message"])
            missing = await self.request("tools/call", {
                "name": "get_knowledge_topic", "arguments": {"topic_id": "missing"},
            })
            self.assertEqual(self.payload(missing, failed=True)["error_code"], "NOT_FOUND")
            for trace in ("00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01", "bad\nheader"):
                ok = await self.request("tools/call", {
                    "name": "search_knowledge", "arguments": {"query": "scan\nΩ", "category": None, "tool_name": None},
                }, meta={**META, "traceparent": trace, "baggage": "token=test-private-baggage"})
                self.assertEqual(self.payload(ok)["query"], "scan\nΩ")
        self.assertNotIn(b"test-private-baggage", self.logs)
        self.assertNotIn(b"bad\nheader", self.logs)

    async def test_legacy_revisions(self):
        for version, group, count in (
            ("2024-11-05", "triage", 38), ("2025-03-26", "safe", 122),
            ("2025-06-18", "re", 109), ("2025-11-25", "readonly", 94),
        ):
            with self.subTest(version=version):
                async with self.server(group):
                    info = await self.request("initialize", {
                        "protocolVersion": version, "clientInfo": {"name": "test", "version": "1"}, "capabilities": {},
                    }, meta=None)
                    self.assertEqual(info["protocolVersion"], version)
                    self.assertEqual(info["serverInfo"], IDENTITY)
                    await self.send("notifications/initialized", {}, notify=True)
                    tools = await self.request("tools/list", meta=None)
                    self.assertEqual(len(tools["tools"]), count)
                    result = await self.request("tools/call", {
                        "name": "get_knowledge_topic", "arguments": {"topic_id": "unknown"},
                    }, meta=None)
                    self.assertEqual(self.payload(result, failed=True)["error_code"], "NOT_FOUND")
                    await self.request("resources/read", {"uri": "ce://knowledge/topic/absent"},
                                       meta=None, error=-32602)

    async def test_cancellation_and_id_correlation(self):
        # Block a worker without contacting CE. A second request releases it.
        async with self.server(bootstrap="""
import sys, threading
import mcp_cheatengine as srv
release = threading.Event()
def send(method, *args):
    if method == 'ping':
        print('worker-started', file=sys.stderr, flush=True)
        assert release.wait(10)
    else:
        release.set()
    return {'success': True}
srv.ce_client.send_command = send
srv.mcp.run()
"""):
            denied = await self.request("tools/call", {"name": "run_command", "arguments": {"command": "placeholder"}})
            self.assertEqual(self.payload(denied, failed=True)["error_code"], "PERMISSION_DENIED")
            request_id = await self.send("tools/call", {"_meta": META, "name": "ping"})
            await asyncio.wait_for(self.started.wait(), 15)
            await self.send("notifications/cancelled", {"requestId": request_id}, notify=True)
            result = await self.request("tools/call", {"name": "get_process_info"})
            self.payload(result)
            ids = {await self.send("resources/read", {"_meta": META, "uri": "ce://knowledge/index"}),
                   await self.send("prompts/list", {"_meta": META})}
            for _ in range(2):
                reply = await self.receive()
                ids.remove(reply["id"])
                self.assertIn("result", reply)
            self.assertFalse(ids)

    async def test_diagnostic_negotiation(self):
        # Minimal independent peer: rejection and silence support legacy fallback.
        # An incompatible modern version must *not* be mistaken for a legacy peer.
        peer = """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if 'id' not in msg:
        continue
    reply = {'jsonrpc': '2.0', 'id': msg['id']}
    mode = sys.argv[1]
    if msg['method'] == 'server/discover':
        if mode == 'silent':
            continue
        reply['error'] = {'code': -32601, 'message': 'unknown'}
        if mode == 'modern':
            reply['error'] = {'code': -32022, 'message': 'unsupported',
                              'data': {'requested': '2026-07-28', 'supported': ['2099-01-01']}}
    elif msg['method'] == 'initialize':
        reply['result'] = {'protocolVersion': '2025-11-25', 'capabilities': {},
                           'serverInfo': {'name': 'legacy', 'version': '1'}}
    print(json.dumps(reply), flush=True)
"""
        for mode in ("rejected", "silent", "modern"):
            with self.subTest(mode=mode):
                params = StdioServerParameters(command=sys.executable, args=["-B", "-c", peer, mode])
                async with asyncio.timeout(20):
                    client = Client(params, mode="auto", read_timeout_seconds=1)
                    if mode == "modern":
                        try:
                            async with client:
                                self.fail("Unexpected downgrade")
                        except* MCPError as group:
                            # AnyIO may wrap the protocol error on transport shutdown.
                            error = group
                            while isinstance(error, BaseExceptionGroup):
                                self.assertEqual(len(error.exceptions), 1)
                                error = error.exceptions[0]
                            self.assertEqual(error.code, -32022)
                    else:
                        async with client:
                            self.assertEqual(client.protocol_version, "2025-11-25")
