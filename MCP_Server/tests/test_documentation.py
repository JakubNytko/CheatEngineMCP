"""Keep reference links, published signatures, example arguments and wire aliases in sync."""
import ast
import json
import re
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "MCP_Server"
DOCS = ROOT / "docs"
REFERENCE = DOCS / "reference"


class TestCommandReference(unittest.TestCase):
    def test_reference_links(self):
        hub = (DOCS / "README.md").read_text("utf-8")
        references = list(REFERENCE.glob("*.md"))
        self.assertTrue(references)
        for page in references:
            self.assertIn(f"](reference/{page.name})", hub)

        guides = [ROOT / name for name in ("README.md", "AGENTS.md", "CLAUDE.md", "llms.txt")]
        for page in [*guides, *DOCS.rglob("*.md")]:
            # Skip fenced examples, including the complete CE Lua reference.
            text = re.sub(r"^```[^\n]*\n.*?^```[ \t]*$", "", page.read_text("utf-8"), flags=re.M | re.S)
            for href in re.findall(r"\]\(([^)]+)\)", text):
                target = href.partition("#")[0]
                if not target or "://" in target:
                    continue
                with self.subTest(page=page.name, link=href):
                    self.assertTrue((page.parent / target).exists(), href)

    def test_signatures_and_examples(self):
        reference = (REFERENCE / "MCP_Bridge_Command_Reference.md").read_text("utf-8")
        catalog = json.loads((SERVER / "tests/fixtures/catalog.json").read_text("utf-8"))["tools"]
        module = ast.parse((SERVER / "mcp_cheatengine.py").read_text("utf-8"))
        functions = {f.name: f for f in module.body if isinstance(f, ast.FunctionDef)}
        sections = re.findall(r"^### `(\w+)`\n(.*?)(?=^##|\Z)", reference, re.M | re.S)
        self.assertCountEqual([name for name, _ in sections], catalog.keys())
        for name, body in sections:
            with self.subTest(tool=name):
                self.assertIn(f"`{name}({ast.unparse(functions[name].args)})`", body)
                schema = catalog[name][0]
                for example in re.findall(r"```json\n(.*?)\n```", body, re.S):
                    payload = json.loads(example)
                    if "params" in payload:
                        self.assertEqual(payload["method"], name)
                        self.assertFalse(payload["params"].keys() - schema["properties"].keys())
                        Draft202012Validator(schema).validate(payload["params"])

    def test_wire_aliases(self):
        lua = (SERVER / "ce_mcp_bridge.lua").read_text("utf-8")
        dispatch = lua.split("local commandHandlers = {", 1)[1].split("\n}", 1)[0]
        handlers = re.findall(r"^\s*(\w+)\s*=\s*cmd_(\w+)", dispatch, re.M)
        aliases = [(key, target, target) for key, target in handlers if key != target]
        catalog = (DOCS / "tools-and-resources.md").read_text("utf-8")
        rows = re.findall(r"^\| `(\w+)` \| `cmd_(\w+)` \| `(\w+)` \|", catalog, re.M)
        self.assertCountEqual(rows, aliases)
