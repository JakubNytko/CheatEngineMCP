"""Modular Knowledge Registry for Cheat Engine & Windows memory documentation.

Topics are stored as individual JSON files under ``topics/`` so new reference
material can be added without modifying Python code. Indexes are built lazily
on first access to keep MCP server startup fast.
"""

from __future__ import annotations

import json
import math
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from",
    "how", "in", "is", "it", "of", "on", "or", "that", "the", "this",
    "to", "use", "using", "what", "when", "with",
})

DEFAULT_TOPICS_DIR = Path(__file__).resolve().parent / "topics"


def _tokenize(text: str) -> list[str]:
    if not text:
        return []
    tokens = _TOKEN_RE.findall(text.lower())
    return [t for t in tokens if len(t) > 1 and t not in _STOPWORDS]


@dataclass(frozen=True)
class KnowledgeSource:
    title: str
    url: str
    publisher: str

    def to_dict(self) -> dict[str, str]:
        return {"title": self.title, "url": self.url, "publisher": self.publisher}


@dataclass(frozen=True)
class KnowledgeSection:
    id: str
    title: str
    content: str
    key_points: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "content": self.content,
            "key_points": list(self.key_points),
        }


@dataclass(frozen=True)
class KnowledgeWorkflow:
    name: str
    steps: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "steps": list(self.steps)}


@dataclass(frozen=True)
class KnowledgeTopic:
    id: str
    title: str
    category: str
    summary: str
    source: KnowledgeSource
    tags: tuple[str, ...] = ()
    related_tools: tuple[str, ...] = ()
    sections: tuple[KnowledgeSection, ...] = ()
    workflows: tuple[KnowledgeWorkflow, ...] = ()
    pitfalls: tuple[str, ...] = ()
    file_path: str = ""

    @property
    def uri(self) -> str:
        return f"ce://knowledge/topic/{self.id}"

    def to_catalog_entry(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "uri": self.uri,
            "title": self.title,
            "category": self.category,
            "summary": self.summary,
            "tags": list(self.tags),
            "related_tools": list(self.related_tools),
            "section_ids": [s.id for s in self.sections],
            "source": self.source.to_dict(),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "uri": self.uri,
            "title": self.title,
            "category": self.category,
            "summary": self.summary,
            "source": self.source.to_dict(),
            "tags": list(self.tags),
            "related_tools": list(self.related_tools),
            "sections": [s.to_dict() for s in self.sections],
            "workflows": [w.to_dict() for w in self.workflows],
            "pitfalls": list(self.pitfalls),
        }

    def to_markdown(self) -> str:
        lines = [
            f"# {self.title}",
            "",
            f"- **Topic ID:** `{self.id}`",
            f"- **Category:** `{self.category}`",
            f"- **Source:** [{self.source.title}]({self.source.url}) ({self.source.publisher})",
        ]
        if self.related_tools:
            tools_str = ", ".join(f"`{t}`" for t in self.related_tools)
            lines.append(f"- **Related MCP Tools:** {tools_str}")
        if self.tags:
            lines.append(f"- **Tags:** {', '.join(self.tags)}")
        lines.extend(["", self.summary, ""])

        for sec in self.sections:
            lines.append(f"## {sec.title}")
            lines.append("")
            lines.append(sec.content)
            if sec.key_points:
                lines.append("")
                for pt in sec.key_points:
                    lines.append(f"- {pt}")
            lines.append("")

        if self.workflows:
            lines.append("## Recommended Workflows")
            lines.append("")
            for wf in self.workflows:
                lines.append(f"### {wf.name}")
                for idx, step in enumerate(wf.steps, 1):
                    lines.append(f"{idx}. {step}")
                lines.append("")

        if self.pitfalls:
            lines.append("## Common Pitfalls & Safety Notes")
            lines.append("")
            for pit in self.pitfalls:
                lines.append(f"- {pit}")
            lines.append("")

        return "\n".join(lines).rstrip() + "\n"


def _parse_topic(raw: dict[str, Any], file_path: Path) -> KnowledgeTopic:
    required = ("id", "title", "category", "summary", "source", "sections")
    missing = [k for k in required if not raw.get(k)]
    if missing:
        raise ValueError(f"Topic file {file_path.name} missing required fields: {', '.join(missing)}")

    src = raw["source"]
    if not isinstance(src, dict) or not src.get("url") or not src.get("title"):
        raise ValueError(f"Topic file {file_path.name} has invalid 'source' metadata")

    sections = tuple(
        KnowledgeSection(
            id=str(s["id"]),
            title=str(s["title"]),
            content=str(s["content"]),
            key_points=tuple(str(p) for p in s.get("key_points", ())),
        )
        for s in raw["sections"]
    )
    workflows = tuple(
        KnowledgeWorkflow(
            name=str(w["name"]),
            steps=tuple(str(st) for st in w.get("steps", ())),
        )
        for w in raw.get("workflows", ())
    )
    return KnowledgeTopic(
        id=str(raw["id"]),
        title=str(raw["title"]),
        category=str(raw["category"]),
        summary=str(raw["summary"]),
        source=KnowledgeSource(
            title=str(src["title"]),
            url=str(src["url"]),
            publisher=str(src.get("publisher", "")),
        ),
        tags=tuple(str(t) for t in raw.get("tags", ())),
        related_tools=tuple(str(t) for t in raw.get("related_tools", ())),
        sections=sections,
        workflows=workflows,
        pitfalls=tuple(str(p) for p in raw.get("pitfalls", ())),
        file_path=str(file_path),
    )


class KnowledgeRegistry:
    """Lazy-loaded, searchable registry of structured Cheat Engine & Windows topics."""

    def __init__(self, topics_dir: Path | str | None = None):
        self._topics_dir = Path(topics_dir) if topics_dir is not None else DEFAULT_TOPICS_DIR
        self._lock = threading.Lock()
        self._loaded = False
        self._indexed = False
        self._topics: list[KnowledgeTopic] = []
        self._by_id: dict[str, KnowledgeTopic] = {}
        self._by_category: dict[str, list[KnowledgeTopic]] = {}
        self._by_tool: dict[str, list[KnowledgeTopic]] = {}
        # Lazily computed on first search(): weighted token maps, section token sets, lowercased fields, + IDF
        self._topic_weights: dict[str, dict[str, float]] = {}
        self._section_index: dict[str, list[tuple[KnowledgeSection, frozenset[str], str]]] = {}
        self._topic_meta_lower: dict[str, tuple[str, str, frozenset[str], frozenset[str]]] = {}
        self._idf: dict[str, float] = {}

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            self._load_topics()
            self._loaded = True

    def _ensure_indexed(self) -> None:
        if self._indexed:
            return
        self._ensure_loaded()
        with self._lock:
            if self._indexed:
                return
            self._build_index()
            self._indexed = True

    def _load_topics(self) -> None:
        topics: list[KnowledgeTopic] = []
        by_id: dict[str, KnowledgeTopic] = {}
        by_category: dict[str, list[KnowledgeTopic]] = {}
        by_tool: dict[str, list[KnowledgeTopic]] = {}

        if self._topics_dir.is_dir():
            for path in sorted(self._topics_dir.glob("*.json")):
                raw = json.loads(path.read_text(encoding="utf-8"))
                topic = _parse_topic(raw, path)
                if topic.id in by_id:
                    raise ValueError(f"Duplicate knowledge topic id: {topic.id}")
                topics.append(topic)
                by_id[topic.id] = topic
                by_category.setdefault(topic.category, []).append(topic)
                for tool in topic.related_tools:
                    by_tool.setdefault(tool.lower(), []).append(topic)

        self._topics = topics
        self._by_id = by_id
        self._by_category = by_category
        self._by_tool = by_tool

    def _build_index(self) -> None:
        # Build lightweight TF-IDF index with field weights & precomputed section token sets
        doc_freq: dict[str, int] = {}
        topic_weights: dict[str, dict[str, float]] = {}
        section_index: dict[str, list[tuple[KnowledgeSection, frozenset[str], str]]] = {}
        topic_meta_lower: dict[str, tuple[str, str, frozenset[str], frozenset[str]]] = {}

        for topic in self._topics:
            weights: dict[str, float] = {}

            def _add(text: str, boost: float) -> None:
                for tok in _tokenize(text):
                    weights[tok] = weights.get(tok, 0.0) + boost

            _add(topic.id.replace("-", " "), 5.0)
            _add(topic.title, 4.5)
            _add(topic.summary, 2.5)
            for tag in topic.tags:
                _add(tag, 4.0)
            for tool in topic.related_tools:
                _add(tool, 4.0)

            sec_entries: list[tuple[KnowledgeSection, frozenset[str], str]] = []
            for sec in topic.sections:
                _add(sec.title, 3.0)
                _add(sec.content, 1.0)
                for pt in sec.key_points:
                    _add(pt, 1.5)
                sec_blob = f"{sec.title} {sec.content} {' '.join(sec.key_points)}"
                sec_entries.append((sec, frozenset(_tokenize(sec_blob)), f"{sec.title} {sec.content}".lower()))
            section_index[topic.id] = sec_entries

            for wf in topic.workflows:
                _add(wf.name, 2.0)
                for st in wf.steps:
                    _add(st, 1.0)
            for pit in topic.pitfalls:
                _add(pit, 1.2)

            topic_weights[topic.id] = weights
            topic_meta_lower[topic.id] = (
                topic.title.lower(),
                topic.summary.lower(),
                frozenset(t.lower() for t in topic.tags),
                frozenset(rt.lower() for rt in topic.related_tools),
            )
            for tok in weights:
                doc_freq[tok] = doc_freq.get(tok, 0) + 1

        n_docs = max(len(self._topics), 1)
        idf = {tok: math.log((n_docs + 1) / (df + 1)) + 1.0 for tok, df in doc_freq.items()}

        self._topic_weights = topic_weights
        self._section_index = section_index
        self._topic_meta_lower = topic_meta_lower
        self._idf = idf

    def list_topics(self, category: str | None = None) -> list[dict[str, Any]]:
        self._ensure_loaded()
        if category:
            items = self._by_category.get(category.strip().lower(), [])
        else:
            items = self._topics
        return [t.to_catalog_entry() for t in items]

    def list_categories(self) -> list[dict[str, Any]]:
        self._ensure_loaded()
        return [
            {
                "category": cat,
                "uri": f"ce://knowledge/category/{cat}",
                "topic_count": len(items),
                "topic_ids": [t.id for t in items],
            }
            for cat, items in sorted(self._by_category.items())
        ]

    def get_topic(self, topic_id: str) -> KnowledgeTopic | None:
        self._ensure_loaded()
        return self._by_id.get(topic_id.strip().lower())

    def get_section(self, topic_id: str, section_id: str) -> dict[str, Any] | None:
        topic = self.get_topic(topic_id)
        if topic is None:
            return None
        target = section_id.strip().lower()
        for sec in topic.sections:
            if sec.id.lower() == target:
                return {
                    "topic_id": topic.id,
                    "topic_title": topic.title,
                    "uri": topic.uri,
                    "source": topic.source.to_dict(),
                    "related_tools": list(topic.related_tools),
                    "section": sec.to_dict(),
                }
        return None

    def get_topics_for_tool(self, tool_name: str) -> list[KnowledgeTopic]:
        self._ensure_loaded()
        key = tool_name.strip().lower()
        direct = self._by_tool.get(key, [])
        if direct:
            return list(direct)
        # Fallback: token search for tool name fragments (e.g. "dbvm" or "pointer")
        matches = self.search(key.replace("_", " "), limit=3)
        return [self._by_id[m["id"]] for m in matches if m["id"] in self._by_id]

    def render_topic_markdown(self, topic_id: str) -> str | None:
        topic = self.get_topic(topic_id)
        if topic is None:
            return None
        return topic.to_markdown()

    def search(
        self,
        query: str,
        category: str | None = None,
        tool_name: str | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        self._ensure_indexed()
        limit = max(1, min(int(limit), 25))
        cat_filter = category.strip().lower() if category else None
        tool_filter = tool_name.strip().lower() if tool_name else None

        candidates = self._by_category.get(cat_filter, []) if cat_filter else self._topics
        if tool_filter:
            candidates = [
                t for t in candidates
                if tool_filter in self._topic_meta_lower[t.id][3]
            ]

        query_tokens = _tokenize(query)
        raw_query_lower = (query or "").strip().lower()

        scored: list[tuple[float, KnowledgeTopic, KnowledgeSection | None]] = []
        for topic in candidates:
            if not query_tokens and not raw_query_lower:
                scored.append((1.0, topic, topic.sections[0] if topic.sections else None))
                continue

            weights = self._topic_weights.get(topic.id, {})
            title_l, summary_l, tags_l, _ = self._topic_meta_lower[topic.id]
            score = 0.0
            for tok in query_tokens:
                tf = weights.get(tok, 0.0)
                if tf > 0:
                    score += math.log1p(tf) * self._idf.get(tok, 1.0)
                else:
                    # Partial prefix match for compound identifiers (e.g. "virtualalloc", "aobscan")
                    for idx_tok, idx_tf in weights.items():
                        if len(tok) >= 3 and (idx_tok.startswith(tok) or tok in idx_tok):
                            score += 0.4 * math.log1p(idx_tf) * self._idf.get(idx_tok, 1.0)
                            break

            # Exact phrase bonus in title / summary / tags
            if raw_query_lower and len(raw_query_lower) >= 3:
                if raw_query_lower in title_l:
                    score += 6.0
                elif raw_query_lower in summary_l:
                    score += 3.0
                elif raw_query_lower in tags_l:
                    score += 5.0

            if score <= 0:
                continue

            # Find best matching section using precomputed section token sets
            best_sec = None
            best_sec_score = -1.0
            for sec, sec_tokens, sec_lower in self._section_index.get(topic.id, ()):
                sec_score = sum(self._idf.get(tok, 1.0) for tok in query_tokens if tok in sec_tokens)
                if raw_query_lower and raw_query_lower in sec_lower:
                    sec_score += 3.0
                if sec_score > best_sec_score:
                    best_sec_score = sec_score
                    best_sec = sec

            scored.append((score, topic, best_sec))

        scored.sort(key=lambda item: (-item[0], item[1].id))

        results: list[dict[str, Any]] = []
        for score, topic, best_sec in scored[:limit]:
            entry: dict[str, Any] = {
                "id": topic.id,
                "uri": topic.uri,
                "title": topic.title,
                "category": topic.category,
                "score": round(score, 3),
                "summary": topic.summary,
                "related_tools": list(topic.related_tools),
                "source": topic.source.to_dict(),
            }
            if best_sec is not None:
                entry["matched_section"] = {
                    "id": best_sec.id,
                    "title": best_sec.title,
                    "excerpt": best_sec.content,
                    "key_points": list(best_sec.key_points[:4]),
                }
            results.append(entry)
        return results


_DEFAULT_REGISTRY: KnowledgeRegistry | None = None
_REGISTRY_LOCK = threading.Lock()


def get_registry() -> KnowledgeRegistry:
    """Return the process-wide lazy-loaded KnowledgeRegistry singleton."""
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is None:
        with _REGISTRY_LOCK:
            if _DEFAULT_REGISTRY is None:
                _DEFAULT_REGISTRY = KnowledgeRegistry()
    return _DEFAULT_REGISTRY
