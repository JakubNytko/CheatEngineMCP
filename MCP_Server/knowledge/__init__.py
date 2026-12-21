"""Built-in Cheat Engine and Windows memory-management knowledge registry.

Provides modular, searchable, zero-dependency structured documentation exposed
through MCP resources, resource templates, and local search/lookup tools.
"""

from .registry import (
    KnowledgeRegistry,
    KnowledgeSection,
    KnowledgeSource,
    KnowledgeTopic,
    KnowledgeWorkflow,
    get_registry,
)

__all__ = [
    "KnowledgeRegistry",
    "KnowledgeSection",
    "KnowledgeSource",
    "KnowledgeTopic",
    "KnowledgeWorkflow",
    "get_registry",
]
