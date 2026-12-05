"""Plugin registry for RuaSecBox Web toolbox panels."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ToolMeta:
    """Metadata describing a registered tool panel inside the Web toolbox."""

    slug: str
    name: str
    category: str
    summary: str
    endpoint: str
    badge: str = "可用"


class ToolRegistry:
    """Ordered registry of installed Web tools."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolMeta] = {}

    def register(self, meta: ToolMeta) -> None:
        self._tools[meta.slug] = meta

    def all(self) -> list[ToolMeta]:
        return list(self._tools.values())

    def get(self, slug: str) -> ToolMeta | None:
        return self._tools.get(slug)
