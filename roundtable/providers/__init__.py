"""Provider registry. Importing this module does not call any provider."""

from __future__ import annotations

from roundtable.providers.base import ProviderPlugin, ProviderStatus
from roundtable.providers.chatgpt import ChatGPTProvider
from roundtable.providers.claude import ClaudeProvider
from roundtable.providers.stubs import DotsProvider, GrokProvider, MetaMuseProvider


class ProviderRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, ProviderPlugin] = {}

    def register(self, plugin: ProviderPlugin) -> None:
        self._plugins[plugin.id] = plugin

    def get(self, provider_id: str) -> ProviderPlugin | None:
        return self._plugins.get(provider_id)

    def all(self) -> list[ProviderPlugin]:
        return list(self._plugins.values())

    def describe_all(self, keys: dict[str, str] | None = None, errors: dict[str, str] | None = None) -> list[dict]:
        keys = keys or {}
        errors = errors or {}
        described = []
        for plugin in self._plugins.values():
            described.append(plugin.describe(
                api_key=keys.get(plugin.id, ""),
                last_error=errors.get(plugin.id, ""),
            ))
        return described


def build_registry() -> ProviderRegistry:
    registry = ProviderRegistry()
    registry.register(ChatGPTProvider())
    registry.register(ClaudeProvider())
    registry.register(GrokProvider())
    registry.register(DotsProvider())
    registry.register(MetaMuseProvider())
    return registry


REGISTRY = build_registry()

__all__ = [
    "REGISTRY",
    "ProviderRegistry",
    "ProviderStatus",
    "build_registry",
]
