"""Coming-soon provider stubs.

These plugins are registered and shown in the UI. `send` and `stream` refuse
before any network call. Dots and MetaMuse may have no public API. Grok's
commercial API exists, but this draft does not call it.
"""

from __future__ import annotations

from typing import Iterator

from roundtable.providers.base import (
    ProviderAuth,
    ProviderCapabilities,
    ProviderPlugin,
    ProviderRequest,
    ProviderResponse,
    ProviderStatus,
    ProviderUnavailable,
    StreamEvent,
)


class _ComingSoon(ProviderPlugin):
    registration = "coming_soon"
    default_model = ""
    model_env = ""

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(streaming=False, tools=False)

    def _refuse(self) -> ProviderUnavailable:
        return ProviderUnavailable(
            self.id,
            ProviderStatus.COMING_SOON,
            f"{self.display_name} is coming soon. No request was sent.",
        )

    def send(self, request: ProviderRequest) -> ProviderResponse:
        raise self._refuse()

    def stream(self, request: ProviderRequest) -> Iterator[StreamEvent]:
        raise self._refuse()


class GrokProvider(_ComingSoon):
    id = "grok"
    display_name = "Grok"
    disclosure_name = "Grok"
    note = "Coming soon. The xAI API is not called in this draft. A future live plugin would use XAI_API_KEY."
    auth = ProviderAuth(
        env_vars=("XAI_API_KEY",),
        label="xAI API key (not used yet)",
    )


class DotsProvider(_ComingSoon):
    id = "dots"
    display_name = "Dots"
    disclosure_name = "Dots"
    note = "Coming soon. Dots is OpenAI's ChatGPT agent feature. No public API is wired, and consumer sessions are not used."
    auth = ProviderAuth(env_vars=(), label="No public API wired")


class MetaMuseProvider(_ComingSoon):
    id = "metamuse"
    display_name = "MetaMuse"
    disclosure_name = "MetaMuse"
    note = "Coming soon. Meta's Muse agent has no plugin call in this draft. Bulk marketing and human-passing are out of scope."
    auth = ProviderAuth(env_vars=(), label="No public API wired")
