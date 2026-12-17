"""Claude via the Anthropic commercial API.

Uses `ANTHROPIC_API_KEY`, or a key the host resolved from the signed-in user's
saved commercial key. Consumer Claude (claude.ai) is never called.
"""

from __future__ import annotations

import json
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
    ToolCall,
    safe_error,
)


class ClaudeProvider(ProviderPlugin):
    id = "claude"
    display_name = "Claude"
    disclosure_name = "Claude"
    registration = "live"
    note = "Live. Calls the Anthropic API with a commercial key."
    default_model = "claude-sonnet-5"
    model_env = "ROUND_TABLE_ANTHROPIC_MODEL"
    auth = ProviderAuth(
        env_vars=("ANTHROPIC_API_KEY",),
        label="Anthropic API key",
    )

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(streaming=True, tools=True)

    def _require_key(self, request: ProviderRequest) -> str:
        key = self.auth.resolve(request.api_key)
        if not key:
            raise ProviderUnavailable(
                self.id,
                ProviderStatus.UNCONFIGURED,
                "Claude needs an API key. No request was sent.",
            )
        return key

    def _messages(self, request: ProviderRequest) -> list[dict]:
        raw: list[dict] = []
        for message in request.messages:
            if message.role == "user":
                raw.append({"role": "user", "content": message.content})
            elif message.role == "assistant":
                content: list[dict] = []
                if message.content:
                    content.append({"type": "text", "text": message.content})
                for call in message.tool_calls:
                    content.append({
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": call.arguments or {},
                    })
                if not content:
                    content.append({"type": "text", "text": ""})
                raw.append({"role": "assistant", "content": content})
            elif message.role == "tool":
                raw.append({
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": message.tool_call_id,
                        "content": message.content,
                    }],
                })
        return _merge_user_turns(raw)

    def _tools(self, request: ProviderRequest) -> list[dict]:
        return [
            {
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool.parameters,
            }
            for tool in request.tools
        ]

    def stream(self, request: ProviderRequest) -> Iterator[StreamEvent]:
        key = self._require_key(request)
        return self._stream_events(request, key)

    def _stream_events(self, request: ProviderRequest, key: str) -> Iterator[StreamEvent]:
        try:
            import anthropic
        except Exception as exc:  # pragma: no cover - dependency is in requirements
            yield StreamEvent(kind="error", text=safe_error(exc))
            return

        blocks: dict[int, dict] = {}
        try:
            client = anthropic.Anthropic(api_key=key, timeout=60.0)
            kwargs = {
                "model": self.model_for(request),
                "max_tokens": request.max_tokens,
                "system": request.system or "",
                "messages": self._messages(request) or [{"role": "user", "content": ""}],
            }
            if request.tools:
                kwargs["tools"] = self._tools(request)
            with client.messages.stream(**kwargs) as stream:
                for event in stream:
                    etype = getattr(event, "type", "")
                    if etype == "content_block_start":
                        block = event.content_block
                        blocks[event.index] = {
                            "type": getattr(block, "type", ""),
                            "name": getattr(block, "name", "") or "",
                            "id": getattr(block, "id", "") or "",
                            "json": "",
                        }
                    elif etype == "content_block_delta":
                        delta = event.delta
                        dtype = getattr(delta, "type", "")
                        if dtype == "text_delta":
                            yield StreamEvent(kind="text", text=getattr(delta, "text", "") or "")
                        elif dtype == "input_json_delta":
                            slot = blocks.get(event.index)
                            if slot is not None:
                                slot["json"] += getattr(delta, "partial_json", "") or ""
        except Exception as exc:
            yield StreamEvent(kind="error", text=safe_error(exc))
            return

        for index in sorted(blocks):
            block = blocks[index]
            if block["type"] != "tool_use":
                continue
            try:
                args = json.loads(block["json"] or "{}")
            except json.JSONDecodeError:
                args = {}
            if not isinstance(args, dict):
                args = {}
            yield StreamEvent(
                kind="tool_call",
                tool_name=block["name"],
                tool_args=args,
                tool_call_id=block["id"] or f"tool_{index}",
            )
        yield StreamEvent(kind="done")

    def send(self, request: ProviderRequest) -> ProviderResponse:
        text: list[str] = []
        calls: list[ToolCall] = []
        for event in self.stream(request):
            if event.kind == "text":
                text.append(event.text)
            elif event.kind == "tool_call":
                calls.append(ToolCall(
                    id=event.tool_call_id,
                    name=event.tool_name,
                    arguments=event.tool_args,
                ))
            elif event.kind == "error":
                raise ProviderUnavailable(self.id, ProviderStatus.ERROR, event.text or "Claude returned an error.")
        return ProviderResponse(text="".join(text), tool_calls=calls)


def _merge_user_turns(messages: list[dict]) -> list[dict]:
    merged: list[dict] = []
    for message in messages:
        if merged and merged[-1]["role"] == message["role"] == "user":
            merged[-1]["content"] = _as_blocks(merged[-1]["content"]) + _as_blocks(message["content"])
        else:
            merged.append(message)
    return merged


def _as_blocks(content) -> list[dict]:
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    if isinstance(content, list):
        return list(content)
    return [{"type": "text", "text": str(content or "")}]
