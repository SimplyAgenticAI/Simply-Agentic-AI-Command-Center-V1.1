"""ChatGPT via the OpenAI commercial API.

Uses `OPENAI_API_KEY`, or a key the host resolved from the signed-in user's
saved commercial key. No consumer ChatGPT session is used.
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


class ChatGPTProvider(ProviderPlugin):
    id = "chatgpt"
    display_name = "ChatGPT"
    disclosure_name = "ChatGPT"
    registration = "live"
    note = "Live. Calls the OpenAI API with a commercial key."
    default_model = "gpt-4o"
    model_env = "ROUND_TABLE_OPENAI_MODEL"
    auth = ProviderAuth(
        env_vars=("OPENAI_API_KEY",),
        label="OpenAI API key",
    )

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(streaming=True, tools=True)

    def _require_key(self, request: ProviderRequest) -> str:
        key = self.auth.resolve(request.api_key)
        if not key:
            raise ProviderUnavailable(
                self.id,
                ProviderStatus.UNCONFIGURED,
                "ChatGPT needs an API key. No request was sent.",
            )
        return key

    def _messages(self, request: ProviderRequest) -> list[dict]:
        out: list[dict] = [{"role": "system", "content": request.system or ""}]
        for message in request.messages:
            if message.role == "user":
                out.append({"role": "user", "content": message.content})
            elif message.role == "assistant":
                item: dict = {"role": "assistant", "content": message.content or None}
                if message.tool_calls:
                    item["tool_calls"] = [
                        {
                            "id": call.id,
                            "type": "function",
                            "function": {
                                "name": call.name,
                                "arguments": json.dumps(call.arguments or {}),
                            },
                        }
                        for call in message.tool_calls
                    ]
                out.append(item)
            elif message.role == "tool":
                out.append({
                    "role": "tool",
                    "tool_call_id": message.tool_call_id,
                    "content": message.content,
                })
        return out

    def _tools(self, request: ProviderRequest) -> list[dict]:
        return [
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters,
                },
            }
            for tool in request.tools
        ]

    def stream(self, request: ProviderRequest) -> Iterator[StreamEvent]:
        key = self._require_key(request)
        return self._stream_events(request, key)

    def _stream_events(self, request: ProviderRequest, key: str) -> Iterator[StreamEvent]:
        try:
            from openai import OpenAI
        except Exception as exc:  # pragma: no cover - dependency is in requirements
            yield StreamEvent(kind="error", text=safe_error(exc))
            return
        try:
            client = OpenAI(api_key=key, timeout=60.0)
            kwargs = {
                "model": self.model_for(request),
                "messages": self._messages(request),
                "temperature": request.temperature,
                "max_tokens": request.max_tokens,
                "stream": True,
            }
            if request.tools:
                kwargs["tools"] = self._tools(request)
            chunks = client.chat.completions.create(**kwargs)
        except Exception as exc:
            yield StreamEvent(kind="error", text=safe_error(exc))
            return

        pending: dict[int, dict] = {}
        try:
            for chunk in chunks:
                choices = getattr(chunk, "choices", None) or []
                if not choices:
                    continue
                choice = choices[0]
                delta = getattr(choice, "delta", None)
                if delta is not None and getattr(delta, "content", None):
                    yield StreamEvent(kind="text", text=delta.content)
                tool_deltas = getattr(delta, "tool_calls", None) if delta is not None else None
                for tool_delta in tool_deltas or []:
                    index = int(getattr(tool_delta, "index", 0) or 0)
                    slot = pending.setdefault(index, {"id": "", "name": "", "arguments": ""})
                    if getattr(tool_delta, "id", None):
                        slot["id"] = tool_delta.id
                    fn = getattr(tool_delta, "function", None)
                    if fn is not None:
                        if getattr(fn, "name", None):
                            slot["name"] += fn.name
                        if getattr(fn, "arguments", None):
                            slot["arguments"] += fn.arguments
        except Exception as exc:
            yield StreamEvent(kind="error", text=safe_error(exc))
            return

        for index in sorted(pending):
            slot = pending[index]
            try:
                args = json.loads(slot["arguments"] or "{}")
            except json.JSONDecodeError:
                args = {}
            if not isinstance(args, dict):
                args = {}
            yield StreamEvent(
                kind="tool_call",
                tool_name=slot["name"],
                tool_args=args,
                tool_call_id=slot["id"] or f"call_{index}",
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
                raise ProviderUnavailable(self.id, ProviderStatus.ERROR, event.text or "ChatGPT returned an error.")
        return ProviderResponse(text="".join(text), tool_calls=calls)
