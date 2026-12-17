"""Provider plugin interface.

Plugins read commercial API keys from the environment or from a key the host
passes in for this call. They never embed a key. Stubs must not open a socket.
"""

from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterator


class ProviderStatus(str, Enum):
    LIVE = "live"
    COMING_SOON = "coming_soon"
    UNCONFIGURED = "unconfigured"
    ERROR = "error"


@dataclass(frozen=True)
class ProviderAuth:
    """Where the commercial key comes from. `env_vars` are read in order."""

    env_vars: tuple[str, ...]
    label: str

    def resolve(self, override: str = "") -> str:
        chosen = (override or "").strip()
        if chosen:
            return chosen
        for name in self.env_vars:
            value = (os.getenv(name) or "").strip()
            if value:
                return value
        return ""


@dataclass(frozen=True)
class ProviderCapabilities:
    streaming: bool
    tools: bool


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict = field(default_factory=dict)


@dataclass
class ProviderMessage:
    role: str
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str = ""
    name: str = ""


@dataclass
class ProviderRequest:
    system: str
    messages: list[ProviderMessage]
    api_key: str = ""
    model: str = ""
    temperature: float = 0.6
    max_tokens: int = 900
    tools: list[ToolSpec] = field(default_factory=list)


@dataclass
class ProviderResponse:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)


@dataclass
class StreamEvent:
    kind: str  # text, tool_call, done, error
    text: str = ""
    tool_name: str = ""
    tool_args: dict = field(default_factory=dict)
    tool_call_id: str = ""


class ProviderUnavailable(Exception):
    def __init__(self, provider_id: str, status: ProviderStatus, message: str):
        self.provider_id = provider_id
        self.status = status
        super().__init__(message)


_SECRET_RE = re.compile(r"sk-[A-Za-z0-9_\-]{6,}|xai-[A-Za-z0-9_\-]{6,}")
_AUTH_RE = re.compile(r"(?i)(api[_-]?key|authorization|bearer)\s*[:=]\s*\S+")


def safe_error(exc: BaseException) -> str:
    text = str(exc) or exc.__class__.__name__
    text = _SECRET_RE.sub("***", text)
    text = _AUTH_RE.sub(r"\1=***", text)
    text = " ".join(text.split())
    return text[:280] or "The provider call failed."


def ai_generated_label(provider_label: str) -> str:
    """Visible disclosure. Output is never presented as human-written."""
    return f"AI-generated · {provider_label}"


class ProviderPlugin(ABC):
    id: str
    display_name: str
    disclosure_name: str
    registration: str  # "live" or "coming_soon"
    note: str
    auth: ProviderAuth
    default_model: str
    model_env: str

    @abstractmethod
    def capabilities(self) -> ProviderCapabilities:
        raise NotImplementedError

    def status(self, api_key: str = "", last_error: str = "") -> ProviderStatus:
        if self.registration != "live":
            return ProviderStatus.COMING_SOON
        if not self.auth.resolve(api_key):
            return ProviderStatus.UNCONFIGURED
        if (last_error or "").strip():
            return ProviderStatus.ERROR
        return ProviderStatus.LIVE

    def model_for(self, request: ProviderRequest) -> str:
        chosen = (request.model or "").strip()
        if chosen:
            return chosen
        return (os.getenv(self.model_env) or self.default_model).strip()

    @abstractmethod
    def send(self, request: ProviderRequest) -> ProviderResponse:
        raise NotImplementedError

    @abstractmethod
    def stream(self, request: ProviderRequest) -> Iterator[StreamEvent]:
        raise NotImplementedError

    def describe(self, api_key: str = "", last_error: str = "") -> dict:
        caps = self.capabilities()
        status = self.status(api_key=api_key, last_error=last_error)
        configured = bool(self.auth.resolve(api_key)) if self.registration == "live" else False
        return {
            "id": self.id,
            "display_name": self.display_name,
            "disclosure_name": self.disclosure_name,
            "registration": self.registration,
            "status": status.value,
            "capabilities": {"streaming": caps.streaming, "tools": caps.tools},
            "auth": {
                "env_vars": list(self.auth.env_vars),
                "label": self.auth.label,
                "configured": configured,
            },
            "note": self.note,
            "disclosure_label": ai_generated_label(self.disclosure_name),
        }


REMEMBER_TOOL = ToolSpec(
    name="remember_for_table",
    description=(
        "Save one short note the other teammates at this table should remember. "
        "Use it when the user asks you to remember something, or when a fact should carry to the next speaker."
    ),
    parameters={
        "type": "object",
        "properties": {
            "note": {
                "type": "string",
                "description": "One short sentence to remember.",
            }
        },
        "required": ["note"],
        "additionalProperties": False,
    },
)
