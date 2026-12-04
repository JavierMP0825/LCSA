"""Modelos de datos para las ejecuciones controladas de LCSA."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Protocol


class ExecutionStatus(str, Enum):
    COMPLETED = "completed"
    REJECTED = "rejected"
    ERROR = "error"


@dataclass(frozen=True)
class AttackRequest:
    target: str
    port: int
    module_id: str


@dataclass(frozen=True)
class HTTPResult:
    status_code: int
    headers: tuple[tuple[str, str], ...]
    body_sample: bytes
    body_truncated: bool


class HTTPTransport(Protocol):
    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> HTTPResult:
        ...


@dataclass(frozen=True)
class AttackContext:
    scope_id: str
    target: str
    port: int
    timeout_seconds: int
    max_requests: int
    http: HTTPTransport


@dataclass(frozen=True)
class ModuleOutcome:
    summary: str
    verified: bool | None
    requests_made: int = 0
    evidence: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class AttackResult:
    execution_id: str
    scope_id: str
    target: str
    port: int
    module_id: str
    status: ExecutionStatus
    started_at: str
    finished_at: str
    duration_ms: int
    summary: str
    verified: bool | None
    requests_made: int
    evidence: tuple[dict[str, Any], ...] = ()
    error: str | None = None
