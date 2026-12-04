"""Motor de ejecución controlada de LCSA."""

from __future__ import annotations

import ipaddress
import json
import time
import uuid

from datetime import datetime, timezone
from typing import Any

from .models import (
    AttackContext,
    AttackRequest,
    AttackResult,
    ExecutionStatus,
    ModuleOutcome,
)
from .registry import AttackRegistry, RegistryError
from .scope import AttackScope, ScopeError
from .transport import SafeHTTPTransport


class AttackEngine:
    """Ejecuta exclusivamente módulos registrados dentro del alcance."""

    def __init__(
        self,
        scope: AttackScope,
        registry: AttackRegistry,
    ) -> None:
        self.scope = scope
        self.registry = registry

    def execute(self, request: AttackRequest) -> AttackResult:
        started = datetime.now(timezone.utc)
        monotonic_start = time.monotonic()
        execution_id = str(uuid.uuid4())

        if not isinstance(request, AttackRequest):
            return self._result(
                execution_id,
                started,
                monotonic_start,
                None,
                None,
                None,
                ExecutionStatus.REJECTED,
                "La solicitud no es un objeto AttackRequest.",
                None,
                0,
                (),
            )

        target = request.target
        port = request.port
        module_id = request.module_id

        # Fase 1: autorización. Todavía no existe transporte de red.
        try:
            if not isinstance(target, str):
                raise ScopeError("El objetivo debe ser una IP literal en texto.")

            if not isinstance(module_id, str):
                raise ScopeError("El identificador del módulo debe ser texto.")

            self.scope.authorize(target, port, module_id)

            normalized_target = str(ipaddress.ip_address(target))
            module = self.registry.get(module_id)

        except (ScopeError, RegistryError, ValueError) as exc:
            return self._result(
                execution_id,
                started,
                monotonic_start,
                self.scope.scope_id,
                str(target),
                module_id,
                ExecutionStatus.REJECTED,
                "Ejecución rechazada antes de invocar el módulo.",
                None,
                0,
                (),
                error=f"{type(exc).__name__}: {str(exc)[:300]}",
                port=port if isinstance(port, int) and not isinstance(port, bool) else 0,
            )

        # Fase 2: ejecución del módulo autorizado.
        transport = SafeHTTPTransport(
            target=normalized_target,
            port=port,
            timeout_seconds=self.scope.timeout_seconds,
            max_requests=self.scope.max_requests,
        )

        context = AttackContext(
            scope_id=self.scope.scope_id,
            target=normalized_target,
            port=port,
            timeout_seconds=self.scope.timeout_seconds,
            max_requests=self.scope.max_requests,
            http=transport,
        )

        try:
            outcome = module.handler(context)
            self._validate_outcome(outcome)

            return self._result(
                execution_id,
                started,
                monotonic_start,
                self.scope.scope_id,
                normalized_target,
                module_id,
                ExecutionStatus.COMPLETED,
                outcome.summary,
                outcome.verified,
                transport.requests_made,
                outcome.evidence,
                port=port,
            )

        except Exception as exc:
            return self._result(
                execution_id,
                started,
                monotonic_start,
                self.scope.scope_id,
                normalized_target,
                module_id,
                ExecutionStatus.ERROR,
                "El módulo no pudo completar la ejecución.",
                None,
                transport.requests_made,
                (),
                error=f"{type(exc).__name__}: {str(exc)[:300]}",
                port=port,
            )

    @staticmethod
    def _validate_outcome(outcome: Any) -> None:
        if not isinstance(outcome, ModuleOutcome):
            raise TypeError("El módulo no devolvió un ModuleOutcome.")

        if (
            not isinstance(outcome.summary, str)
            or not 1 <= len(outcome.summary.strip()) <= 500
        ):
            raise ValueError("El resumen del resultado no es válido.")

        if outcome.verified is not None and type(outcome.verified) is not bool:
            raise ValueError("'verified' debe ser true, false o null.")

        if not isinstance(outcome.evidence, tuple):
            raise ValueError("'evidence' debe ser una tupla.")

        if len(outcome.evidence) > 20:
            raise ValueError("El resultado contiene demasiados elementos de evidencia.")

        for item in outcome.evidence:
            if not isinstance(item, dict):
                raise ValueError("Cada evidencia debe ser un objeto.")

            encoded = json.dumps(item, ensure_ascii=False)

            if len(encoded.encode("utf-8")) > 4096:
                raise ValueError("Una evidencia supera el límite de 4 KiB.")

    @staticmethod
    def _result(
        execution_id: str,
        started: datetime,
        monotonic_start: float,
        scope_id: str | None,
        target: str | None,
        module_id: str | None,
        status: ExecutionStatus,
        summary: str,
        verified: bool | None,
        requests_made: int,
        evidence: tuple[dict[str, Any], ...],
        *,
        error: str | None = None,
        port: int = 0,
    ) -> AttackResult:
        finished = datetime.now(timezone.utc)

        return AttackResult(
            execution_id=execution_id,
            scope_id=scope_id or "",
            target=target or "",
            port=port,
            module_id=module_id or "",
            status=status,
            started_at=started.isoformat(timespec="milliseconds"),
            finished_at=finished.isoformat(timespec="milliseconds"),
            duration_ms=max(
                0,
                int((time.monotonic() - monotonic_start) * 1000),
            ),
            summary=summary,
            verified=verified,
            requests_made=requests_made,
            evidence=evidence,
            error=error,
        )
