"""Motor de ataques controlados de LCSA."""

from .scope import AttackScope, ScopeError, load_scope

__all__ = ["AttackScope", "ScopeError", "load_scope"]
