from __future__ import annotations

import sys
from contextlib import AbstractContextManager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any, NoReturn, overload

from django.db import connection, transaction
from django.db.models import Model


class NoContextError(RuntimeError):
    pass


@dataclass(frozen=True)
class Context:
    tenant: Model
    membership: Any = None


_current_context: ContextVar[Context | None] = ContextVar(
    "tenant_plane_context",
    default=None,
)
_MISSING = object()


class _ContextManager(AbstractContextManager[Context]):
    def __init__(self, tenant: Model, membership: Any = None) -> None:
        self._tenant = tenant
        self._membership = membership
        self._entries: list[tuple[Token[Context | None], Any, str]] = []

    def __enter__(self) -> Context:
        if self._tenant is None:
            raise ValueError("A tenant is required to set tenant plane context")
        if self._tenant.pk is None:
            raise ValueError("A persisted tenant is required to set tenant plane context")
        atomic = transaction.atomic()
        atomic.__enter__()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_setting('tenant_plane.tenant_id', true)")
                previous_tenant_id = cursor.fetchone()[0] or ""
                cursor.execute(
                    "SELECT set_config('tenant_plane.tenant_id', %s, true)",
                    [str(self._tenant.pk)],
                )
        except BaseException:
            atomic.__exit__(*sys.exc_info())
            raise
        value = Context(self._tenant, self._membership)
        token = _current_context.set(value)
        self._entries.append((token, atomic, previous_tenant_id))
        return value

    def __exit__(self, *exc_info: object) -> None:
        token, atomic, previous_tenant_id = self._entries.pop()
        try:
            atomic.__exit__(*exc_info)
        finally:
            try:
                if connection.in_atomic_block and not connection.needs_rollback:
                    with connection.cursor() as cursor:
                        cursor.execute(
                            "SELECT set_config('tenant_plane.tenant_id', %s, true)",
                            [previous_tenant_id],
                        )
            finally:
                _current_context.reset(token)


@overload
def context() -> Context: ...


@overload
def context(tenant: None, membership: Any = None) -> NoReturn: ...


@overload
def context(tenant: Model, membership: Any = None) -> AbstractContextManager[Context]: ...


def context(
    tenant: object = _MISSING,
    membership: Any = None,
) -> Any:
    if tenant is _MISSING:
        value = current_context()
        if value is None:
            raise NoContextError("Tenant plane context is not set")
        return value
    if tenant is None:
        raise ValueError("A tenant is required to set tenant plane context")
    if not isinstance(tenant, Model):
        raise TypeError("Tenant plane context requires a Django model instance")
    return _ContextManager(tenant, membership)


def current_context() -> Context | None:
    return _current_context.get()


def get_context() -> Context:
    value = current_context()
    if value is None:
        raise NoContextError("Tenant plane context is not set")
    return value


def set_membership(membership: Any) -> Context:
    """Swap the membership on the active context, keeping its tenant.

    For code that learns the membership mid-request (for example, selection at login). The
    tenant, and therefore the database tenant setting, is unchanged. The enclosing ``context()``
    block restores the previous value on exit.
    """
    active = get_context()
    updated = Context(tenant=active.tenant, membership=membership)
    _current_context.set(updated)
    return updated
