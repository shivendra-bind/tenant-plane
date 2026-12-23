"""The id of the current request (or task), recorded on each ``DecisionLog`` row.

``TenantMiddleware`` opens a scope for every request. Code outside a request, such as a task
queue worker, can open one itself with ``request_id_scope``.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_request_id: ContextVar[str] = ContextVar("tenant_plane_request_id", default="")

# Fits ``DecisionLog.request_id`` and keeps control characters and spaces out of the log.
_VALID = re.compile(r"[A-Za-z0-9._:-]{1,64}")


def current_request_id() -> str:
    """The active request id, or ``""`` outside any scope."""
    return _request_id.get()


@contextmanager
def request_id_scope(value: str | None = None) -> Iterator[str]:
    """Set the request id for the enclosed block.

    ``value`` is used when it is 1-64 characters of letters, digits, ``.``, ``_``, ``:`` or ``-``.
    Otherwise a random id is generated.
    """
    request_id = value if value and _VALID.fullmatch(value) else uuid.uuid4().hex
    token = _request_id.set(request_id)
    try:
        yield request_id
    finally:
        _request_id.reset(token)
