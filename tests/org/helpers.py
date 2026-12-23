"""Small builders shared by the org tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from django.test import RequestFactory
from django.utils import timezone

SESSION_KEY = "tenant_plane_membership_id"

# An unbounded validity range: the default for a membership with no explicit window.
ALWAYS = DateTimeTZRange(None, None)

_BASE = datetime(2030, 1, 1, tzinfo=UTC)
_NO_USER: Any = object()


def span(start_days: float | None, end_days: float | None) -> DateTimeTZRange:
    """A half-open `[start, end)` range relative to the current time.

    Use for "is this membership valid right now" tests. Offsets are whole days, so the small
    difference between two `now()` calls never matters. Do not use it to build ranges that must
    touch exactly: use `fixed` for that.
    """
    now = timezone.now()
    return DateTimeTZRange(
        None if start_days is None else now + timedelta(days=start_days),
        None if end_days is None else now + timedelta(days=end_days),
    )


def fixed(start_days: float | None, end_days: float | None) -> DateTimeTZRange:
    """A half-open `[start, end)` range relative to a constant instant.

    Two calls agree on where day N is, so `fixed(0, 30)` and `fixed(30, 60)` touch exactly.
    """
    return DateTimeTZRange(
        None if start_days is None else _BASE + timedelta(days=start_days),
        None if end_days is None else _BASE + timedelta(days=end_days),
    )


def build_request(
    user: Any = _NO_USER,
    session: dict[str, Any] | None = None,
    **meta: Any,
) -> Any:
    """A request with optional `user` (omitted entirely by default), a dict session, and META."""
    request: Any = RequestFactory().get("/", **meta)
    if user is not _NO_USER:
        request.user = user
    request.session = dict(session or {})
    return request
