"""Importable membership resolvers used through `TENANT_PLANE["MEMBERSHIP_RESOLVER"]`."""

from __future__ import annotations

from typing import Any

# Not callable on purpose: configuring it must fail loudly.
NOT_CALLABLE = 42


def custom_key(request: Any) -> Any:
    return request.session.get("custom_membership")
