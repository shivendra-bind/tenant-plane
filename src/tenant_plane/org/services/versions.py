from __future__ import annotations

from typing import Any

from django.db import transaction
from django.db.models import F


def get_grants_version(tenant: Any) -> int:
    tenant_model = type(tenant)
    version = (
        tenant_model._base_manager.filter(pk=tenant.pk)
        .values_list("grants_version", flat=True)
        .first()
    )
    return int(version or 0)


@transaction.atomic
def bump_grants_version(tenant: Any) -> int:
    tenant_model = type(tenant)
    tenant_model._base_manager.filter(pk=tenant.pk).update(grants_version=F("grants_version") + 1)
    next_version = int(
        tenant_model._base_manager.filter(pk=tenant.pk)
        .values_list("grants_version", flat=True)
        .get()
    )
    tenant.grants_version = next_version
    return next_version
