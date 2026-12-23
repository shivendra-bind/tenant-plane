from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from tenant_plane.authz.models import RoleAssignment
from tenant_plane.org.services.versions import bump_grants_version
from tenant_plane.tenancy.context import context
from tenant_plane.tenancy.models import get_tenant_model


class Command(BaseCommand):
    help = "Mark expired role assignments as revoked and bump grants_version."

    def handle(self, *args: Any, **options: Any) -> None:
        now = timezone.now()
        total = 0
        tenant_model = get_tenant_model()
        # RoleAssignment is protected by FORCE RLS: each tenant must be processed inside its
        # own context and transaction, isolating failures and keeping row locks per-tenant.
        for tenant in tenant_model._base_manager.all().iterator():
            with transaction.atomic(), context(tenant):
                expired_ids = list(
                    RoleAssignment._base_manager.select_for_update()
                    .filter(
                        tenant_id=tenant.pk,
                        revoked_at__isnull=True,
                        valid__endswith__lte=now,
                    )
                    .values_list("pk", flat=True)
                )
                if not expired_ids:
                    continue
                # Record when the grant actually lapsed rather than when the job ran.
                total += RoleAssignment._base_manager.filter(pk__in=expired_ids).update(
                    revoked_at=F("valid__endswith")
                )
                bump_grants_version(tenant)

        self.stdout.write(self.style.SUCCESS(f"Expired {total} role assignment(s)."))
