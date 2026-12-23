from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from tenant_plane.authz.services.groups import sync_tenant_groups
from tenant_plane.tenancy.context import context
from tenant_plane.tenancy.models import get_tenant_model


class Command(BaseCommand):
    help = "Reconcile materialized memberships for rule-based groups."

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            "--tenant",
            dest="tenant_slug",
            default=None,
            help="Limit reconciliation to a single tenant slug.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report pending changes without mutating group memberships.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        tenant_slug: str | None = options.get("tenant_slug")
        dry_run: bool = bool(options.get("dry_run"))
        tenant_model = get_tenant_model()

        qs = tenant_model._base_manager.all().order_by("pk")
        if tenant_slug is not None:
            qs = qs.filter(slug=tenant_slug)
            if not qs.exists():
                raise CommandError(f"Tenant with slug {tenant_slug!r} not found.")

        total_added = 0
        total_removed = 0
        total_skipped = 0
        groups_synced = 0

        # Group is protected by FORCE RLS: process each tenant inside its own context and
        # transaction so RLS permits reading/updating groups and failures remain isolated.
        for tenant in qs.iterator():
            with transaction.atomic(), context(tenant):
                results = sync_tenant_groups(tenant, dry_run=dry_run)
                for res in results:
                    groups_synced += 1
                    total_added += len(res.added)
                    total_removed += len(res.removed)
                    total_skipped += len(res.sod_skipped)

        prefix = "[dry-run] " if dry_run else ""
        self.stdout.write(
            self.style.SUCCESS(
                f"{prefix}Synced {groups_synced} rule-based group(s): "
                f"+{total_added} added, -{total_removed} removed, {total_skipped} SoD-skipped."
            )
        )
