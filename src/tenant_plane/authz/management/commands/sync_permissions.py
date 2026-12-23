from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand

from tenant_plane.authz.registry import sync_permissions


class Command(BaseCommand):
    help = "Sync registered permissions and system role templates to the database."

    def handle(self, *args: Any, **options: Any) -> None:
        perms, roles = sync_permissions()
        self.stdout.write(
            self.style.SUCCESS(f"Synced {perms} permission(s) and {roles} system role template(s).")
        )
