from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand

from tenant_plane.delegation.tasks import expire_invitations


class Command(BaseCommand):
    help = "Mark overdue pending or awaiting-home-approval invitations as expired."

    def handle(self, *args: Any, **options: Any) -> None:
        total = expire_invitations()
        self.stdout.write(self.style.SUCCESS(f"Expired {total} invitation(s)."))
