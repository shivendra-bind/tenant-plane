from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandError

from tenant_plane.audit.partitions import ensure_future_partitions


class Command(BaseCommand):
    help = "Create daily DecisionLog partitions for today and the next N days (run daily)."

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument("--days-ahead", type=int, default=7)
        parser.add_argument("--database", default="default")

    def handle(self, *args: Any, **options: Any) -> None:
        if options["days_ahead"] < 0:
            raise CommandError("--days-ahead must be non-negative.")
        names = ensure_future_partitions(
            days_ahead=options["days_ahead"], using=options["database"]
        )
        self.stdout.write(f"Ensured {len(names)} partition(s): {', '.join(names)}")
