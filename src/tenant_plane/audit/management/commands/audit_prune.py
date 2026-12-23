from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandError

from tenant_plane import conf
from tenant_plane.audit.partitions import (
    prune_change_log,
    prune_decision_log_default_partition,
    prune_decision_log_partitions,
)


class Command(BaseCommand):
    help = "Prune DecisionLog partitions, DEFAULT overflow rows, and ChangeLog rows past retention."

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            "--retention-days",
            type=int,
            default=None,
            help="DecisionLog retention window in days (defaults to TENANT_PLANE['AUDIT_RETENTION_DAYS']).",
        )
        parser.add_argument(
            "--changelog-retention-days",
            type=int,
            default=None,
            help=(
                "ChangeLog retention window in days "
                "(defaults to TENANT_PLANE['AUDIT_CHANGELOG_RETENTION_DAYS'])."
            ),
        )
        parser.add_argument(
            "--skip-default",
            action="store_true",
            help="Do not prune rows from the DecisionLog DEFAULT partition.",
        )
        parser.add_argument(
            "--skip-changelog",
            action="store_true",
            help="Do not prune rows from ChangeLog.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="List what would be pruned without modifying data.",
        )
        parser.add_argument(
            "--database",
            default="default",
            help="Database alias to prune.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        retention_days = options["retention_days"]
        if retention_days is None:
            retention_days = int(conf.get("AUDIT_RETENTION_DAYS"))
        if retention_days < 0:
            raise CommandError("--retention-days must be non-negative.")

        changelog_retention_days = options["changelog_retention_days"]
        if changelog_retention_days is None:
            changelog_retention_days = int(conf.get("AUDIT_CHANGELOG_RETENTION_DAYS"))
        if changelog_retention_days < 0:
            raise CommandError("--changelog-retention-days must be non-negative.")

        dry_run = bool(options["dry_run"])
        using = options["database"]
        dropped = prune_decision_log_partitions(
            retention_days=retention_days,
            dry_run=dry_run,
            using=using,
        )
        if not dropped:
            self.stdout.write("No partitions eligible for pruning.")
        else:
            verb = "Would drop" if dry_run else "Dropped"
            self.stdout.write(f"{verb} {len(dropped)} partition(s): {', '.join(dropped)}")

        row_verb = "Would delete" if dry_run else "Deleted"
        if not options["skip_default"]:
            default_count = prune_decision_log_default_partition(
                retention_days=retention_days,
                dry_run=dry_run,
                using=using,
            )
            self.stdout.write(
                f"{row_verb} {default_count} row(s) from DecisionLog DEFAULT partition."
            )

        if not options["skip_changelog"]:
            changelog_count = prune_change_log(
                retention_days=changelog_retention_days,
                dry_run=dry_run,
                using=using,
            )
            self.stdout.write(f"{row_verb} {changelog_count} row(s) from ChangeLog.")
