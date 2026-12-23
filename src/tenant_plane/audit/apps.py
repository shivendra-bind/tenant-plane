import atexit
from typing import Any

from django.apps import AppConfig
from django.core.signals import request_finished


def _flush_on_request_finished(**kwargs: Any) -> None:
    from tenant_plane.audit.writers import flush_audit_buffers

    flush_audit_buffers()


class AuditConfig(AppConfig):
    # The explicit label is part of the migration and table-name contract
    # (tables are named `tenant_plane_audit_<model>`). It must never change after release.
    name = "tenant_plane.audit"
    label = "tenant_plane_audit"
    verbose_name = "Tenant Plane: Audit"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        from tenant_plane.audit.handlers import connect_audit_signals
        from tenant_plane.audit.writers import flush_audit_buffers_safe

        connect_audit_signals()
        request_finished.connect(
            _flush_on_request_finished,
            dispatch_uid="tenant_plane.audit.flush_on_request_finished",
        )
        atexit.register(flush_audit_buffers_safe)
