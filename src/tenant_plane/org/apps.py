from typing import Any

from django.apps import AppConfig


def _on_membership_pre_save(
    sender: Any,
    instance: Any,
    update_fields: Any = None,
    **kwargs: Any,
) -> None:
    if instance.pk is None or getattr(instance._state, "adding", False):
        return
    if update_fields is not None and "status" not in update_fields:
        return
    prev_status = (
        type(instance)._base_manager.filter(pk=instance.pk).values_list("status", flat=True).first()
    )
    instance._tp_prev_status = prev_status


def _on_membership_post_save(
    sender: Any,
    instance: Any,
    created: bool,
    **kwargs: Any,
) -> None:
    old_status = instance.__dict__.pop("_tp_prev_status", None)
    if created or old_status is None or old_status == instance.status:
        return
    from tenant_plane.org.signals import membership_status_changed
    from tenant_plane.tenancy.context import current_context

    membership_status_changed.send(
        sender=type(instance),
        ctx=current_context(),
        membership=instance,
        old_status=old_status,
        new_status=instance.status,
    )


class OrgConfig(AppConfig):
    # The explicit label is part of the migration and table-name contract
    # (tables are named `tenant_plane_org_<model>`). It must never change after release.
    name = "tenant_plane.org"
    label = "tenant_plane_org"
    verbose_name = "Tenant Plane: Organization"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        from django.db.models.signals import post_save, pre_save

        from tenant_plane.org.models import get_membership_model

        membership_model = get_membership_model()
        pre_save.connect(
            _on_membership_pre_save,
            sender=membership_model,
            dispatch_uid="tenant_plane_org_membership_pre_save",
        )
        post_save.connect(
            _on_membership_post_save,
            sender=membership_model,
            dispatch_uid="tenant_plane_org_membership_post_save",
        )
