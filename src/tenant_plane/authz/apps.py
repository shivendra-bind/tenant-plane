from django.apps import AppConfig


class AuthzConfig(AppConfig):
    # The explicit label is part of the migration and table-name contract
    # (tables are named `tenant_plane_authz_<model>`). It must never change after release.
    name = "tenant_plane.authz"
    label = "tenant_plane_authz"
    verbose_name = "Tenant Plane: Authorization"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        from tenant_plane.authz.cache import connect_cache_invalidation_signals
        from tenant_plane.authz.services.groups import connect_rule_group_signals

        connect_cache_invalidation_signals()
        connect_rule_group_signals()
