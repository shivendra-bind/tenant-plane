from django.apps import AppConfig


class TenancyConfig(AppConfig):
    # The explicit label is part of the migration and table-name contract
    # (tables are named `tenant_plane_tenancy_<model>`). It must never change after release.
    name = "tenant_plane.tenancy"
    label = "tenant_plane_tenancy"
    verbose_name = "Tenant Plane: Tenancy"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        # Importing checks registers the tenancy model checks.
        from tenant_plane.tenancy import checks  # noqa: F401
