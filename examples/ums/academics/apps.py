from django.apps import AppConfig


class AcademicsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "academics"

    def ready(self) -> None:
        from academics.permissions import register_academics_permissions

        register_academics_permissions()
