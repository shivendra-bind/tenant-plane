from types import SimpleNamespace

from django.contrib.auth import get_user_model
from django.core.checks import CheckMessage
from django.db import models
from django.test import override_settings

from tenant_plane.tenancy.checks import tenant_scoped_model_checks
from tenant_plane.tenancy.models import get_tenant_model


def _check_model(model: type[models.Model]) -> list[CheckMessage]:
    app_config = SimpleNamespace(get_models=lambda: [model])
    return tenant_scoped_model_checks(app_configs=[app_config])


def test_tenant_relation_is_detected_by_related_model_not_field_name():
    tenant_model = get_tenant_model()

    class OwnerTenant(models.Model):
        owner_tenant = models.ForeignKey(tenant_model, on_delete=models.CASCADE)

        class Meta:
            app_label = "test_checks"
            managed = False

    errors = _check_model(OwnerTenant)

    assert [error.id for error in errors] == ["tenant_plane.E001"]


def test_one_to_one_tenant_relation_is_detected():
    tenant_model = get_tenant_model()

    class TenantLink(models.Model):
        tenant = models.OneToOneField(tenant_model, on_delete=models.CASCADE)

        class Meta:
            app_label = "test_checks"
            managed = False

    errors = _check_model(TenantLink)

    assert [error.id for error in errors] == ["tenant_plane.E001"]


def test_field_named_tenant_pointing_elsewhere_is_not_a_tenant_relation():
    class UserLink(models.Model):
        tenant = models.ForeignKey(get_user_model(), on_delete=models.CASCADE)

        class Meta:
            app_label = "test_checks"
            managed = False

    assert _check_model(UserLink) == []


@override_settings(TENANT_PLANE={"EXEMPT_TENANT_MODELS": ("test_checks.NullableTenant",)})
def test_nullable_tenant_model_can_be_exempted():
    tenant_model = get_tenant_model()

    class NullableTenant(models.Model):
        owner_tenant = models.ForeignKey(
            tenant_model,
            null=True,
            on_delete=models.SET_NULL,
        )

        class Meta:
            app_label = "test_checks"
            managed = False

    assert _check_model(NullableTenant) == []


def test_tenant_scoped_models_pass_the_check():
    from tests.project.models import TenantRecord

    assert _check_model(TenantRecord) == []


@override_settings(TENANT_PLANE={"EXEMPT_TENANT_MODELS": ("test_checks.Exempt",)})
def test_exemption_applies_only_to_the_listed_model():
    tenant_model = get_tenant_model()

    class Exempt(models.Model):
        owner = models.ForeignKey(tenant_model, on_delete=models.CASCADE, related_name="+")

        class Meta:
            app_label = "test_checks"
            managed = False

    class NotExempt(models.Model):
        owner = models.ForeignKey(tenant_model, on_delete=models.CASCADE, related_name="+")

        class Meta:
            app_label = "test_checks"
            managed = False

    assert _check_model(Exempt) == []
    assert [error.id for error in _check_model(NotExempt)] == ["tenant_plane.E001"]


def test_tenant_model_itself_is_not_flagged():
    assert _check_model(get_tenant_model()) == []


def test_check_scans_every_installed_model_when_no_app_configs_are_given():
    assert [
        error for error in tenant_scoped_model_checks() if error.id == "tenant_plane.E001"
    ] == []
