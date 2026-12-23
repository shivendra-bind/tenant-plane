"""Public API, swappable Membership, app/table contract, and project-wide model checks."""

from __future__ import annotations

from typing import Any

import pytest
from django.apps import apps
from django.core.checks import run_checks
from django.core.management import call_command

from tenant_plane.api import TenantScopedModel


def _model(name: str) -> Any:
    return apps.get_model("tenant_plane_org", name)


def test_public_api_exports_the_org_surface():
    from tenant_plane import api
    from tenant_plane.org.services.units import move_unit

    assert api.move_unit is move_unit
    for name in ("AbstractMembership", "UnitScopedModel", "get_membership_model"):
        assert hasattr(api, name), name


def test_membership_is_swappable_through_its_own_setting():
    membership = _model("Membership")

    assert membership._meta.swappable == "TENANT_PLANE_MEMBERSHIP_MODEL"


def test_get_membership_model_returns_the_configured_model():
    from tenant_plane.api import get_membership_model

    assert get_membership_model() is _model("Membership")


def test_abstract_bases_are_abstract_and_tenant_scoped():
    from tenant_plane.api import AbstractMembership, UnitScopedModel

    for base in (AbstractMembership, UnitScopedModel):
        assert base._meta.abstract
        assert issubclass(base, TenantScopedModel)
    assert any(field.name == "unit" for field in UnitScopedModel._meta.get_fields())
    assert issubclass(_model("Membership"), AbstractMembership)


def test_org_models_are_tenant_scoped():
    for name in ("OrgUnit", "Membership"):
        assert issubclass(_model(name), TenantScopedModel), name


def test_table_names_are_part_of_the_contract():
    assert _model("OrgUnit")._meta.db_table == "tenant_plane_org_orgunit"
    assert _model("Membership")._meta.db_table == "tenant_plane_org_membership"


def test_membership_declares_the_architecture_fields():
    fields = {field.name for field in _model("Membership")._meta.get_fields()}

    assert {
        "user",
        "tenant",
        "unit",
        "kind",
        "status",
        "valid",
        "external_ref",
        "sponsor",
        "created_by",
    } <= fields


def test_orgunit_declares_the_architecture_fields():
    fields = {field.name for field in _model("OrgUnit")._meta.get_fields()}

    assert {"tenant", "parent", "kind", "name", "path", "status", "attrs", "valid"} <= fields


def test_system_check_finds_no_unscoped_tenant_models():
    errors = [message for message in run_checks() if message.id == "tenant_plane.E001"]

    assert errors == []


@pytest.mark.django_db
def test_no_model_changes_are_missing_a_migration():
    # Exits with status 1 (SystemExit) if any app has pending model changes.
    call_command("makemigrations", check=True, dry_run=True, verbosity=0)
