"""Scenario tests for the multi-brand SaaS example consumer.

Same tenancy, org, and authz as the UMS example with different kinds and permissions: brands and
teams instead of faculties, an account-level resource (invoices) next to unit-scoped projects,
and a predicate that guards writes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import Client
from workspaces.models import Invoice, Project

from tenant_plane.api import (
    Role,
    RoleAssignment,
    ScopeType,
    check,
    context,
    create_unit,
    current_context,
    registry,
)

ACME_HOST = "acme.saas.example.test"


@dataclass
class SaasWorld:
    acme: Any
    globex: Any
    brand_a: Any
    brand_b: Any
    site_a: Project
    app_a: Project
    old_a: Project
    site_b: Project
    globex_project: Project
    manager: Any
    manager_membership: Any
    contractor: Any
    contractor_membership: Any
    billing: Any
    billing_membership: Any


def _client_for(user: Any, membership: Any) -> Client:
    client = Client()
    client.force_login(user)
    session = client.session
    session["tenant_plane_membership_id"] = membership.pk
    session.save()
    return client


def _get(client: Client, path: str) -> Any:
    return client.get(path, HTTP_HOST=ACME_HOST)


def _rename(client: Client, project: Project, name: str) -> Any:
    return client.post(
        f"/workspaces/projects/{project.pk}/rename/",
        data=json.dumps({"name": name}),
        content_type="application/json",
        HTTP_HOST=ACME_HOST,
    )


@pytest.fixture
def world(db: object) -> SaasWorld:
    call_command("sync_permissions")
    user_model = get_user_model()
    tenant_model = apps.get_model("tenant_plane_tenancy", "Tenant")
    membership_model = apps.get_model("tenant_plane_org", "Membership")

    acme = tenant_model.objects.create(slug="acme", name="Acme Inc", status="active")
    globex = tenant_model.objects.create(slug="globex", name="Globex", status="active")

    # Acme -> Brand A -> Team Web, and Acme -> Brand B
    root = create_unit(tenant=acme, kind="account", name="Acme")
    brand_a = create_unit(tenant=acme, parent=root, kind="brand", name="Brand A")
    team_web = create_unit(tenant=acme, parent=brand_a, kind="team", name="Web")
    brand_b = create_unit(tenant=acme, parent=root, kind="brand", name="Brand B")
    globex_root = create_unit(tenant=globex, kind="account", name="Globex")

    manager = user_model.objects.create(username="manager_a")
    contractor = user_model.objects.create(username="contractor")
    billing = user_model.objects.create(username="billing")

    with context(acme):
        site_a = Project.objects.create(unit=team_web, name="Site")
        app_a = Project.objects.create(unit=brand_a, name="App")
        old_a = Project.objects.create(unit=brand_a, name="Legacy", archived=True)
        site_b = Project.objects.create(unit=brand_b, name="Other brand site")
        Invoice.objects.create(number="INV-1", amount_cents=1200)

        manager_membership = membership_model.objects.create(
            user=manager, tenant=acme, unit=brand_a, kind="employee", status="active"
        )
        contractor_membership = membership_model.objects.create(
            user=contractor, tenant=acme, unit=brand_a, kind="guest", status="active"
        )
        billing_membership = membership_model.objects.create(
            user=billing, tenant=acme, unit=root, kind="employee", status="active"
        )
        RoleAssignment.objects.create(
            membership=manager_membership,
            role=Role.objects.get(tenant=None, name="workspaces.brand_manager"),
            scope_type=ScopeType.UNIT,
            unit=brand_a,
            include_descendants=True,
        )
        RoleAssignment.objects.create(
            membership=contractor_membership,
            role=Role.objects.get(tenant=None, name="workspaces.contractor"),
            scope_type=ScopeType.RESOURCE,
            resource_type="project",
            resource_id=str(app_a.pk),
        )
        RoleAssignment.objects.create(
            membership=billing_membership,
            role=Role.objects.get(tenant=None, name="workspaces.billing_admin"),
            scope_type=ScopeType.TENANT,
        )

    with context(globex):
        globex_project = Project.objects.create(unit=globex_root, name="Globex secret")

    return SaasWorld(
        acme=acme,
        globex=globex,
        brand_a=brand_a,
        brand_b=brand_b,
        site_a=site_a,
        app_a=app_a,
        old_a=old_a,
        site_b=site_b,
        globex_project=globex_project,
        manager=manager,
        manager_membership=manager_membership,
        contractor=contractor,
        contractor_membership=contractor_membership,
        billing=billing,
        billing_membership=billing_membership,
    )


def test_workspace_permissions_and_templates_registered() -> None:
    for code in ("workspaces.project.read", "workspaces.project.write", "workspaces.invoice.read"):
        assert registry.has_permission(code)
    templates = registry.get_role_templates()
    assert templates["workspaces.contractor"].max_delegable == ()
    assert templates["workspaces.billing_admin"].tenant_wide is True


def test_brand_manager_sees_own_brand_subtree_only(world: SaasWorld) -> None:
    client = _client_for(world.manager, world.manager_membership)

    names = {p["name"] for p in _get(client, "/workspaces/projects/").json()["projects"]}
    assert names == {"Site", "App", "Legacy"}

    assert _get(client, f"/workspaces/projects/{world.site_a.pk}/").status_code == 200
    assert _get(client, f"/workspaces/projects/{world.site_b.pk}/").status_code == 403
    assert _rename(client, world.site_b, "x").status_code == 403
    # another account's row does not exist as far as this tenant can tell
    assert _get(client, f"/workspaces/projects/{world.globex_project.pk}/").status_code == 404


def test_write_predicate_blocks_archived_projects_even_for_the_manager(world: SaasWorld) -> None:
    client = _client_for(world.manager, world.manager_membership)

    assert _rename(client, world.old_a, "Revived").status_code == 403
    assert _rename(client, world.app_a, "App v2").status_code == 200
    world.app_a.refresh_from_db()
    assert world.app_a.name == "App v2"


def test_contractor_is_limited_to_one_project(world: SaasWorld) -> None:
    client = _client_for(world.contractor, world.contractor_membership)

    names = {p["name"] for p in _get(client, "/workspaces/projects/").json()["projects"]}
    assert names == {"App"}
    assert _get(client, f"/workspaces/projects/{world.site_a.pk}/").status_code == 403
    assert _rename(client, world.site_a, "x").status_code == 403
    assert _rename(client, world.app_a, "Contracted").status_code == 200


def test_invoices_need_a_tenant_wide_grant(world: SaasWorld) -> None:
    billing = _client_for(world.billing, world.billing_membership)
    assert _get(billing, "/workspaces/invoices/").json()["invoices"] == [
        {"number": "INV-1", "amount_cents": 1200}
    ]
    # No unit-scoped or resource-scoped role reaches an account-level resource.
    for user, membership in (
        (world.manager, world.manager_membership),
        (world.contractor, world.contractor_membership),
    ):
        assert _get(_client_for(user, membership), "/workspaces/invoices/").status_code == 403
    # ... and billing admins see no projects
    assert _get(billing, "/workspaces/projects/").json()["projects"] == []


def test_check_matches_scope_queryset_for_the_manager(world: SaasWorld) -> None:
    from tenant_plane.api import scope_queryset

    with context(world.acme, world.manager_membership):
        ctx = current_context()
        listed = {
            p.pk for p in scope_queryset(ctx, "workspaces.project.read", Project.objects.all())
        }
        allowed = {
            p.pk for p in Project.objects.all() if check(ctx, "workspaces.project.read", p).allowed
        }
    assert listed == allowed


def test_allauth_login_auto_selects_single_membership(world: SaasWorld, settings: Any) -> None:
    settings.DEBUG = True
    world.manager.set_password("secret-pass")
    world.manager.save(update_fields=["password"])

    client = Client()
    assert _get(client, "/").status_code == 200
    response = client.post(
        "/accounts/login/",
        {"login": world.manager.username, "password": "secret-pass"},
        HTTP_HOST=ACME_HOST,
    )
    assert response.status_code == 302
    assert _get(client, "/").status_code == 200
    assert _get(client, "/memberships/").status_code == 200
    assert client.session["tenant_plane_membership_id"] == world.manager_membership.pk

    names = {p["name"] for p in _get(client, "/workspaces/projects/").json()["projects"]}
    assert names == {"Site", "App", "Legacy"}

    # The Acme session membership must not grant access on Globex.
    globex_resp = client.get("/workspaces/projects/", HTTP_HOST="globex.saas.example.test")
    assert globex_resp.status_code == 200
    assert globex_resp.json()["projects"] == []


def test_allauth_login_multi_membership_uses_chooser(world: SaasWorld, settings: Any) -> None:
    settings.DEBUG = True
    membership_model = apps.get_model("tenant_plane_org", "Membership")
    root = world.brand_a.parent
    with context(world.acme):
        billing_membership = membership_model.objects.create(
            user=world.manager, tenant=world.acme, unit=root, kind="billing", status="active"
        )
        RoleAssignment.objects.create(
            membership=billing_membership,
            role=Role.objects.get(tenant=None, name="workspaces.billing_admin"),
            scope_type=ScopeType.TENANT,
        )

    world.manager.set_password("secret-pass")
    world.manager.save(update_fields=["password"])

    client = Client()
    response = client.post(
        "/accounts/login/",
        {"login": world.manager.username, "password": "secret-pass"},
        HTTP_HOST=ACME_HOST,
    )
    assert response.status_code == 302
    assert "tenant_plane_membership_id" not in client.session
    assert _get(client, "/").status_code == 200
    assert _get(client, "/memberships/").status_code == 200
    assert _get(client, "/workspaces/invoices/").status_code == 403

    # Someone else's membership cannot be selected.
    bad_choice = client.post(
        "/memberships/",
        {"membership_id": world.contractor_membership.pk},
        HTTP_HOST=ACME_HOST,
    )
    assert bad_choice.status_code == 403
    assert "tenant_plane_membership_id" not in client.session

    # Selecting the billing membership grants invoice access.
    choice = client.post(
        "/memberships/",
        {"membership_id": billing_membership.pk},
        HTTP_HOST=ACME_HOST,
    )
    assert choice.status_code == 302
    assert client.session["tenant_plane_membership_id"] == billing_membership.pk
    assert _get(client, "/workspaces/invoices/").status_code == 200
