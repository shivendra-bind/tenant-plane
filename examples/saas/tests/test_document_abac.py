"""End-to-end ABAC, field-level, environment, and service-layer tests for SaaS Documents."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import Client
from workspaces.models import Document, DocumentStatus
from workspaces.services import create_document, list_documents, update_document

from tenant_plane.api import (
    AuthorizationError,
    Role,
    RoleAssignment,
    ScopeType,
    check,
    context,
    create_unit,
    current_context,
    scope_queryset,
)

ACME_HOST = "acme.saas.example.test"


def _client_for(user: Any, membership: Any) -> Client:
    client = Client()
    client.force_login(user)
    session = client.session
    session["tenant_plane_membership_id"] = membership.pk
    session.save()
    return client


@pytest.fixture
def doc_world(db: object) -> dict[str, Any]:
    call_command("sync_permissions")
    user_model = get_user_model()
    tenant_model = apps.get_model("tenant_plane_tenancy", "Tenant")
    membership_model = apps.get_model("tenant_plane_org", "Membership")

    acme = tenant_model.objects.create(slug="acme", name="Acme Inc", status="active")
    root = create_unit(tenant=acme, kind="account", name="Acme")
    brand_a = create_unit(tenant=acme, parent=root, kind="brand", name="Brand A")
    brand_b = create_unit(tenant=acme, parent=root, kind="brand", name="Brand B")

    u_admin = user_model.objects.create(username="doc_admin")
    u_editor = user_model.objects.create(username="doc_editor")
    u_author = user_model.objects.create(username="doc_author")
    u_viewer = user_model.objects.create(username="doc_viewer")

    with context(acme):
        m_admin = membership_model.objects.create(
            user=u_admin, tenant=acme, unit=brand_a, kind="employee", status="active"
        )
        m_editor = membership_model.objects.create(
            user=u_editor, tenant=acme, unit=brand_a, kind="employee", status="active"
        )
        m_author = membership_model.objects.create(
            user=u_author, tenant=acme, unit=brand_a, kind="employee", status="active"
        )
        m_viewer = membership_model.objects.create(
            user=u_viewer, tenant=acme, unit=brand_a, kind="employee", status="active"
        )

        for mem, role_name in (
            (m_admin, "workspaces.doc_admin"),
            (m_editor, "workspaces.doc_editor"),
            (m_author, "workspaces.doc_author"),
            (m_viewer, "workspaces.doc_viewer"),
        ):
            RoleAssignment.objects.create(
                membership=mem,
                role=Role.objects.get(tenant=None, name=role_name),
                scope_type=ScopeType.UNIT,
                unit=brand_a,
                include_descendants=True,
            )

        own_draft = Document.objects.create(
            unit=brand_a,
            title="Author Draft",
            content="WIP",
            status=DocumentStatus.DRAFT,
            is_locked=False,
            creator=m_author,
        )
        other_draft = Document.objects.create(
            unit=brand_a,
            title="Editor Draft",
            content="Secret",
            status=DocumentStatus.DRAFT,
            is_locked=False,
            creator=m_editor,
        )
        published = Document.objects.create(
            unit=brand_a,
            title="Published Doc",
            content="Public",
            status=DocumentStatus.PUBLISHED,
            is_locked=False,
            creator=m_editor,
        )
        locked_pub = Document.objects.create(
            unit=brand_a,
            title="Locked Doc",
            content="Final",
            status=DocumentStatus.PUBLISHED,
            is_locked=True,
            creator=m_admin,
        )
        other_brand_doc = Document.objects.create(
            unit=brand_b,
            title="Brand B Doc",
            content="Outside",
            status=DocumentStatus.PUBLISHED,
            is_locked=False,
            creator=m_admin,
        )

    return {
        "acme": acme,
        "brand_a": brand_a,
        "brand_b": brand_b,
        "u_admin": u_admin,
        "u_editor": u_editor,
        "u_author": u_author,
        "u_viewer": u_viewer,
        "m_admin": m_admin,
        "m_editor": m_editor,
        "m_author": m_author,
        "m_viewer": m_viewer,
        "own_draft": own_draft,
        "other_draft": other_draft,
        "published": published,
        "locked_pub": locked_pub,
        "other_brand_doc": other_brand_doc,
    }


def test_author_abac_read_sql_matches_check_and_strips_write_fields(
    doc_world: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Wednesday (weekday)
    monkeypatch.setattr(
        "django.utils.timezone.now", lambda: datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    )
    with context(doc_world["acme"], doc_world["m_author"]):
        ctx = current_context()
        sql_ids = set(list_documents(ctx).values_list("pk", flat=True))
        checked_ids = {
            d.pk
            for d in Document.objects.select_related("unit").all()
            if check(ctx, "workspaces.document.read", d).allowed
        }
        assert sql_ids == checked_ids
        assert sql_ids == {
            doc_world["own_draft"].pk,
            doc_world["published"].pk,
            doc_world["locked_pub"].pk,
        }
        assert doc_world["other_draft"].pk not in sql_ids
        assert doc_world["other_brand_doc"].pk not in sql_ids

        # Author creates a document trying to mass-assign status=published & is_locked=True -> stripped!
        created = create_document(
            ctx,
            unit=doc_world["brand_a"],
            data={
                "title": "New Draft",
                "content": "Hello",
                "status": DocumentStatus.PUBLISHED,
                "is_locked": True,
            },
        )
        assert created.title == "New Draft"
        assert created.status == DocumentStatus.DRAFT
        assert created.is_locked is False

        # Author cannot create in Brand B
        with pytest.raises(AuthorizationError):
            create_document(
                ctx,
                unit=doc_world["brand_b"],
                data={"title": "Sneaky", "content": "Nope"},
            )

        # Author can update own draft title/content, but status/is_locked are stripped
        updated = update_document(
            ctx,
            doc_world["own_draft"],
            {"title": "Edited Draft", "status": DocumentStatus.PUBLISHED, "is_locked": True},
        )
        assert updated.title == "Edited Draft"
        assert updated.status == DocumentStatus.DRAFT
        assert updated.is_locked is False

        # Author cannot update published doc or other's draft
        with pytest.raises(AuthorizationError):
            update_document(ctx, doc_world["published"], {"title": "Nope"})
        with pytest.raises(AuthorizationError):
            update_document(ctx, doc_world["other_draft"], {"title": "Nope"})


def test_editor_cannot_modify_locked_or_is_locked_and_weekend_blocks_writes(
    doc_world: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Wednesday (weekday)
    monkeypatch.setattr(
        "django.utils.timezone.now", lambda: datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    )
    with context(doc_world["acme"], doc_world["m_editor"]):
        ctx = current_context()
        # Editor can update unlocked published doc status, but cannot toggle is_locked
        updated = update_document(
            ctx,
            doc_world["published"],
            {"status": DocumentStatus.ARCHIVED, "is_locked": True},
        )
        assert updated.status == DocumentStatus.ARCHIVED
        assert updated.is_locked is False

        # Editor cannot update locked doc
        with pytest.raises(AuthorizationError):
            update_document(ctx, doc_world["locked_pub"], {"title": "Blocked"})

    # Saturday (weekend) -> editor writes blocked, reads still work!
    monkeypatch.setattr(
        "django.utils.timezone.now", lambda: datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
    )
    with context(doc_world["acme"], doc_world["m_editor"]):
        ctx = current_context()
        assert list_documents(ctx).count() == 4
        assert (
            scope_queryset(ctx, "workspaces.document.update", Document.objects.all()).count() == 0
        )
        with pytest.raises(AuthorizationError):
            update_document(ctx, doc_world["other_draft"], {"title": "Weekend Edit"})


def test_viewer_read_redacts_created_at_and_hides_drafts(doc_world: dict[str, Any]) -> None:
    client = _client_for(doc_world["u_viewer"], doc_world["m_viewer"])
    resp = client.get("/workspaces/documents/", HTTP_HOST=ACME_HOST)
    assert resp.status_code == 200
    docs = resp.json()["documents"]
    assert {d["id"] for d in docs} == {doc_world["published"].pk, doc_world["locked_pub"].pk}
    for doc_payload in docs:
        assert "created_at" not in doc_payload
        assert "title" in doc_payload

    # Draft detail is 403 for viewer
    assert (
        client.get(
            f"/workspaces/documents/{doc_world['own_draft'].pk}/", HTTP_HOST=ACME_HOST
        ).status_code
        == 403
    )

    # Admin sees created_at and can PATCH is_locked
    admin_client = _client_for(doc_world["u_admin"], doc_world["m_admin"])
    admin_detail = admin_client.get(
        f"/workspaces/documents/{doc_world['published'].pk}/", HTTP_HOST=ACME_HOST
    )
    assert admin_detail.status_code == 200
    assert "created_at" in admin_detail.json()

    patch_resp = admin_client.patch(
        f"/workspaces/documents/{doc_world['published'].pk}/",
        data=json.dumps({"is_locked": True}),
        content_type="application/json",
        HTTP_HOST=ACME_HOST,
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["is_locked"] is True


def test_document_write_payload_cannot_break_out_of_the_tenant(doc_world: dict[str, Any]) -> None:
    tenant_model = apps.get_model("tenant_plane_tenancy", "Tenant")
    membership_model = apps.get_model("tenant_plane_org", "Membership")
    globex = tenant_model.objects.create(slug="globex", name="Globex", status="active")
    globex_root = create_unit(tenant=globex, kind="account", name="Globex")
    with context(globex):
        foreign = membership_model.objects.create(
            user=get_user_model().objects.create(username="globex_user"),
            tenant=globex,
            unit=globex_root,
            kind="employee",
            status="active",
        )
    client = _client_for(doc_world["u_admin"], doc_world["m_admin"])
    doc = doc_world["published"]

    def send(method: str, path: str, data: dict[str, Any]) -> int:
        response = getattr(client, method)(
            path, json.dumps(data), content_type="application/json", HTTP_HOST=ACME_HOST
        )
        return int(response.status_code)

    detail = f"/workspaces/documents/{doc.pk}/"
    assert send("patch", detail, {"creator_id": foreign.pk}) == 403
    create = {"unit_id": doc_world["brand_a"].pk, "title": "x", "creator_id": foreign.pk}
    assert send("post", "/workspaces/documents/", create) == 403
    assert send("patch", detail, {"is_locked": "maybe"}) == 400
    assert send("patch", detail, {"foo": 1, "save": "x", "title": "Renamed"}) == 200

    with context(doc_world["acme"]):
        doc.refresh_from_db()
    assert (doc.title, doc.creator_id) == ("Renamed", doc_world["m_editor"].pk)
