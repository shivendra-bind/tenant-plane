"""Service layer for SaaS documents (WDS 4-layer Service Architecture on tenant-plane)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from django.db.models import QuerySet

from tenant_plane.api import (
    AuthorizationError,
    Context,
    OrgUnit,
    authorize,
    permissions_for,
    prepare_create,
    prepare_update,
)
from workspaces.models import Document, DocumentStatus


def serialize_document(ctx: Context | None, doc: Document) -> dict[str, Any]:
    """Serialize ``doc`` redacting any fields not permitted by ``workspaces.document.read``."""
    raw: dict[str, Any] = {
        "id": doc.pk,
        "title": doc.title,
        "content": doc.content,
        "status": doc.status,
        "is_locked": doc.is_locked,
        "creator_id": doc.creator_id,
        "unit_id": doc.unit_id,
        "created_at": doc.created_at.isoformat() if doc.created_at else None,
    }
    perms = permissions_for(ctx)
    allowed = perms.permitted_fields("workspaces.document.read", doc, all_fields=tuple(raw.keys()))
    if allowed is None:
        return raw
    return {k: v for k, v in raw.items() if k in allowed}


def list_documents(ctx: Context | None) -> QuerySet[Document]:
    perms = permissions_for(ctx)
    return perms.scope_queryset(
        "workspaces.document.read",
        Document.objects.select_related("unit").order_by("pk"),
    )


def get_document(ctx: Context | None, document_id: int) -> Document:
    doc = Document.objects.select_related("unit").get(pk=document_id)
    authorize(ctx, "workspaces.document.read", doc)
    return doc


def create_document(
    ctx: Context | None,
    *,
    unit: OrgUnit,
    data: Mapping[str, Any],
) -> Document:
    if ctx is None or ctx.membership is None:
        raise AuthorizationError("An active membership context is required")
    candidate = prepare_create(
        ctx,
        "workspaces.document.create",
        Document,
        data,
        defaults={
            "unit": unit,
            "creator": ctx.membership,
            "status": DocumentStatus.DRAFT,
            "is_locked": False,
        },
    )
    candidate.save()
    return candidate


def update_document(
    ctx: Context | None,
    doc: Document,
    data: Mapping[str, Any],
) -> Document:
    updates = prepare_update(ctx, "workspaces.document.update", doc, data)
    if updates:
        for key, val in updates.items():
            setattr(doc, key, val)
        doc.save(update_fields=list(updates.keys()))
    return doc


def delete_document(ctx: Context | None, doc: Document) -> None:
    authorize(ctx, "workspaces.document.delete", doc)
    doc.delete()
