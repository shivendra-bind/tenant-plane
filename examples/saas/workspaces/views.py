"""Views for the SaaS example demonstrating check() and scope_queryset()."""

from __future__ import annotations

import json

from django.core.exceptions import ValidationError
from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseForbidden,
    JsonResponse,
)
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from tenant_plane.api import (
    AuthorizationError,
    OrgUnit,
    ResourceRef,
    check,
    current_context,
    scope_queryset,
)
from workspaces import services as doc_services
from workspaces.models import Document, Invoice, Project


def _project_json(project: Project) -> dict[str, object]:
    return {
        "id": project.pk,
        "name": project.name,
        "unit_id": project.unit_id,
        "archived": project.archived,
    }


@require_GET
def project_list(request: HttpRequest) -> HttpResponse:
    qs = scope_queryset(
        current_context(),
        "workspaces.project.read",
        Project.objects.order_by("name"),
    )
    return JsonResponse({"projects": [_project_json(p) for p in qs]})


@require_GET
def project_detail(request: HttpRequest, project_id: int) -> HttpResponse:
    project = get_object_or_404(Project.objects.select_related("unit"), pk=project_id)
    if not check(current_context(), "workspaces.project.read", project).allowed:
        return HttpResponseForbidden()
    return JsonResponse(_project_json(project))


@require_POST
def project_rename(request: HttpRequest, project_id: int) -> HttpResponse:
    project = get_object_or_404(Project.objects.select_related("unit"), pk=project_id)
    if not check(current_context(), "workspaces.project.write", project).allowed:
        return HttpResponseForbidden()
    try:
        name = str(json.loads(request.body or b"{}")["name"])
    except (ValueError, KeyError):
        return HttpResponseBadRequest("name is required")
    project.name = name
    project.save(update_fields=["name"])
    return JsonResponse(_project_json(project))


@require_GET
def invoice_list(request: HttpRequest) -> HttpResponse:
    ctx = current_context()
    # Invoices have no unit, so the check is tenant-level: only tenant-wide grants pass.
    if not check(ctx, "workspaces.invoice.read", ResourceRef(type="invoice", id="*")).allowed:
        return HttpResponseForbidden()
    return JsonResponse(
        {
            "invoices": [
                {"number": i.number, "amount_cents": i.amount_cents}
                for i in Invoice.objects.order_by("number")
            ]
        }
    )


@require_http_methods(["GET", "POST"])
def document_list_or_create(request: HttpRequest) -> HttpResponse:
    ctx = current_context()
    if request.method == "GET":
        docs = doc_services.list_documents(ctx)
        return JsonResponse({"documents": [doc_services.serialize_document(ctx, d) for d in docs]})
    try:
        payload = json.loads(request.body or b"{}")
        unit_id = payload.pop("unit_id")
    except (ValueError, KeyError, AttributeError):
        return HttpResponseBadRequest("unit_id and JSON object payload are required")
    unit = get_object_or_404(OrgUnit, pk=unit_id)
    try:
        doc = doc_services.create_document(ctx, unit=unit, data=payload)
    except AuthorizationError:
        return HttpResponseForbidden()
    except ValidationError as exc:
        return JsonResponse({"errors": exc.message_dict}, status=400)
    return JsonResponse(doc_services.serialize_document(ctx, doc), status=201)


@require_http_methods(["GET", "PATCH", "DELETE"])
def document_detail_or_update(request: HttpRequest, document_id: int) -> HttpResponse:
    ctx = current_context()
    doc = get_object_or_404(Document.objects.select_related("unit"), pk=document_id)
    try:
        if request.method == "GET":
            doc_services.get_document(ctx, doc.pk)
            return JsonResponse(doc_services.serialize_document(ctx, doc))
        if request.method == "PATCH":
            try:
                payload = json.loads(request.body or b"{}")
            except ValueError:
                return HttpResponseBadRequest("Invalid JSON")
            updated = doc_services.update_document(ctx, doc, payload)
            return JsonResponse(doc_services.serialize_document(ctx, updated))
        doc_services.delete_document(ctx, doc)
        return HttpResponse(status=204)
    except AuthorizationError:
        return HttpResponseForbidden()
    except ValidationError as exc:
        return JsonResponse({"errors": exc.message_dict}, status=400)
