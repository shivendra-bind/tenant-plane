"""Views for the SaaS example demonstrating check() and scope_queryset()."""

from __future__ import annotations

import json

from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseForbidden,
    JsonResponse,
)
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_GET, require_POST

from tenant_plane.api import ResourceRef, check, current_context, scope_queryset
from workspaces.models import Invoice, Project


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
