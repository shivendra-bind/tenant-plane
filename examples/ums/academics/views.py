"""Views for the UMS academics app demonstrating check() and scope_queryset()."""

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

from academics.models import CourseOffering, Enrollment
from tenant_plane.api import check, current_context, scope_queryset


@require_GET
def offering_list(request: HttpRequest) -> HttpResponse:
    qs = scope_queryset(
        current_context(),
        "academics.offering.read",
        CourseOffering.objects.select_related("unit").order_by("code"),
    )
    return JsonResponse(
        {
            "offerings": [
                {
                    "id": offering.pk,
                    "code": offering.code,
                    "title": offering.title,
                    "term": offering.term,
                    "unit_id": offering.unit_id,
                }
                for offering in qs
            ]
        }
    )


@require_GET
def offering_detail(request: HttpRequest, offering_id: int) -> HttpResponse:
    offering = get_object_or_404(CourseOffering.objects.select_related("unit"), pk=offering_id)
    decision = check(current_context(), "academics.offering.read", offering)
    if not decision.allowed:
        return HttpResponseForbidden()
    return JsonResponse(
        {
            "id": offering.pk,
            "code": offering.code,
            "title": offering.title,
            "term": offering.term,
            "unit_id": offering.unit_id,
        }
    )


@require_GET
def offering_roster(request: HttpRequest, offering_id: int) -> HttpResponse:
    offering = get_object_or_404(CourseOffering.objects.select_related("unit"), pk=offering_id)
    decision = check(current_context(), "academics.roster.read", offering)
    if not decision.allowed:
        return HttpResponseForbidden()
    enrollments = Enrollment.objects.filter(offering=offering).order_by("pk")
    return JsonResponse(
        {
            "offering_id": offering.pk,
            "roster": [
                {
                    "id": e.pk,
                    "student_membership_id": e.student_id,
                    "grade": e.grade,
                }
                for e in enrollments
            ],
        }
    )


@require_POST
def grade_update(request: HttpRequest, offering_id: int, enrollment_id: int) -> HttpResponse:
    offering = get_object_or_404(CourseOffering.objects.select_related("unit"), pk=offering_id)
    # Authorize on the offering (the instructor's scope); the enrollment is looked up within it.
    decision = check(current_context(), "academics.grade.write", offering)
    if not decision.allowed:
        return HttpResponseForbidden()

    enrollment = get_object_or_404(Enrollment, pk=enrollment_id, offering=offering)
    try:
        payload = json.loads(request.body.decode("utf-8")) if request.body else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        return HttpResponseBadRequest("Invalid JSON payload")

    grade = payload.get("grade")
    if not isinstance(grade, str) or len(grade) > 16:
        return HttpResponseBadRequest("Invalid grade")

    enrollment.grade = grade
    enrollment.save(update_fields=["grade"])
    return JsonResponse({"id": enrollment.pk, "grade": enrollment.grade})


@require_GET
def enrollment_list(request: HttpRequest) -> HttpResponse:
    ctx = current_context()
    qs = scope_queryset(
        ctx,
        "academics.enrollment.read",
        Enrollment.objects.select_related("offering", "unit").order_by("pk"),
    )
    # scope_queryset does not evaluate Python predicates, so mirror the "own record only"
    # predicate (_is_own_enrollment) in SQL; otherwise a unit-scoped grant would list everyone.
    if ctx is not None and ctx.membership is not None:
        qs = qs.filter(student=ctx.membership)
    else:
        qs = qs.none()
    return JsonResponse(
        {
            "enrollments": [
                {
                    "id": e.pk,
                    "offering_id": e.offering_id,
                    "offering_code": e.offering.code,
                    "student_membership_id": e.student_id,
                    "grade": e.grade,
                }
                for e in qs
            ]
        }
    )


@require_GET
def enrollment_detail(request: HttpRequest, enrollment_id: int) -> HttpResponse:
    enrollment = get_object_or_404(
        Enrollment.objects.select_related("offering", "unit"), pk=enrollment_id
    )
    decision = check(current_context(), "academics.enrollment.read", enrollment)
    if not decision.allowed:
        return HttpResponseForbidden()
    return JsonResponse(
        {
            "id": enrollment.pk,
            "offering_id": enrollment.offering_id,
            "offering_code": enrollment.offering.code,
            "student_membership_id": enrollment.student_id,
            "grade": enrollment.grade,
        }
    )
