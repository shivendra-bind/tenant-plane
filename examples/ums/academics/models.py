from __future__ import annotations

from typing import ClassVar

from django.conf import settings
from django.db import models

from tenant_plane.api import UnitScopedModel


class CourseOffering(UnitScopedModel):
    """A course offering owned by an academic department."""

    resource_type = "course_offering"

    code = models.CharField(max_length=32)
    title = models.CharField(max_length=200)
    term = models.CharField(max_length=32)

    class Meta:
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["tenant", "code", "term"],
                name="academics_unique_offering_code_term_per_tenant",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.code} ({self.term})"


class Enrollment(UnitScopedModel):
    """A student's enrollment and grade record for a course offering."""

    resource_type = "enrollment"

    offering = models.ForeignKey(
        CourseOffering,
        on_delete=models.CASCADE,
        related_name="enrollments",
    )
    student = models.ForeignKey(
        settings.TENANT_PLANE_MEMBERSHIP_MODEL,
        on_delete=models.CASCADE,
        related_name="enrollments",
    )
    grade = models.CharField(max_length=16, blank=True, default="")

    class Meta:
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=["tenant", "offering", "student"],
                name="academics_unique_enrollment_per_offering_student",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.offering.code} - membership:{self.student_id}"
