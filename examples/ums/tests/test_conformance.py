"""The shipped isolation conformance suite, run against the UMS example project."""

from typing import Any

from academics.models import CourseOffering

from tenant_plane.testing.suite import IsolationConformance


class TestIsolationConformance(IsolationConformance):
    scope_model = CourseOffering

    def make_scoped_row(self, tenant: Any, unit: Any) -> Any:
        return CourseOffering.objects.create(
            unit=unit, code=f"C{unit.pk}", title="Conformance", term="2030"
        )
