"""The shipped isolation conformance suite, run against the SaaS example project."""

from typing import Any

from workspaces.models import Project

from tenant_plane.testing.suite import IsolationConformance


class TestIsolationConformance(IsolationConformance):
    scope_model = Project

    def make_scoped_row(self, tenant: Any, unit: Any) -> Any:
        return Project.objects.create(unit=unit, name=f"P{unit.pk}")
