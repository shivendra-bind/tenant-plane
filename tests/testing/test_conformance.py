"""Run the shipped isolation conformance suite against the package's own test project."""

from typing import Any

from tenant_plane.testing.suite import IsolationConformance
from tests.project.models import UnitRecord


class TestIsolationConformance(IsolationConformance):
    scope_model = UnitRecord

    def make_scoped_row(self, tenant: Any, unit: Any) -> Any:
        return UnitRecord.objects.create(unit=unit, name=f"row-{unit.pk}")
