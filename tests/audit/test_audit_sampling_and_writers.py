from __future__ import annotations

from typing import Any

import pytest
from django.test import override_settings

from tenant_plane.api import PermissionSpec, ResourceRef, check, context, registry
from tenant_plane.audit.handlers import should_log_decision
from tenant_plane.audit.models import DecisionLog
from tenant_plane.audit.writers import flush_audit_buffers
from tenant_plane.authz.models import Permission, Role, RoleAssignment, ScopeType
from tenant_plane.org.services.versions import bump_grants_version


def test_should_log_decision_sampling_rules():
    # Denials are always logged regardless of sample rate
    assert should_log_decision(allowed=False, sensitive=False, sample_rate=0.0) is True
    assert should_log_decision(allowed=False, sensitive=True, sample_rate=0.0) is True

    # Sensitive allows are always logged regardless of sample rate
    assert should_log_decision(allowed=True, sensitive=True, sample_rate=0.0) is True

    # Routine allows respect sample_rate
    assert should_log_decision(allowed=True, sensitive=False, sample_rate=0.0) is False
    assert should_log_decision(allowed=True, sensitive=False, sample_rate=1.0) is True

    # Deterministic RNG honors intermediate rate
    values = iter([0.1, 0.49, 0.5, 0.9])
    results = [
        should_log_decision(
            allowed=True, sensitive=False, sample_rate=0.5, rng=lambda: next(values)
        )
        for _ in range(4)
    ]
    assert results == [True, True, False, False]


@pytest.mark.django_db
@override_settings(TENANT_PLANE={"AUDIT_ALLOW_SAMPLE_RATE": 0.0})
def test_zero_sample_rate_still_logs_denials_and_sensitive_allows_but_drops_routine_allows(
    tenants, units, memberships
):
    tenant_a, _ = tenants
    unit_a, _ = units
    mem_a, _ = memberships

    ns = "audit_sample_zero"
    routine_code = f"{ns}.doc.read"
    sensitive_code = f"{ns}.secret.read"
    if not registry.has_permission(routine_code):
        registry.register(
            namespace=ns,
            permissions=[
                PermissionSpec(code=routine_code, sensitive=False),
                PermissionSpec(code=sensitive_code, sensitive=True),
            ],
        )

    p_routine = Permission.objects.create(code=routine_code, sensitive=False)
    p_sensitive = Permission.objects.create(code=sensitive_code, sensitive=True)
    role = Role.objects.create(tenant=tenant_a, name="Sample Role")
    role.permissions.add(p_routine, p_sensitive)

    res = ResourceRef(type="doc", id="1", tenant_id=tenant_a.pk, unit_id=unit_a.pk)

    with context(tenant_a, mem_a) as ctx:
        # 1. Denial -> MUST be logged
        assert not check(ctx, routine_code, res).allowed
        assert DecisionLog.objects.filter(permission=routine_code, allowed=False).count() == 1

        RoleAssignment.objects.create(
            tenant=tenant_a,
            membership=mem_a,
            role=role,
            scope_type=ScopeType.UNIT,
            unit=unit_a,
        )
        bump_grants_version(tenant_a)

        # 2. Routine allow -> dropped at sample_rate=0.0
        for _ in range(5):
            assert check(ctx, routine_code, res).allowed
        assert DecisionLog.objects.filter(permission=routine_code, allowed=True).count() == 0

        # 3. Sensitive allow -> MUST be logged even at sample_rate=0.0
        assert check(ctx, sensitive_code, res).allowed
        assert DecisionLog.objects.filter(permission=sensitive_code, allowed=True).count() == 1


@pytest.mark.django_db(transaction=True)
@override_settings(TENANT_PLANE={"AUDIT_WRITER": "batched", "AUDIT_BATCH_SIZE": 3})
def test_batched_writer_buffers_and_flushes_in_batches(tenants, memberships):
    tenant_a, _ = tenants
    mem_a, _ = memberships

    flush_audit_buffers()
    before = DecisionLog.objects.count()

    # Each check commits its own context transaction so on_commit enqueues into the batch buffer.
    with context(tenant_a, mem_a) as ctx:
        check(ctx, "audit_batch.doc.read")
    with context(tenant_a, mem_a) as ctx:
        check(ctx, "audit_batch.doc.read")
    # First 2 denials stay buffered (below batch size 3)
    assert DecisionLog.objects.count() == before

    # 3rd denial triggers automatic flush of 3 rows in a single INSERT upon commit
    with context(tenant_a, mem_a) as ctx:
        check(ctx, "audit_batch.doc.read")
    assert DecisionLog.objects.count() == before + 3

    # 4th denial is buffered until explicit flush
    with context(tenant_a, mem_a) as ctx:
        check(ctx, "audit_batch.doc.read")
    assert DecisionLog.objects.count() == before + 3

    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    with CaptureQueriesContext(connection) as queries:
        flush_audit_buffers()
    inserts = [q for q in queries if q["sql"].lstrip().upper().startswith("INSERT")]
    assert len(inserts) == 1
    assert DecisionLog.objects.count() == before + 4


@pytest.mark.django_db(transaction=True)
@override_settings(TENANT_PLANE={"AUDIT_WRITER": "batched", "AUDIT_BATCH_SIZE": 10})
def test_batched_writer_on_rollback_drops_changes_keeps_denials(tenants, memberships):
    from django.core.signals import request_finished
    from django.db import transaction

    from tenant_plane.audit.models import ChangeLog
    from tenant_plane.audit.writers import get_audit_writer

    tenant_a, _ = tenants
    mem_a, _ = memberships

    flush_audit_buffers()
    before_decisions = DecisionLog.objects.count()
    before_changes = ChangeLog.objects.count()

    # A rolled-back change never happened and is dropped. A denial did happen and is kept.
    with pytest.raises(RuntimeError, match="abort"), transaction.atomic():
        with context(tenant_a, mem_a) as ctx:
            check(ctx, "audit_rollback.doc.read")
        get_audit_writer().write_change(
            {
                "event_type": "test.rolled_back",
                "tenant_id": str(tenant_a.pk),
                "actor_membership_id": str(mem_a.pk),
                "target_type": "test",
                "target_id": "1",
                "payload": {},
            }
        )
        raise RuntimeError("abort")

    flush_audit_buffers()
    assert DecisionLog.objects.count() == before_decisions + 1
    assert ChangeLog.objects.count() == before_changes

    # The same holds for a rolled-back savepoint inside a committed transaction.
    with transaction.atomic(), context(tenant_a, mem_a) as ctx:
        try:
            with transaction.atomic():
                check(ctx, "audit_sp_rollback.doc.read")
                raise RuntimeError("sp abort")
        except RuntimeError:
            pass
        check(ctx, "audit_sp_commit.doc.read")

    # request_finished automatically flushes committed buffered records.
    request_finished.send(sender=None)
    assert DecisionLog.objects.filter(permission="audit_sp_rollback.doc.read").count() == 1
    assert DecisionLog.objects.filter(permission="audit_sp_commit.doc.read").count() == 1


@pytest.mark.django_db
def test_custom_callable_writer_receives_records_without_sync_db_write(tenants, units, memberships):
    tenant_a, _ = tenants
    mem_a, _ = memberships
    captured: list[tuple[type[Any], dict[str, Any]]] = []

    def async_stub(model_cls: type[Any], record: dict[str, Any]) -> None:
        captured.append((model_cls, record))

    before = DecisionLog.objects.count()
    with (
        override_settings(TENANT_PLANE={"AUDIT_WRITER": async_stub}),
        context(tenant_a, mem_a) as ctx,
    ):
        check(ctx, "audit_async.doc.read")

    assert DecisionLog.objects.count() == before
    assert len(captured) == 1
    model_cls, record = captured[0]
    assert model_cls is DecisionLog
    assert record["permission"] == "audit_async.doc.read"
    assert record["allowed"] is False
