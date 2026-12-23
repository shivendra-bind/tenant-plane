from __future__ import annotations

import pytest
from django.db import DatabaseError, connection

from tenant_plane.audit.models import AuditImmutabilityError, ChangeLog, DecisionLog


@pytest.mark.django_db
def test_decision_log_is_declaratively_partitioned_in_postgres():
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT relkind
            FROM pg_class
            WHERE oid = to_regclass('tenant_plane_audit_decisionlog')
            """
        )
        row = cursor.fetchone()
    assert row is not None
    assert row[0] == "p"


@pytest.mark.django_db
@pytest.mark.parametrize("model_cls", [DecisionLog, ChangeLog])
def test_audit_models_reject_orm_updates_and_deletes(model_cls):
    row: DecisionLog | ChangeLog
    if model_cls is DecisionLog:
        row = DecisionLog.objects.create(
            tenant_id="1",
            membership_id="2",
            permission="docs.doc.read",
            allowed=True,
            reason="allowed",
        )
        update_kwargs = {"reason": "tampered"}
    else:
        row = ChangeLog.objects.create(
            event_type="unit.moved",
            tenant_id="1",
            target_type="org_unit",
            target_id="10",
            payload={"path": "u1.u10"},
        )
        update_kwargs = {"event_type": "tampered"}

    # Updating an existing instance via save() is rejected
    for field, value in update_kwargs.items():
        setattr(row, field, value)
    with pytest.raises(AuditImmutabilityError):
        row.save()

    # Deleting an instance is rejected
    with pytest.raises(AuditImmutabilityError):
        row.delete()

    # QuerySet.update() is rejected
    with pytest.raises(AuditImmutabilityError):
        model_cls.objects.filter(pk=row.pk).update(**update_kwargs)

    # QuerySet.delete() is rejected
    with pytest.raises(AuditImmutabilityError):
        model_cls.objects.filter(pk=row.pk).delete()

    # Manager.bulk_update() is rejected
    with pytest.raises(AuditImmutabilityError):
        model_cls.objects.bulk_update([row], list(update_kwargs.keys()))


@pytest.mark.django_db
def test_decision_log_rejects_raw_sql_update_and_delete_via_db_trigger():
    row = DecisionLog.objects.create(
        tenant_id="1",
        membership_id="2",
        permission="docs.doc.read",
        allowed=False,
        reason="no_matching_assignment",
    )

    with pytest.raises(DatabaseError), connection.cursor() as cursor:
        cursor.execute(
            "UPDATE tenant_plane_audit_decisionlog SET reason = %s WHERE id = %s",
            ["tampered", row.pk],
        )

    with pytest.raises(DatabaseError), connection.cursor() as cursor:
        cursor.execute(
            "DELETE FROM tenant_plane_audit_decisionlog WHERE id = %s",
            [row.pk],
        )


@pytest.mark.django_db
def test_change_log_rejects_raw_sql_update_and_delete_via_db_trigger():
    row = ChangeLog.objects.create(
        event_type="assignment.granted",
        tenant_id="1",
        actor_membership_id="2",
        target_type="role_assignment",
        target_id="99",
        payload={"role_id": "5"},
    )

    with pytest.raises(DatabaseError), connection.cursor() as cursor:
        cursor.execute(
            "UPDATE tenant_plane_audit_changelog SET event_type = %s WHERE id = %s",
            ["tampered", row.pk],
        )

    with pytest.raises(DatabaseError), connection.cursor() as cursor:
        cursor.execute(
            "DELETE FROM tenant_plane_audit_changelog WHERE id = %s",
            [row.pk],
        )
