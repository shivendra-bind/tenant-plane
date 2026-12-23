"""Phase 5 end-to-end HTTP scenario for guest instructor delegation in UMS.

History faculty is invited by the Science department head to teach CS101 in cs_dept:
- Tested both without home approval and with home approval required.
- Before acceptance: no access to CS101.
- Under home_membership: CS101 is denied/excluded (D7 isolation).
- Under sponsored_membership: CS101 detail/roster/grade -> 200; CS102/MATH101/HIST101 -> 403;
  OTHER101 -> 404; list -> ["CS101"].
- After expiry: denied immediately before any expiry task runs.
- After revoke (from either host side or home side): denied immediately.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from academics.models import CourseOffering, Enrollment
from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.core.management import call_command
from django.db.backends.postgresql.psycopg_any import DateTimeTZRange
from django.test import Client

from tenant_plane.api import (
    InvitationState,
    Permission,
    Role,
    RoleAssignment,
    ScopeType,
    accept,
    approve_home,
    context,
    create_unit,
    invite,
    revoke,
)
from tenant_plane.delegation.services.invitations import (
    INVITE_PERMISSION,
    RELEASE_PERMISSION,
    REVOKE_PERMISSION,
)

STATE_U_HOST = "state-u.ums.example.test"


def _client_for(user: Any, membership: Any) -> Client:
    client = Client()
    client.force_login(user)
    session = client.session
    session["tenant_plane_membership_id"] = membership.pk
    session.save()
    return client


def _build_ums_delegation_world(*, require_home_approval: bool) -> dict[str, Any]:
    call_command("sync_permissions")

    user_model = get_user_model()
    tenant_model = apps.get_model("tenant_plane_tenancy", "Tenant")
    membership_model = apps.get_model("tenant_plane_org", "Membership")

    settings_payload: dict[str, Any] = (
        {"tenant_plane": {"require_home_approval": True}} if require_home_approval else {}
    )
    tenant_a = tenant_model.objects.create(
        slug="state-u", name="State University", status="active", settings=settings_payload
    )
    tenant_b = tenant_model.objects.create(slug="other-u", name="Other University", status="active")

    inst = create_unit(tenant=tenant_a, kind="institution", name="State University")
    science = create_unit(tenant=tenant_a, parent=inst, kind="faculty", name="Faculty of Science")
    cs_dept = create_unit(tenant=tenant_a, parent=science, kind="department", name="CS")
    math_dept = create_unit(tenant=tenant_a, parent=science, kind="department", name="Math")
    arts = create_unit(tenant=tenant_a, parent=inst, kind="faculty", name="Faculty of Arts")
    history_dept = create_unit(tenant=tenant_a, parent=arts, kind="department", name="History")
    other_cs = create_unit(tenant=tenant_b, kind="department", name="Other CS")

    pwd = make_password("test-password")
    science_head_user = user_model.objects.create(username="science_head", password=pwd)
    arts_dean_user = user_model.objects.create(username="arts_dean", password=pwd)
    history_prof_user = user_model.objects.create(username="history_prof", password=pwd)
    student_user = user_model.objects.create(username="student_one", password=pwd)

    instructor_role = Role.objects.get(tenant=None, name="academics.instructor")
    guest_role = Role.objects.get(tenant=None, name="academics.guest_instructor")

    p_invite, _ = Permission.objects.get_or_create(code=INVITE_PERMISSION)
    p_release, _ = Permission.objects.get_or_create(code=RELEASE_PERMISSION)
    p_revoke, _ = Permission.objects.get_or_create(code=REVOKE_PERMISSION)

    host_delegation_role = Role.objects.create(tenant=tenant_a, name="Host Delegator")
    host_delegation_role.permissions.add(p_invite, p_revoke)

    home_delegation_role = Role.objects.create(tenant=tenant_a, name="Home Releaser")
    home_delegation_role.permissions.add(p_release, p_revoke)

    with context(tenant_a):
        cs101 = CourseOffering.objects.create(
            unit=cs_dept, code="CS101", title="Intro to CS", term="2026-fall"
        )
        cs102 = CourseOffering.objects.create(
            unit=cs_dept, code="CS102", title="Data Structures", term="2026-fall"
        )
        math101 = CourseOffering.objects.create(
            unit=math_dept, code="MATH101", title="Calculus I", term="2026-fall"
        )
        hist101 = CourseOffering.objects.create(
            unit=history_dept, code="HIST101", title="World History", term="2026-fall"
        )

        science_head = membership_model.objects.create(
            user=science_head_user, tenant=tenant_a, unit=science, kind="faculty", status="active"
        )
        arts_dean = membership_model.objects.create(
            user=arts_dean_user, tenant=tenant_a, unit=arts, kind="faculty", status="active"
        )
        history_prof = membership_model.objects.create(
            user=history_prof_user,
            tenant=tenant_a,
            unit=history_dept,
            kind="faculty",
            status="active",
        )
        student = membership_model.objects.create(
            user=student_user, tenant=tenant_a, unit=cs_dept, kind="student", status="active"
        )

        e_cs101 = Enrollment.objects.create(
            unit=cs_dept, offering=cs101, student=student, grade="B"
        )
        e_cs102 = Enrollment.objects.create(
            unit=cs_dept, offering=cs102, student=student, grade="C"
        )

        # Science head holds instructor + host delegation on science subtree
        RoleAssignment.objects.create(
            membership=science_head,
            role=instructor_role,
            scope_type=ScopeType.UNIT,
            unit=science,
            include_descendants=True,
        )
        RoleAssignment.objects.create(
            membership=science_head,
            role=host_delegation_role,
            scope_type=ScopeType.UNIT,
            unit=science,
            include_descendants=True,
        )
        # Arts dean holds home release + revoke on arts subtree
        RoleAssignment.objects.create(
            membership=arts_dean,
            role=home_delegation_role,
            scope_type=ScopeType.UNIT,
            unit=arts,
            include_descendants=True,
        )
        # History prof teaches History dept courses under home_membership
        RoleAssignment.objects.create(
            membership=history_prof,
            role=instructor_role,
            scope_type=ScopeType.UNIT,
            unit=history_dept,
        )

    with context(tenant_b):
        other101 = CourseOffering.objects.create(
            unit=other_cs, code="OTHER101", title="Other Tenant Course", term="2026-fall"
        )

    return {
        "tenant_a": tenant_a,
        "cs_dept": cs_dept,
        "cs101": cs101,
        "cs102": cs102,
        "math101": math101,
        "hist101": hist101,
        "other101": other101,
        "e_cs101": e_cs101,
        "e_cs102": e_cs102,
        "science_head": science_head,
        "arts_dean": arts_dean,
        "history_prof": history_prof,
        "history_prof_user": history_prof_user,
        "guest_role": guest_role,
    }


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("require_home_approval", "revoker_key"),
    [
        (False, "science_head"),
        (True, "arts_dean"),
    ],
)
def test_guest_instructor_end_to_end_http_lifecycle(
    require_home_approval: bool, revoker_key: str
) -> None:
    w = _build_ums_delegation_world(require_home_approval=require_home_approval)
    now = datetime.now(tz=UTC)
    window = DateTimeTZRange(now - timedelta(hours=1), now + timedelta(hours=2))

    # 1. Science head invites History faculty to teach CS101 ONLY
    with context(w["tenant_a"], w["science_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["history_prof"],
            host_unit=w["cs_dept"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=w["cs101"],
            valid=window,
        )

    if require_home_approval:
        assert inv.state == InvitationState.AWAITING_HOME_APPROVAL
    else:
        assert inv.state == InvitationState.PENDING

    # 2. Before acceptance: History faculty has NO access to CS101
    home_client = _client_for(w["history_prof_user"], w["history_prof"])
    assert (
        home_client.get(
            f"/academics/offerings/{w['cs101'].pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert [
        row["code"]
        for row in home_client.get("/academics/offerings/", HTTP_HOST=STATE_U_HOST).json()[
            "offerings"
        ]
    ] == ["HIST101"]

    # 3. Home approval (when required) + acceptance
    if require_home_approval:
        with context(w["tenant_a"], w["arts_dean"]) as dean_ctx:
            inv = approve_home(dean_ctx, inv)
        assert inv.state == InvitationState.PENDING

    with context(w["tenant_a"], w["history_prof"]) as guest_ctx:
        inv = accept(guest_ctx, inv)
    assert inv.state == InvitationState.ACCEPTED
    assert inv.sponsored_membership is not None

    # 4. Under home_membership: CS101 is STILL 403 / excluded (D7 isolation)
    assert (
        home_client.get(
            f"/academics/offerings/{w['cs101'].pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert [
        row["code"]
        for row in home_client.get("/academics/offerings/", HTTP_HOST=STATE_U_HOST).json()[
            "offerings"
        ]
    ] == ["HIST101"]

    # 5. Under sponsored_membership: CS101 -> 200; CS102/MATH101/HIST101 -> 403; OTHER101 -> 404
    guest_client = _client_for(w["history_prof_user"], inv.sponsored_membership)

    for denied in (w["cs102"], w["math101"], w["hist101"]):
        assert (
            guest_client.get(
                f"/academics/offerings/{denied.pk}/", HTTP_HOST=STATE_U_HOST
            ).status_code
            == 403
        )
        assert (
            guest_client.get(
                f"/academics/offerings/{denied.pk}/roster/", HTTP_HOST=STATE_U_HOST
            ).status_code
            == 403
        )

    assert (
        guest_client.post(
            f"/academics/offerings/{w['cs102'].pk}/enrollments/{w['e_cs102'].pk}/grade/",
            data=json.dumps({"grade": "A"}),
            content_type="application/json",
            HTTP_HOST=STATE_U_HOST,
        ).status_code
        == 403
    )
    assert (
        guest_client.get(
            f"/academics/offerings/{w['other101'].pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 404
    )

    assert [
        row["code"]
        for row in guest_client.get("/academics/offerings/", HTTP_HOST=STATE_U_HOST).json()[
            "offerings"
        ]
    ] == ["CS101"]
    assert (
        guest_client.get(
            f"/academics/offerings/{w['cs101'].pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 200
    )
    assert (
        guest_client.get(
            f"/academics/offerings/{w['cs101'].pk}/roster/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 200
    )
    grade_resp = guest_client.post(
        f"/academics/offerings/{w['cs101'].pk}/enrollments/{w['e_cs101'].pk}/grade/",
        data=json.dumps({"grade": "A"}),
        content_type="application/json",
        HTTP_HOST=STATE_U_HOST,
    )
    assert grade_resp.status_code == 200
    assert grade_resp.json()["grade"] == "A"

    # 6. Revoke from either host side (science_head) or home side (arts_dean) -> immediate denial
    with context(w["tenant_a"], w[revoker_key]) as revoker_ctx:
        revoke(revoker_ctx, inv)

    assert (
        guest_client.get(
            f"/academics/offerings/{w['cs101'].pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert (
        guest_client.get("/academics/offerings/", HTTP_HOST=STATE_U_HOST).json()["offerings"] == []
    )


@pytest.mark.django_db
def test_guest_instructor_denied_immediately_upon_expiry() -> None:
    w = _build_ums_delegation_world(require_home_approval=False)
    now = datetime.now(tz=UTC)
    window = DateTimeTZRange(now - timedelta(hours=2), now + timedelta(hours=1))

    with context(w["tenant_a"], w["science_head"]) as host_ctx:
        inv = invite(
            host_ctx,
            home_membership=w["history_prof"],
            host_unit=w["cs_dept"],
            role=w["guest_role"],
            scope_type=ScopeType.RESOURCE,
            resource=w["cs101"],
            valid=window,
        )
    with context(w["tenant_a"], w["history_prof"]) as guest_ctx:
        inv = accept(guest_ctx, inv)
    assert inv.sponsored_membership is not None
    assert inv.role_assignment is not None

    guest_client = _client_for(w["history_prof_user"], inv.sponsored_membership)
    assert (
        guest_client.get(
            f"/academics/offerings/{w['cs101'].pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 200
    )

    # Simulate window having elapsed (without running any expiry task)
    past_window = DateTimeTZRange(now - timedelta(hours=2), now - timedelta(seconds=1))
    with context(w["tenant_a"]):
        inv.sponsored_membership.valid = past_window
        inv.sponsored_membership.save(update_fields=["valid"])
        inv.role_assignment.valid = past_window
        inv.role_assignment.save(update_fields=["valid"])

    assert (
        guest_client.get(
            f"/academics/offerings/{w['cs101'].pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert (
        guest_client.get("/academics/offerings/", HTTP_HOST=STATE_U_HOST).json()["offerings"] == []
    )
