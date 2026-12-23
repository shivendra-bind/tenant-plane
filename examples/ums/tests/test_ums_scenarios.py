"""Phase 4 scenario tests for the UMS example consumer.

Proves unit scoping (department head subtree), resource scoping (guest instructor
on a single offering), and student self-record scoping, with explicit denial
assertions for every out-of-scope or unauthorized action.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import pytest
from academics.models import CourseOffering, Enrollment
from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.core.management import call_command
from django.test import Client

from tenant_plane.api import Role, RoleAssignment, ScopeType, context, create_unit, registry

STATE_U_HOST = "state-u.ums.example.test"


@dataclass
class UmsWorld:
    tenant_a: Any
    tenant_b: Any
    science_faculty: Any
    cs_dept: Any
    math_dept: Any
    history_dept: Any
    cs101: CourseOffering
    cs102: CourseOffering
    math101: CourseOffering
    hist101: CourseOffering
    other101: CourseOffering
    dept_head_user: Any
    dept_head_membership: Any
    guest_user: Any
    guest_membership: Any
    alice_user: Any
    alice_membership: Any
    bob_user: Any
    bob_membership: Any
    ungranted_user: Any
    ungranted_membership: Any
    e_alice_cs101: Enrollment
    e_bob_cs101: Enrollment
    e_bob_cs102: Enrollment
    e_bob_hist101: Enrollment


def _client_for(user: Any, membership: Any | None) -> Client:
    client = Client()
    client.force_login(user)
    if membership is not None:
        session = client.session
        session["tenant_plane_membership_id"] = membership.pk
        session.save()
    return client


@pytest.fixture
def ums_world(db: object) -> UmsWorld:
    call_command("sync_permissions")

    user_model = get_user_model()
    tenant_model = apps.get_model("tenant_plane_tenancy", "Tenant")
    membership_model = apps.get_model("tenant_plane_org", "Membership")

    tenant_a = tenant_model.objects.create(slug="state-u", name="State University", status="active")
    tenant_b = tenant_model.objects.create(slug="other-u", name="Other University", status="active")

    # Org tree in State University:
    # State U -> Faculty of Science -> [Computer Science, Mathematics]
    #         -> Faculty of Arts    -> [History]
    institution = create_unit(tenant=tenant_a, kind="institution", name="State University")
    science = create_unit(
        tenant=tenant_a, parent=institution, kind="faculty", name="Faculty of Science"
    )
    cs_dept = create_unit(tenant=tenant_a, parent=science, kind="department", name="CS")
    math_dept = create_unit(tenant=tenant_a, parent=science, kind="department", name="Math")
    arts = create_unit(tenant=tenant_a, parent=institution, kind="faculty", name="Faculty of Arts")
    history_dept = create_unit(tenant=tenant_a, parent=arts, kind="department", name="History")

    # Org tree in Other University
    other_cs = create_unit(tenant=tenant_b, kind="department", name="Other CS")

    pwd = make_password("test-password")
    dept_head_user = user_model.objects.create(username="prof_science", password=pwd)
    guest_user = user_model.objects.create(username="guest_cs", password=pwd)
    alice_user = user_model.objects.create(username="student_alice", password=pwd)
    bob_user = user_model.objects.create(username="student_bob", password=pwd)
    ungranted_user = user_model.objects.create(username="visitor_no_role", password=pwd)

    instructor_role = Role.objects.get(tenant=None, name="academics.instructor")
    guest_role = Role.objects.get(tenant=None, name="academics.guest_instructor")
    student_role = Role.objects.get(tenant=None, name="academics.student")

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

        dept_head_membership = membership_model.objects.create(
            user=dept_head_user, tenant=tenant_a, unit=science, kind="faculty", status="active"
        )
        guest_membership = membership_model.objects.create(
            user=guest_user, tenant=tenant_a, unit=cs_dept, kind="guest", status="active"
        )
        alice_membership = membership_model.objects.create(
            user=alice_user, tenant=tenant_a, unit=cs_dept, kind="student", status="active"
        )
        bob_membership = membership_model.objects.create(
            user=bob_user, tenant=tenant_a, unit=cs_dept, kind="student", status="active"
        )
        ungranted_membership = membership_model.objects.create(
            user=ungranted_user, tenant=tenant_a, unit=cs_dept, kind="staff", status="active"
        )

        e_alice_cs101 = Enrollment.objects.create(
            unit=cs_dept, offering=cs101, student=alice_membership, grade="B+"
        )
        e_bob_cs101 = Enrollment.objects.create(
            unit=cs_dept, offering=cs101, student=bob_membership, grade="C"
        )
        e_bob_cs102 = Enrollment.objects.create(
            unit=cs_dept, offering=cs102, student=bob_membership, grade="B"
        )
        e_bob_hist101 = Enrollment.objects.create(
            unit=history_dept, offering=hist101, student=bob_membership, grade="A"
        )

        # Department/Faculty head: subtree grant on Faculty of Science
        RoleAssignment.objects.create(
            membership=dept_head_membership,
            role=instructor_role,
            scope_type=ScopeType.UNIT,
            unit=science,
            include_descendants=True,
        )

        # Guest instructor: resource grant on CS101 ONLY
        RoleAssignment.objects.create(
            membership=guest_membership,
            role=guest_role,
            scope_type=ScopeType.RESOURCE,
            resource_type="course_offering",
            resource_id=str(cs101.pk),
        )

        # Student Alice: resource grant on her own enrollment ONLY
        RoleAssignment.objects.create(
            membership=alice_membership,
            role=student_role,
            scope_type=ScopeType.RESOURCE,
            resource_type="enrollment",
            resource_id=str(e_alice_cs101.pk),
        )

    with context(tenant_b):
        other101 = CourseOffering.objects.create(
            unit=other_cs, code="OTHER101", title="Other Tenant Course", term="2026-fall"
        )

    return UmsWorld(
        tenant_a=tenant_a,
        tenant_b=tenant_b,
        science_faculty=science,
        cs_dept=cs_dept,
        math_dept=math_dept,
        history_dept=history_dept,
        cs101=cs101,
        cs102=cs102,
        math101=math101,
        hist101=hist101,
        other101=other101,
        dept_head_user=dept_head_user,
        dept_head_membership=dept_head_membership,
        guest_user=guest_user,
        guest_membership=guest_membership,
        alice_user=alice_user,
        alice_membership=alice_membership,
        bob_user=bob_user,
        bob_membership=bob_membership,
        ungranted_user=ungranted_user,
        ungranted_membership=ungranted_membership,
        e_alice_cs101=e_alice_cs101,
        e_bob_cs101=e_bob_cs101,
        e_bob_cs102=e_bob_cs102,
        e_bob_hist101=e_bob_hist101,
    )


def test_academics_permissions_and_role_templates_registered() -> None:
    for code in (
        "academics.offering.read",
        "academics.roster.read",
        "academics.grade.write",
        "academics.enrollment.read",
    ):
        assert registry.has_permission(code), f"Expected permission {code!r} to be registered"

    templates = registry.get_role_templates()
    assert "academics.instructor" in templates
    assert "academics.guest_instructor" in templates
    assert "academics.student" in templates
    assert templates["academics.guest_instructor"].max_delegable == ()


@pytest.mark.django_db
def test_department_head_sees_subtree_and_is_denied_outside(
    ums_world: UmsWorld, django_assert_max_num_queries: Any
) -> None:
    client = _client_for(ums_world.dept_head_user, ums_world.dept_head_membership)

    # Denials first: sibling faculty offering is forbidden on detail, roster, and grade write
    assert (
        client.get(
            f"/academics/offerings/{ums_world.hist101.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/academics/offerings/{ums_world.hist101.pk}/roster/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/academics/offerings/{ums_world.hist101.pk}/enrollments/{ums_world.e_bob_hist101.pk}/grade/",
            data=json.dumps({"grade": "F"}),
            content_type="application/json",
            HTTP_HOST=STATE_U_HOST,
        ).status_code
        == 403
    )

    # Cross-tenant offering is invisible (404 via tenant scoping)
    assert (
        client.get(
            f"/academics/offerings/{ums_world.other101.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 404
    )

    # Allows: list returns entire Science subtree (CS101, CS102, MATH101) and excludes HIST101/OTHER101
    with django_assert_max_num_queries(25):
        resp = client.get("/academics/offerings/", HTTP_HOST=STATE_U_HOST)
    assert resp.status_code == 200
    codes = [item["code"] for item in resp.json()["offerings"]]
    assert codes == ["CS101", "CS102", "MATH101"]

    # Detail & roster in subtree succeed
    assert (
        client.get(
            f"/academics/offerings/{ums_world.cs101.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/academics/offerings/{ums_world.math101.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 200
    )

    roster_resp = client.get(
        f"/academics/offerings/{ums_world.cs101.pk}/roster/", HTTP_HOST=STATE_U_HOST
    )
    assert roster_resp.status_code == 200
    student_ids = {row["student_membership_id"] for row in roster_resp.json()["roster"]}
    assert student_ids == {ums_world.alice_membership.pk, ums_world.bob_membership.pk}

    # Grade update in subtree succeeds
    grade_resp = client.post(
        f"/academics/offerings/{ums_world.cs101.pk}/enrollments/{ums_world.e_alice_cs101.pk}/grade/",
        data=json.dumps({"grade": "A"}),
        content_type="application/json",
        HTTP_HOST=STATE_U_HOST,
    )
    assert grade_resp.status_code == 200
    assert grade_resp.json()["grade"] == "A"


@pytest.mark.django_db
def test_guest_instructor_sees_single_offering_and_nothing_else(ums_world: UmsWorld) -> None:
    client = _client_for(ums_world.guest_user, ums_world.guest_membership)

    # Denials first: another offering in the SAME department (CS102), plus MATH101 and HIST101
    for denied_offering in (ums_world.cs102, ums_world.math101, ums_world.hist101):
        assert (
            client.get(
                f"/academics/offerings/{denied_offering.pk}/", HTTP_HOST=STATE_U_HOST
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/academics/offerings/{denied_offering.pk}/roster/", HTTP_HOST=STATE_U_HOST
            ).status_code
            == 403
        )

    assert (
        client.post(
            f"/academics/offerings/{ums_world.cs102.pk}/enrollments/{ums_world.e_bob_cs102.pk}/grade/",
            data=json.dumps({"grade": "A+"}),
            content_type="application/json",
            HTTP_HOST=STATE_U_HOST,
        ).status_code
        == 403
    )

    # Cross-tenant offering is invisible
    assert (
        client.get(
            f"/academics/offerings/{ums_world.other101.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 404
    )

    # Allows: list shows ONLY CS101
    list_resp = client.get("/academics/offerings/", HTTP_HOST=STATE_U_HOST)
    assert list_resp.status_code == 200
    assert [item["code"] for item in list_resp.json()["offerings"]] == ["CS101"]

    # Detail, roster, and grade write succeed for CS101
    assert (
        client.get(
            f"/academics/offerings/{ums_world.cs101.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/academics/offerings/{ums_world.cs101.pk}/roster/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 200
    )

    grade_resp = client.post(
        f"/academics/offerings/{ums_world.cs101.pk}/enrollments/{ums_world.e_alice_cs101.pk}/grade/",
        data=json.dumps({"grade": "A-"}),
        content_type="application/json",
        HTTP_HOST=STATE_U_HOST,
    )
    assert grade_resp.status_code == 200
    assert grade_resp.json()["grade"] == "A-"


@pytest.mark.django_db
def test_student_sees_only_own_records(
    ums_world: UmsWorld, django_assert_max_num_queries: Any
) -> None:
    client = _client_for(ums_world.alice_user, ums_world.alice_membership)

    # Denials first: cannot read Bob's enrollments, cannot read offerings/rosters, cannot write grades
    assert (
        client.get(
            f"/academics/enrollments/{ums_world.e_bob_cs101.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/academics/enrollments/{ums_world.e_bob_cs102.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/academics/offerings/{ums_world.cs101.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/academics/offerings/{ums_world.cs101.pk}/roster/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/academics/offerings/{ums_world.cs101.pk}/enrollments/{ums_world.e_alice_cs101.pk}/grade/",
            data=json.dumps({"grade": "A+"}),
            content_type="application/json",
            HTTP_HOST=STATE_U_HOST,
        ).status_code
        == 403
    )

    # Offerings list is empty for student without offering.read
    assert client.get("/academics/offerings/", HTTP_HOST=STATE_U_HOST).json()["offerings"] == []

    # Allows: enrollments list returns ONLY Alice's own record
    with django_assert_max_num_queries(25):
        list_resp = client.get("/academics/enrollments/", HTTP_HOST=STATE_U_HOST)
    assert list_resp.status_code == 200
    assert [row["id"] for row in list_resp.json()["enrollments"]] == [ums_world.e_alice_cs101.pk]

    # Detail for Alice's own enrollment succeeds
    detail_resp = client.get(
        f"/academics/enrollments/{ums_world.e_alice_cs101.pk}/", HTTP_HOST=STATE_U_HOST
    )
    assert detail_resp.status_code == 200
    assert detail_resp.json()["grade"] == "B+"

    # Predicate defense-in-depth: even if a unit-scoped student role existed, Bob's record stays denied
    student_role = Role.objects.get(tenant=None, name="academics.student")
    with context(ums_world.tenant_a):
        RoleAssignment.objects.create(
            membership=ums_world.alice_membership,
            role=student_role,
            scope_type=ScopeType.UNIT,
            unit=ums_world.cs_dept,
        )
    assert (
        client.get(
            f"/academics/enrollments/{ums_world.e_bob_cs101.pk}/", HTTP_HOST=STATE_U_HOST
        ).status_code
        == 403
    )
    # The list endpoint must apply the predicate too (scope_queryset alone would leak rows)
    list_resp = client.get("/academics/enrollments/", HTTP_HOST=STATE_U_HOST)
    assert [row["id"] for row in list_resp.json()["enrollments"]] == [ums_world.e_alice_cs101.pk]


@pytest.mark.django_db
def test_default_deny_for_ungranted_or_missing_membership(ums_world: UmsWorld) -> None:
    for membership in (None, ums_world.ungranted_membership):
        client = _client_for(ums_world.ungranted_user, membership)
        assert client.get("/academics/offerings/", HTTP_HOST=STATE_U_HOST).json()["offerings"] == []
        assert (
            client.get("/academics/enrollments/", HTTP_HOST=STATE_U_HOST).json()["enrollments"]
            == []
        )
        assert (
            client.get(
                f"/academics/offerings/{ums_world.cs101.pk}/", HTTP_HOST=STATE_U_HOST
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/academics/enrollments/{ums_world.e_alice_cs101.pk}/", HTTP_HOST=STATE_U_HOST
            ).status_code
            == 403
        )
