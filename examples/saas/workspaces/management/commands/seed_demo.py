"""Create demo data for running the SaaS example by hand. Safe to run repeatedly."""

from __future__ import annotations

from typing import Any

from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import BaseCommand

from tenant_plane.api import OrgUnit, Role, RoleAssignment, ScopeType, context, create_unit
from workspaces.models import Invoice, Project

PASSWORD = "demo"


class Command(BaseCommand):
    help = "Create the Acme and Globex demo tenants, users, projects and invoices."

    def handle(self, *args: Any, **options: Any) -> None:
        call_command("sync_permissions", verbosity=0)
        tenant_model = apps.get_model("tenant_plane_tenancy", "Tenant")
        membership_model = apps.get_model("tenant_plane_org", "Membership")
        user_model = get_user_model()

        acme, _ = tenant_model.objects.get_or_create(
            slug="acme", defaults={"name": "Acme Inc", "status": "active"}
        )
        globex, _ = tenant_model.objects.get_or_create(
            slug="globex", defaults={"name": "Globex", "status": "active"}
        )

        def role(name: str) -> Any:
            return Role.objects.get(tenant=None, name=name)

        with context(acme):
            has_units = OrgUnit.objects.exists()

        if not has_units:
            root = create_unit(tenant=acme, kind="account", name="Acme")
            brand_a = create_unit(tenant=acme, parent=root, kind="brand", name="Brand A")
            team_web = create_unit(tenant=acme, parent=brand_a, kind="team", name="Web")
            brand_b = create_unit(tenant=acme, parent=root, kind="brand", name="Brand B")
            globex_root = create_unit(tenant=globex, kind="account", name="Globex")

            users = {}
            for name in ("manager_a", "contractor", "billing"):
                user, _ = user_model.objects.get_or_create(username=name)
                user.set_password(PASSWORD)
                user.save()
                users[name] = user

            with context(acme):
                Project.objects.create(unit=team_web, name="Site")
                app = Project.objects.create(unit=brand_a, name="App")
                Project.objects.create(unit=brand_a, name="Legacy", archived=True)
                Project.objects.create(unit=brand_b, name="Other brand site")
                Invoice.objects.create(number="INV-1", amount_cents=1200)
                Invoice.objects.create(number="INV-2", amount_cents=4500)

                manager = membership_model.objects.create(
                    user=users["manager_a"], tenant=acme, unit=brand_a, kind="employee"
                )
                contractor = membership_model.objects.create(
                    user=users["contractor"], tenant=acme, unit=brand_a, kind="guest"
                )
                billing = membership_model.objects.create(
                    user=users["billing"], tenant=acme, unit=root, kind="employee"
                )
                RoleAssignment.objects.create(
                    membership=manager,
                    role=role("workspaces.brand_manager"),
                    scope_type=ScopeType.UNIT,
                    unit=brand_a,
                    include_descendants=True,
                )
                RoleAssignment.objects.create(
                    membership=contractor,
                    role=role("workspaces.contractor"),
                    scope_type=ScopeType.RESOURCE,
                    resource_type="project",
                    resource_id=str(app.pk),
                )
                RoleAssignment.objects.create(
                    membership=billing,
                    role=role("workspaces.billing_admin"),
                    scope_type=ScopeType.TENANT,
                )

            with context(globex):
                Project.objects.create(unit=globex_root, name="Globex secret")
        else:
            with context(acme):
                root = OrgUnit.objects.get(tenant=acme, kind="account", name="Acme")
                brand_a = OrgUnit.objects.get(tenant=acme, kind="brand", name="Brand A")

        dual, created = user_model.objects.get_or_create(username="dual")
        if created or not dual.has_usable_password():
            dual.set_password(PASSWORD)
            dual.save()
        with context(acme):
            dual_brand, brand_created = membership_model.objects.get_or_create(
                user=dual,
                tenant=acme,
                unit=brand_a,
                kind="employee",
                defaults={"status": "active"},
            )
            if brand_created:
                RoleAssignment.objects.create(
                    membership=dual_brand,
                    role=role("workspaces.brand_manager"),
                    scope_type=ScopeType.UNIT,
                    unit=brand_a,
                    include_descendants=True,
                )
            dual_billing, billing_created = membership_model.objects.get_or_create(
                user=dual,
                tenant=acme,
                unit=root,
                kind="billing",
                defaults={"status": "active"},
            )
            if billing_created:
                RoleAssignment.objects.create(
                    membership=dual_billing,
                    role=role("workspaces.billing_admin"),
                    scope_type=ScopeType.TENANT,
                )

        if has_units:
            self.stdout.write("Demo data already present; ensured dual user exists.")
        else:
            self.stdout.write(self.style.SUCCESS("Demo data created."))
