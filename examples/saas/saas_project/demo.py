"""Demo pages for the SaaS example: landing page, membership chooser, and DEBUG login shortcuts."""

from __future__ import annotations

from django.conf import settings
from django.contrib.auth import get_user_model, login, logout
from django.http import (
    Http404,
    HttpRequest,
    HttpResponse,
    HttpResponseForbidden,
    HttpResponseRedirect,
)
from django.middleware.csrf import get_token
from django.utils.html import format_html, format_html_join
from django.utils.safestring import mark_safe

from tenant_plane.api import current_context, get_membership_model
from tenant_plane.contrib.allauth.selection import (
    MembershipSelectionError,
    eligible_memberships,
    select_membership,
)

DEMO_USERS = ("manager_a", "contractor", "billing", "dual")
LINKS = (
    ("/workspaces/projects/", "Projects visible to you"),
    ("/workspaces/invoices/", "Invoices (tenant-wide grant only)"),
)


def _require_debug() -> None:
    if not settings.DEBUG:
        raise Http404


def index(request: HttpRequest) -> HttpResponse:
    _require_debug()
    ctx = current_context()
    who = request.user.get_username() if request.user.is_authenticated else "nobody"
    if ctx is not None:
        tenant_label = f"{ctx.tenant.name} ({ctx.tenant.slug})"
    else:
        tenant_label = "No tenant"

    if ctx is not None and ctx.membership is not None:
        m = ctx.membership
        unit_name = m.unit.name if getattr(m, "unit", None) is not None else "—"
        membership_html = format_html("{} ({})", unit_name, m.kind)
    elif request.user.is_authenticated:
        membership_html = mark_safe('none (<a href="/memberships/">choose membership</a>)')
    else:
        membership_html = "none"

    auth_links = (
        mark_safe(
            '<a href="/memberships/">Switch membership</a> · <a href="/accounts/logout/">Log out</a>'
        )
        if request.user.is_authenticated
        else mark_safe(
            '<a href="/accounts/login/">Log in</a> · <a href="/accounts/signup/">Sign up</a>'
        )
    )
    users = format_html_join(
        " ", '<a href="/dev/login/{0}/">{0}</a>', ((name,) for name in DEMO_USERS)
    )
    links = format_html_join("", '<li><a href="{}">{}</a></li>', LINKS)
    return HttpResponse(
        format_html(
            "<h1>{}</h1>"
            "<p>Logged in as <b>{}</b> · Active membership: <b>{}</b></p>"
            "<p>Allauth: {}</p>"
            "<p>Seeded accounts (password <code>demo</code>): manager_a, contractor, billing, dual</p>"
            "<p>Dev quick-login: {} (<a href='/dev/logout/'>log out</a>)</p>"
            "<ul>{}</ul>"
            "<p>Other brand's ids and other tenants' rows answer 403 or 404.</p>",
            tenant_label,
            who,
            membership_html,
            auth_links,
            users,
            links,
        )
    )


def memberships(request: HttpRequest) -> HttpResponse:
    if not request.user.is_authenticated:
        return HttpResponseRedirect("/accounts/login/?next=/memberships/")
    ctx = current_context()
    if ctx is None:
        return HttpResponseForbidden("No tenant resolved")

    if request.method == "POST":
        raw_id = request.POST.get("membership_id", "")
        membership = (
            get_membership_model().objects.unscoped().filter(pk=raw_id).first()
            if raw_id.isdigit()
            else None
        )
        if membership is None:
            return HttpResponseForbidden("Invalid membership")
        try:
            select_membership(request, membership)
        except MembershipSelectionError as exc:
            return HttpResponseForbidden(str(exc))
        return HttpResponseRedirect("/")

    csrf_token = get_token(request)
    options = eligible_memberships(request.user, ctx.tenant)
    active_pk = ctx.membership.pk if ctx.membership is not None else None
    if options:
        items = format_html_join(
            "",
            '<li><form method="post">'
            '<input type="hidden" name="csrfmiddlewaretoken" value="{0}">'
            '<input type="hidden" name="membership_id" value="{1}">'
            "{2} ({3}) {4}"
            '<button type="submit">Select</button>'
            "</form></li>",
            (
                (
                    csrf_token,
                    m.pk,
                    m.unit.name if getattr(m, "unit", None) is not None else "—",
                    m.kind,
                    "(active) " if m.pk == active_pk else "",
                )
                for m in options
            ),
        )
        body = format_html("<ul>{}</ul>", items)
    else:
        body = format_html("<p>You have no eligible memberships in {}.</p>", ctx.tenant.name)

    return HttpResponse(
        format_html(
            '<h1>Choose membership — {}</h1>{}<p><a href="/">Back</a></p>',
            ctx.tenant.name,
            body,
        )
    )


def dev_login(request: HttpRequest, username: str) -> HttpResponse:
    _require_debug()
    ctx = current_context()
    user = get_user_model().objects.filter(username=username).first()
    if ctx is None or user is None:
        raise Http404
    membership = (
        get_membership_model().objects.filter(user=user, status="active").order_by("pk").first()
    )
    if membership is None:
        raise Http404
    login(request, user, backend="django.contrib.auth.backends.ModelBackend")
    request.session["tenant_plane_membership_id"] = membership.pk
    return HttpResponseRedirect("/")


def dev_logout(request: HttpRequest) -> HttpResponse:
    _require_debug()
    logout(request)
    return HttpResponseRedirect("/")
