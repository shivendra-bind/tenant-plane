"""URL configuration for the multi-brand SaaS example consumer."""

from django.contrib import admin
from django.urls import include, path

from saas_project import demo

urlpatterns = [
    path("", demo.index),
    path("accounts/", include("allauth.urls")),
    path("memberships/", demo.memberships, name="saas_memberships"),
    path("dev/login/<str:username>/", demo.dev_login),
    path("dev/logout/", demo.dev_logout),
    path("admin/", admin.site.urls),
    path("workspaces/", include("workspaces.urls")),
]
