"""URL configuration for the UMS example consumer."""

from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("academics/", include("academics.urls")),
]
