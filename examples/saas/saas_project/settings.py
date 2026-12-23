"""Django settings for the multi-brand SaaS example consumer (Phase 7)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent

# Demo/test-only secret key; never use in production.
SECRET_KEY = os.environ.get(
    "SAAS_SECRET_KEY",
    "django-insecure-saas-example-only-not-for-production",
)

DEBUG = True

ALLOWED_HOSTS: list[str] = [
    ".saas.example.test",
    ".saas.localhost",
    "localhost",
    "127.0.0.1",
    "testserver",
]

INSTALLED_APPS: list[str] = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.postgres",
    # Third-party authentication
    "allauth",
    "allauth.account",
    # tenant-plane core apps
    "tenant_plane.tenancy",
    "tenant_plane.org",
    "tenant_plane.authz",
    "tenant_plane.delegation",
    "tenant_plane.audit",
    # SaaS host apps
    "accounts",
    "workspaces",
]

MIDDLEWARE: list[str] = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "allauth.account.middleware.AccountMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "tenant_plane.tenancy.middleware.TenantMiddleware",
    "tenant_plane.org.middleware.MembershipMiddleware",
]

ROOT_URLCONF = "saas_project.urls"

TEMPLATES: list[dict[str, Any]] = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "saas_project.wsgi.application"

DATABASES: dict[str, dict[str, str]] = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("SAAS_POSTGRES_DB", os.environ.get("POSTGRES_DB", "tenant_plane")),
        "USER": os.environ.get("POSTGRES_USER", "tenant_plane"),
        "PASSWORD": os.environ.get("POSTGRES_PASSWORD", ""),
        "HOST": os.environ.get("POSTGRES_HOST", "localhost"),
        "PORT": os.environ.get("POSTGRES_PORT", "5432"),
    }
}

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

AUTH_USER_MODEL = "saas_accounts.User"
AUTHENTICATION_BACKENDS: list[str] = [
    "django.contrib.auth.backends.ModelBackend",
    "allauth.account.auth_backends.AuthenticationBackend",
]
ACCOUNT_ADAPTER = "tenant_plane.contrib.allauth.adapter.TenantPlaneAccountAdapter"
ACCOUNT_EMAIL_VERIFICATION = "none"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/"
EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"

TENANT_PLANE_TENANT_MODEL = "tenant_plane_tenancy.Tenant"
TENANT_PLANE_MEMBERSHIP_MODEL = "tenant_plane_org.Membership"

TENANT_PLANE: dict[str, Any] = {
    "BASE_DOMAIN": os.environ.get("SAAS_BASE_DOMAIN", "saas.example.test"),
}
