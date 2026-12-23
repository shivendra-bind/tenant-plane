import pytest
from django.core.exceptions import ImproperlyConfigured
from django.test import override_settings

from tenant_plane import conf


def test_defaults_are_returned_when_unconfigured():
    assert conf.get("AUDIT_CHANGELOG_RETENTION_DAYS") == 365
    assert conf.get("BASE_DOMAIN") is None
    assert conf.get("CUSTOM_DOMAINS") == {}
    assert conf.get("EXEMPT_TENANT_MODELS") == ()
    assert conf.get("HEADER_TENANT_VALIDATOR") is None
    assert conf.get("MEMBERSHIP_RESOLVER") is None
    assert conf.get("MEMBERSHIP_SESSION_KEY") == "tenant_plane_membership_id"
    assert conf.get("TENANT_EXEMPT_PATHS") == ()
    assert conf.get("TENANT_REQUIRED") is True
    assert conf.get("TENANT_RESOLVER") == (
        "tenant_plane.tenancy.middleware.host_resolver",
        "tenant_plane.tenancy.middleware.custom_domain_resolver",
    )


@override_settings(TENANT_PLANE={"BASE_DOMAIN": "example.com"})
def test_configured_values_override_defaults_without_affecting_others():
    assert conf.get("BASE_DOMAIN") == "example.com"
    assert conf.get("CUSTOM_DOMAINS") == {}


@override_settings(TENANT_PLANE={"BASE_DOMAIN": "example.com", "BASE_DOMIAN": "typo"})
def test_unknown_keys_fail_loudly_even_when_reading_a_valid_key():
    with pytest.raises(ImproperlyConfigured, match="BASE_DOMIAN"):
        conf.get("BASE_DOMAIN")


@override_settings(TENANT_PLANE={})
def test_unknown_setting_name_is_a_key_error():
    with pytest.raises(KeyError):
        conf.get("NOT_A_SETTING")
