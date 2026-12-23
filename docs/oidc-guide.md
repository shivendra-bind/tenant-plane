# OIDC integration guide

This guide covers a host product that acts as an OpenID Connect provider (IdP) with allauth's IdP and uses tenant-plane for authorization. tenant-plane does not ship an IdP (architecture §1). It ships no OIDC code. This guide is design guidance on top of what allauth provides.

Everything below about allauth was checked against the source of **django-allauth 65.23.2** (`allauth/idp/oidc`), the version pinned in `pyproject.toml`. Re-check it when you raise the pin.

## The rule

Tokens carry identity and context hints, never permissions (architecture D9). Permissions change faster than tokens expire, so a permission claim would be stale the moment a role is revoked. Authentication proves who the user is. It never grants access by itself.

## What allauth 65.23.2 supports

| Topic | Behavior |
|---|---|
| Scopes | `IDP_OIDC_SCOPE_CHOICES`, default `openid`, `profile`, `email`. Custom scopes can be added. Authorization requests for scopes outside this list are rejected. |
| Default scopes | `IDP_OIDC_DEFAULT_SCOPES`, default `["openid"]`. |
| Standard claims | `sub` always. `email` and `email_verified` with the `email` scope. `name`, `given_name`, `family_name` and `preferred_username` with the `profile` scope. |
| `sub` | The user's primary key as a string, by default. Override `get_user_sub`. |
| Extra claims | Override `get_claims(purpose, user, client, scopes, ...)` on the adapter, or `populate_id_token` / `populate_access_token`. |
| ID token lifetime | `IDP_OIDC_ID_TOKEN_EXPIRES_IN`, default 300 s. Signed with RS256. |
| Access token lifetime | `IDP_OIDC_ACCESS_TOKEN_EXPIRES_IN`, default 3600 s. |
| Access token format | `IDP_OIDC_ACCESS_TOKEN_FORMAT`, default `opaque`. |
| Authorization code lifetime | `IDP_OIDC_AUTHORIZATION_CODE_EXPIRES_IN`, default 60 s. |
| Refresh tokens | `IDP_OIDC_ROTATE_REFRESH_TOKEN` default `True`. `IDP_OIDC_REFRESH_TOKEN_EXPIRES_IN` default `None`, meaning **no expiry**. |
| PKCE | Only `S256` is advertised. |
| Introspection | Off unless `IDP_OIDC_INTROSPECTION_ENABLED`. Hook: `populate_introspection_response` and `is_introspection_allowed`. |
| Issuer | `get_issuer()` builds it from the request host. See "Issuer and tenant hosts" below. |
| DRF | `allauth.idp.oidc.contrib.rest_framework` has `TokenAuthentication` and a scope permission (`has_scope`). Scopes are coarse OAuth scopes, not tenant-plane permissions. |

Claims and scopes beyond the table (for example `groups`, `roles`, or an `org` claim) do not exist. You add them.

## Recommended design

### 1. Put context hints in the token, not permissions

If a relying party needs tenant context, add only identifiers through the adapter:

```python
from allauth.idp.oidc.adapter import DefaultOIDCAdapter


class HostOIDCAdapter(DefaultOIDCAdapter):
    def populate_id_token(self, id_token, client, scopes, **kwargs):
        # Hints only. The relying party must not treat these as authorization.
        if "tenant" in scopes:
            id_token["tenant"] = ...  # tenant slug or id the login happened in
```

Add `tenant` to `IDP_OIDC_SCOPE_CHOICES` if you do this, and register the adapter with `IDP_OIDC_ADAPTER`. Do not add role names or permission strings. A membership id is also a hint: the host must re-validate it on every use (see below).

### 2. Shorten the lifetimes that matter

The defaults are not tuned for revocation:

- Set `IDP_OIDC_REFRESH_TOKEN_EXPIRES_IN` explicitly. The default never expires.
- Consider an access token lifetime well under an hour for tokens that call tenant APIs.
- Keep `IDP_OIDC_ROTATE_REFRESH_TOKEN = True`.

None of this makes a token a permission. It limits how long a token for a deactivated user or an ended membership stays usable as an identity.

### 3. Authorize at the host with `check`, on every request

A relying party that calls your API with a bearer token proves a user and a client. It does not prove a tenant membership. Resolve both on the server:

1. Authenticate the bearer token (allauth `TokenAuthentication` for DRF).
2. Resolve the tenant from the request (host, custom domain, or an opt-in header).
3. Resolve the membership of that user in that tenant, and require it to be active and currently valid.
4. Call `check(ctx, permission, resource)` or use `TenantPlanePermission` and `TenantPlaneFilterBackend` from `contrib/drf`.

**The gap, and how `contrib/drf` closes it.** `MembershipMiddleware` takes a membership id from the session by default and accepts it only if it belongs to Django's `request.user`. A bearer-token request has no session, and DRF authenticates tokens later, inside the view, so at middleware time the user is anonymous and no membership is selected. `tenant_plane.contrib.drf.bearer` provides two pieces:

```python
MIDDLEWARE = [
    # ... SessionMiddleware, AuthenticationMiddleware, tenant resolution ...
    "tenant_plane.contrib.drf.bearer.BearerAuthenticationMiddleware",
    "tenant_plane.org.middleware.MembershipMiddleware",
]

TENANT_PLANE = {
    "BEARER_AUTHENTICATORS": [
        "allauth.idp.oidc.contrib.rest_framework.authentication.TokenAuthentication"
    ],
    "MEMBERSHIP_RESOLVER": "tenant_plane.contrib.drf.bearer.bearer_membership_resolver",
}
```

- `BearerAuthenticationMiddleware` runs the listed DRF authentication classes for a request that has an `Authorization: Bearer` header and no logged-in user, and uses the token's user to select a membership. It does not set `request.user`, so the view must authenticate the token itself (put the token class in its `authentication_classes`, with allauth's scope permission). A bad or unknown token selects nothing. It does nothing when `BEARER_AUTHENTICATORS` is empty (the default).
- `bearer_membership_resolver` names the membership to try. The `X-Membership-Id` header wins. Without it, the user's only eligible membership in the tenant is used. With several and no header, nothing is selected. Session requests resolve as before.

Set `BEARER_REQUIRED_SCOPES` so that only tokens with those scopes select a membership. Without it, a plain Django view that calls `check` accepts any valid token, whatever its scopes.

The header is a request, not a grant. `MembershipMiddleware` still requires the membership to belong to the authenticated user, be in the resolved tenant, be active and be currently valid, so a header naming someone else's, another tenant's or an ended membership selects nothing. Tests: `tests/contrib/test_bearer.py`.

The allauth authenticator path above is the one to use with allauth's IdP. It was not run against allauth's real token flow. The tests use a stand-in DRF authenticator.

### 4. For external apps, prefer a `check` call or narrow scopes

An external relying party that needs to know whether a user may do something should ask your API (a thin endpoint that runs `check` and returns allow or deny) rather than reading claims. If you must issue tokens for a narrow capability, make the scope specific, make it short-lived, and still run `check` when the token is used.

## Pitfalls

- **Revocation lag.** Revoking an assignment or ending a membership takes effect at the next `check`. An ID token issued earlier still says the user logged in. Never reuse one as proof of access.
- **Introspection.** Introspection responses are about the token. If you enable it and add claims through `populate_introspection_response`, apply the same rule: identifiers only. `IDP_OIDC_INTROSPECTION_CROSS_CLIENT_ALLOWED` controls whether one client may introspect another's tokens. Leave it off unless you need it.
- **Issuer and tenant hosts.** `get_issuer()` derives the issuer from the request host. With subdomain tenancy each tenant host would be a different issuer. Decide on one issuer host (for example your base domain, or an auth host) and override `get_issuer()`. Relying parties compare issuers exactly.
- **Login is not membership.** After login, `TenantPlaneAccountAdapter` selects a membership only when exactly one is eligible. A user with none or several has no tenant access until a chooser selects one. An IdP login should follow the same path.
- **Superuser test DB.** The dev and CI role bypasses RLS. Do not conclude from passing tests that RLS protects the token-authenticated path. Check with the non-owner role.

## Not verified here

- No end-to-end test of an allauth IdP together with tenant-plane exists in this repo. The statements above come from reading allauth's source and tenant-plane's code, not from a running flow.
- Behavior of allauth's IdP on versions other than 65.23.2.
- `BearerAuthenticationMiddleware` with allauth's real `TokenAuthentication`. Only a stand-in authenticator is tested.
- The RLS path for token requests (needs the non-owner role).
