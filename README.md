# Go HTTP Middleware Library

A shared library of `labstack/echo/v4` middleware components.

- Import path: `github.com/paaavkata/go-middleware` (package `gomiddleware`).
- Latest tag and consumers: see [../README.md](../README.md); each service pins its own version in `go.mod`.

Imported by the Go HTTP services on the platform. The subpackages carry the shared request trust model: `appid` (X-App-Id), `clientip` (gateway-stamped client IP), `internalauth` (X-Internal-Token caller classes) and `identity` (gateway-signed identity and service principals, `GATEWAY_IDENTITY_MODE`). The full model is described in workspace `docs/INTERNAL_TRUST_MODEL.md`.

## Features

- Logging, recovery, timeout, request-ID, gzip, body-limit, secure-headers, and error-handling middleware for echo
- Viper configuration integration for timeout/body-limit settings
- Default values with overrides

There is **no rate-limiting middleware**. `MiddlewareConfig` still carries a `RateLimit` struct (`Requests`, `Duration`, `Store`, `RedisAddr`) populated by `NewMiddlewareConfigFromViper`, but no `RateLimitMiddleware` function exists in the code — those fields are currently unused.

## Configuration

The library uses Viper for configuration management, via `NewMiddlewareConfigFromViper()`.

### Environment Variables

#### Timeout Configuration
- `MIDDLEWARE_TIMEOUT`: Request timeout duration (default: "30s")

#### Body Limit Configuration
- `MIDDLEWARE_BODY_LIMIT`: Maximum request body size (default: "2M")

The `RateLimit` sub-config (`MIDDLEWARE_RATE_LIMIT_*`) is also read from Viper for forward-compatibility, but nothing in this library currently consumes it (no rate-limiting middleware exists).

## Usage

```go
import (
    gomiddleware "github.com/paaavkata/go-middleware"
    "github.com/labstack/echo/v4"
    "github.com/spf13/viper"
)

func main() {
    viper.AutomaticEnv()

    e := echo.New()

    config := gomiddleware.NewMiddlewareConfigFromViper()

    e.Use(gomiddleware.LoggingMiddleware())
    e.Use(gomiddleware.RecoverMiddleware())
    e.Use(gomiddleware.RequestIDMiddleware())
    e.Use(gomiddleware.TimeoutMiddleware(config))
    e.Use(gomiddleware.BodyLimitMiddleware(config))
    e.Use(gomiddleware.GzipMiddleware())
    e.Use(gomiddleware.SecureMiddleware())
    e.Use(gomiddleware.ErrorHandlerMiddleware())
}
```

## Middleware Components

- `LoggingMiddleware()` — request logging
- `RecoverMiddleware()` — panic recovery
- `TimeoutMiddleware(config *MiddlewareConfig)` — request timeout (default 30s)
- `RequestIDMiddleware()` — unique request IDs
- `GzipMiddleware()` — response compression
- `BodyLimitMiddleware(config *MiddlewareConfig)` — limits request body size (default "2M")
- `SecureMiddleware()` — security-related response headers
- `ErrorHandlerMiddleware()` — consistent error response formatting

## Note

This library is designed to be used behind an API gateway. CORS and JWT handling are managed at the gateway level (Traefik + `traefik-plugin`), so those are not included here. If a request reaches a backend service, it has already been authenticated and authorized by the gateway.

## `appid` subpackage — shared X-App-Id middleware

`import "github.com/paaavkata/go-middleware/appid"` replaces the per-service
`internal/middleware/app_id.go` copies. Byte-compatible: header `X-App-Id`,
context key `app_id`, `400 {"status":"error","message":"X-App-Id header is required"}`.

- `appid.AppIDMiddleware() echo.MiddlewareFunc`
- `appid.AppID(c echo.Context) string` (alias `appid.AppIDFromContext`) — `""` when the route is not wrapped
- `appid.AppIDContextKey = "app_id"`, `appid.AppIDHeader = "X-App-Id"`

## `clientip` subpackage: gateway-stamped client IP

`import "github.com/paaavkata/go-middleware/clientip"` gives every service the same
answer for "which IP is this request from". The gateway plugin strips inbound
`X-Client-Ip` and stamps the address it derived per entrypoint (`Cf-Connecting-Ip`
on the public Cloudflare entrypoint, the connection address on the VPN entrypoint).

- `clientip.Header = "X-Client-Ip"`
- `clientip.FromRequest(r *http.Request) string`: the header value when it is a valid IP,
  else the host of `r.RemoteAddr` (direct in-cluster calls)
- `clientip.FromEcho(c echo.Context) string`: same, for Echo handlers

It never reads `X-Forwarded-For`; the leftmost entry of that header is client-chosen.

## `internalauth` subpackage: internal caller classes (since v0.4.0)

`import "github.com/paaavkata/go-middleware/internalauth"` verifies the `X-Internal-Token`
header (`internalauth.Header`) that identifies an in-cluster caller class:
`internalauth.Gateway`, `Platform`, `Frontend`, `Jobs`.

Verifier side:

- `internalauth.Require(classes ...Class) echo.MiddlewareFunc`: accepts a token matching one of
  the classes, 401 otherwise, 503 when an accepted class has no secret configured (fail closed).
  Secrets come from `INTERNAL_TOKEN_<CLASS>` (`INTERNAL_TOKEN_GATEWAY`, `_PLATFORM`,
  `_FRONTEND`, `_JOBS`), value `current` or `current,previous` for rotation. Compared in
  constant time, read once when `Require` is called.
- `internalauth.RequireGatewayIdentity(admin bool)`: chain after `Require`; when the caller is
  the gateway class it also requires `X-Is-Admin: true` (admin) or a non-empty `X-User-Id`.
  Pod classes pass unchanged.
- `internalauth.CallerClass(c) Class`: the accepted class, or `None`.
- `INTERNAL_AUTH_ENFORCE=false`: log-only mode for the rollout window (logs route, class,
  user agent; never rejects). Removed once every verifier enforces in prod.

Caller side: `internalauth.Stamp(req)` or `&http.Client{Transport: &internalauth.Transport{}}`
stamp the caller's own class secret from `INTERNAL_TOKEN` (first value of a comma list).

Secrets are SealedSecrets `internal-auth` per namespace (keys = class names) in
`infra/infra-gitops/platform/`; the gateway class lives only in `gateway-internal-auth` in `infra`
for Traefik and in the verifier namespaces. The `identity` subpackage below (gateway-signed
identity and client-credentials tokens) runs next to it. The current mode of each mechanism per
environment is in workspace `docs/INTERNAL_TRUST_MODEL.md` ("Current modes").

## `identity` subpackage: gateway-signed identity and service principals

`import "github.com/paaavkata/go-middleware/identity"` (since v0.5.0; `TokenSource.MinValidity` since v0.5.1). One Echo middleware that
tells "the gateway vouched for this identity" from "some pod wrote these headers".

```go
e := echo.New()
e.Use(mgr.EchoMetricsMiddleware())
e.Use(identity.Middleware(identity.Config{Service: "file-service", Registerer: mgr.Registry()}))
// routes...
internal := e.Group("/internal/v1", identity.RequireService("internal.call"))
```

Credentials, checked in this order:

1. `X-Gateway-Identity`: HS256 compact JWS stamped by traefik-plugin (`identityAssertion: true`).
   Checked: signature, `kid` (active or previous key), `exp` with 30 s leeway, `method`, and
   `path_hash` against `X-Forwarded-Prefix + URL.Path`. When the header is present it decides,
   valid or not.
2. `Authorization: Bearer <token>`: RS256 client-credentials token of the operator realm (`infra`),
   `iss == IDENTITY_SERVICE_ISSUER`, `aud` contains `IDENTITY_SERVICE_AUDIENCE`. The principal is
   `azp`, its realm roles are the permission tags. Any other bearer counts as absent and logs
   `reason=service_token_rejected`.
3. `X-Internal-Token` (phase-6 bridge credential, any class, via `internalauth.Match`) while
   `IDENTITY_ACCEPT_BRIDGE` is not `false`: principal `bridge` with tags `internal.call`, `tenant.*`.

Modes (`GATEWAY_IDENTITY_MODE`):

| Mode | Behaviour |
|------|-----------|
| `off` (default) | No-op; bumping the library is inert |
| `shadow` | Verify, compare the assertion with the plain headers, log `gateway identity result=<..> reason=<..> claim=<..> path=<..>` for anything but agreement, count, always serve unchanged |
| `enforce` | Valid assertion: rewrite `X-App-Id`, `X-User-Id`, `X-User-Uid`, `X-User-Email`, `X-Is-Admin`, `X-User-Roles`, `X-User-Plan` from the claims (empty claim deletes the header). also `X-Auth-Scope` from the optional `scope` claim (deleted when absent). Service or bridge principal: `X-User-Uid`, `X-User-Email`, `X-Is-Admin`, `X-User-Roles`, `X-User-Plan` deleted, `X-User-Id` and `X-Auth-Scope` kept as sent for service principal tokens (deleted for bridge callers), `X-Is-Admin` answers 400 `impersonation_header`, `X-App-Id` outside the `tenant.<app>`/`tenant.*` tags answers 403 `tenant_not_allowed`. Nothing valid: 401 `{"status":"error","message":"gateway identity required"}` |

`OPTIONS` always passes. Health and metrics are served by go-server on the metrics port, outside
Echo, and are never affected. Metric: `gateway_identity_checks_total{service,result}` with result
`ok`, `missing`, `invalid`, `mismatch`, `service`, `bridge`.

Handlers: `identity.From(c)` returns `Identity{Kind user|anonymous|service|bridge, AppID, UserID,
UserUID, Email, Roles, IsAdmin, Plan, Service, Tags, RequestID}`; `Allows(tag)` is true for admin
users and principals holding the tag; `AllowsTenant(app)`. Route guards `RequireAdmin()`,
`Require(tag)`, `RequireService(tag)` act in enforce mode only. `identity.Enforced()` lets a
handler keep a legacy branch until enforcement.

Environment:

| Variable | Meaning |
|----------|---------|
| `GATEWAY_IDENTITY_MODE` | `off`, `shadow`, `enforce` |
| `GATEWAY_IDENTITY_KEYS` | Active key(s) `kid:base64url[,kid:base64url]` (Secret `gateway-identity-keys`, key `active`) |
| `GATEWAY_IDENTITY_KEYS_PREVIOUS` | Previous key, same format (key `previous`) |
| `IDENTITY_SERVICE_ISSUER` | `https://auth.internal.cloudfusion.tech/realms/infra` |
| `IDENTITY_SERVICE_JWKS_URL` | `http://keycloak-service.keycloak.svc:8080/realms/infra/protocol/openid-connect/certs` |
| `IDENTITY_SERVICE_AUDIENCE` | This service's name, e.g. `file-service` |
| `IDENTITY_ACCEPT_BRIDGE` | `false` retires the bridge fallback (default accepted) |

Callers (service principals):

```go
ts := identity.NewTokenSourceFromEnv("aud:file-service") // IDENTITY_TOKEN_URL, IDENTITY_CLIENT_ID, IDENTITY_CLIENT_SECRET; nil when unset
client := &http.Client{Transport: &identity.Transport{Base: &internalauth.Transport{}, Source: ts}}
```

`TokenSource` caches the token until `exp - max(60s, MinValidity)` (k8s-scheduler sets
`MinValidity` to the longest job deadline so each injected job token outlives its job), keeps using it until `exp` when Keycloak is
unreachable (logs `service_token_refresh_failed`), and requests at most one token per lifetime.
`identity.JWKS` (`NewJWKS(url)`, `Key(kid)`) is the realm key cache, also used by
conversion-status-service.

### Owner scope helpers

The gateway stamps `X-Auth-Scope: own|any` (signed claim `scope`). Shadow and off modes read the
header as sent. `identity.Caller(c)` returns `CallerUser`, `CallerService` (service principal or
bridge) or `CallerAnonymous`. `identity.Scope(c)` returns `ScopeOwn` or `ScopeAny`: a missing or
unknown value is `own`, except for a service principal without the header, which is `any`
(bridge callers are always `any` with no user; a principal token acts for a user by sending `X-User-Id` and `X-Auth-Scope: own`).
`identity.OwnerFilter(c)` returns `Filter{All, UserID}`: `All` for scope any, the verified
`X-User-Id` for own, and an empty filter for an anonymous caller (the service applies its own
anonymous-subject rules). The scope type is named `ScopeKind` because `Scope` is the function.

```go
func (h *Handler) ListScans(c echo.Context) error {
	f := identity.OwnerFilter(c)
	owner := ""
	if f.All {
		owner = c.QueryParam("user_id") // honored under scope any only
	} else if f.UserID != "" {
		owner = f.UserID // own: ignore any owner filter in the query
	}
	rows, err := h.store.ListScans(c.Request().Context(), appid.AppID(c), owner)
	...
}
```

Deprecated, removed by `api-alignment-closing-sweep` (authorization is decided at the gateway):
`RequireService`, `RequireAdmin`, `Allows`, `AllowsTenant`, `Identity.IsAdmin` and the
`internalauth` package.
