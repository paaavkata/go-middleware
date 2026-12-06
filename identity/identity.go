// Package identity verifies who a request comes from: the Traefik gateway
// (signed X-Gateway-Identity assertion), a service principal (Keycloak
// client-credentials bearer from the operator realm).
//
// Register Middleware once on the Echo instance. GATEWAY_IDENTITY_MODE selects
// off (default, no-op), shadow (verify, compare with the plain headers, count,
// always serve) or enforce (rewrite the plain headers from the verified
// assertion, reject unauthenticated callers). Handlers read From(c) or keep
// reading the plain headers, which in enforce mode only the verifier writes.
package identity

import (
	"os"
	"strings"

	"github.com/labstack/echo/v4"
)

// Kind of caller.
type Kind string

const (
	KindAnonymous Kind = "anonymous"
	KindUser      Kind = "user"
	KindService   Kind = "service"
)

// Mode values of GATEWAY_IDENTITY_MODE.
const (
	ModeOff     = "off"
	ModeShadow  = "shadow"
	ModeEnforce = "enforce"
)

// Identity is the verified caller. The zero value (Kind "") means nothing was
// verified (mode off, or a missing/invalid credential in shadow mode).
type Identity struct {
	Kind      Kind
	AppID     string
	UserID    int64
	UserUID   string
	Email     string
	Roles     []string
	Plan      string
	Service   string   // principal name (client id)
	Tags      []string // permission tags of a service principal
	RequestID string
}

const contextKey = "identity.identity"

// From returns the identity Middleware verified for this request.
func From(c echo.Context) Identity {
	v, _ := c.Get(contextKey).(Identity)
	return v
}

// IsService reports whether the caller is a service principal.
func (i Identity) IsService() bool { return i.Kind == KindService }

// allowsTenant reports whether a service principal may act in app (tag
// tenant.<app> or tenant.*).
func (i Identity) allowsTenant(app string) bool {
	for _, t := range i.Tags {
		if t == "tenant.*" || t == "tenant."+app {
			return true
		}
	}
	return false
}

// Mode returns the effective GATEWAY_IDENTITY_MODE (off when unset or unknown).
func Mode() string {
	switch m := strings.ToLower(strings.TrimSpace(os.Getenv("GATEWAY_IDENTITY_MODE"))); m {
	case ModeShadow, ModeEnforce:
		return m
	}
	return ModeOff
}

// Enforced reports whether GATEWAY_IDENTITY_MODE is enforce. Handlers that keep
// a legacy branch until enforcement (file-service machine access) consult it.
func Enforced() bool { return Mode() == ModeEnforce }

func deny(c echo.Context, status int, msg string) error {
	return c.JSON(status, map[string]string{"status": "error", "message": msg})
}

// ScopeKind is how much of a resource collection the caller may see.
type ScopeKind string

const (
	ScopeOwn ScopeKind = "own"
	ScopeAny ScopeKind = "any"
)

// CallerKind classifies the caller for owner filtering.
type CallerKind string

const (
	CallerUser      CallerKind = "user"
	CallerService   CallerKind = "service"
	CallerAnonymous CallerKind = "anonymous"
)

// Filter is the owner restriction a service applies to its queries: All means
// no restriction, else only rows of UserID (empty UserID matches nobody).
type Filter struct {
	All    bool
	UserID string
}

// Caller returns the kind of caller. Without a verified identity (mode off or
// shadow) it is read from the plain headers: a user id means user.
func Caller(c echo.Context) CallerKind {
	switch From(c).Kind {
	case KindUser:
		return CallerUser
	case KindService:
		return CallerService
	case KindAnonymous:
		return CallerAnonymous
	}
	if c.Request().Header.Get(hUserID) != "" {
		return CallerUser
	}
	return CallerAnonymous
}

// Scope returns the caller's scope from X-Auth-Scope (rewritten from the signed
// claim in enforce mode). A service principal without the header gets any;
// everyone else, and any unknown value, gets own.
func Scope(c echo.Context) ScopeKind {
	v := c.Request().Header.Get(hScope)
	if v == "" && Caller(c) == CallerService {
		return ScopeAny
	}
	if v == string(ScopeAny) {
		return ScopeAny
	}
	return ScopeOwn
}

// OwnerFilter returns the owner restriction for the request: All for scope
// any, the verified X-User-Id for scope own, nothing for an anonymous caller.
func OwnerFilter(c echo.Context) Filter {
	if Caller(c) == CallerAnonymous {
		return Filter{}
	}
	if Scope(c) == ScopeAny {
		return Filter{All: true}
	}
	return Filter{UserID: c.Request().Header.Get(hUserID)}
}
