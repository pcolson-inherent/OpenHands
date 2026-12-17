package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"strconv"
	"strings"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Names of the managed authentication variables.
const (
	EnvAuthEnabled          = "GATEWAY_AUTH_ENABLED"
	EnvOIDCIssuerURL        = "GATEWAY_OIDC_ISSUER_URL"
	EnvOIDCClientID         = "GATEWAY_OIDC_CLIENT_ID"
	EnvOIDCClientSecret     = "GATEWAY_OIDC_CLIENT_SECRET"
	EnvPublicOrigin         = "GATEWAY_PUBLIC_ORIGIN"
	EnvAccountPolicy        = "GATEWAY_ACCOUNT_POLICY"
	EnvDatabaseURL          = "GATEWAY_DATABASE_URL"
	EnvSessionKey           = "GATEWAY_SESSION_KEY"
	EnvAuditRetentionDays   = "GATEWAY_AUDIT_RETENTION_DAYS"
	EnvGroupMappings        = "GATEWAY_GROUP_MAPPINGS"
	EnvGroupCreators        = "GATEWAY_GROUP_CREATORS"
	EnvMaxSessions          = "GATEWAY_MAX_SESSIONS"
	EnvMaxLoginTransactions = "GATEWAY_MAX_LOGIN_TRANSACTIONS"
	EnvDBMaxConns           = "GATEWAY_DB_MAX_CONNS"
	EnvLoginStartsPerPeer   = "GATEWAY_LOGIN_STARTS_PER_PEER"
	EnvLoginStartsTotal     = "GATEWAY_LOGIN_STARTS_TOTAL"

	// CallbackPath is where the gateway serves the OIDC callback. The
	// redirect URI registered in the provider is PublicOrigin + CallbackPath.
	CallbackPath = "/auth/callback"

	defaultDBMaxConns = 10
	minSessionKeySize = 32
	redacted          = "[redacted]"
)

// Secret holds a value that must never reach a log, an error or a response.
// Every formatting verb, slog and JSON render it as "[redacted]"; the only way
// to read it is Reveal.
type Secret struct{ value string }

// Reveal returns the secret. Call it only where the value is consumed.
func (s Secret) Reveal() string { return s.value }

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (Secret) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }

// Auth is the validated managed browser authentication configuration. It is
// only meaningful when Enabled is true.
type Auth struct {
	Enabled bool

	IssuerURL    string
	ClientID     string
	ClientSecret Secret
	// PublicOrigin is the normalized https origin browsers reach the gateway
	// at. It is the only origin allowed to send session-bound mutations.
	PublicOrigin   string
	RedirectURL    string
	Policy         provision.Policy
	AuditRetention audit.Retention
	GroupMappings  *groupsync.MappingTable   `json:"-"`
	GroupCreators  groups.CreationAuthorizer `json:"-"`

	DatabaseURL Secret
	// SessionKey holds the decoded key bytes shared by every replica.
	SessionKey Secret

	MaxSessions          int
	MaxLoginTransactions int
	DBMaxConns           int
	// Login budgets include OIDC defaults so validation precedes database access.
	LoginStartsPerPeer int
	LoginStartsTotal   int
}

func loadAuth(getenv func(string) string) (Auth, []error) {
	var errs []error
	fail := func(name string, err error) { errs = append(errs, fmt.Errorf("%s: %w", name, err)) }

	switch strings.TrimSpace(getenv(EnvAuthEnabled)) {
	case "", "false":
		return Auth{}, nil
	case "true":
	default:
		return Auth{}, []error{fmt.Errorf("%s: must be true or false", EnvAuthEnabled)}
	}

	a := Auth{Enabled: true, DBMaxConns: defaultDBMaxConns}
	var err error

	if a.IssuerURL, err = parseHTTPSURL(getenv(EnvOIDCIssuerURL)); err != nil {
		fail(EnvOIDCIssuerURL, err)
	}
	if a.ClientID = strings.TrimSpace(getenv(EnvOIDCClientID)); a.ClientID == "" {
		fail(EnvOIDCClientID, errors.New("is required"))
	}
	a.ClientSecret = Secret{strings.TrimSpace(getenv(EnvOIDCClientSecret))}

	if a.PublicOrigin, err = parseHTTPSOrigin(getenv(EnvPublicOrigin)); err != nil {
		fail(EnvPublicOrigin, err)
	} else {
		a.RedirectURL = a.PublicOrigin + CallbackPath
	}

	if a.Policy, err = provision.ParsePolicy(strings.TrimSpace(getenv(EnvAccountPolicy))); err != nil {
		if strings.TrimSpace(getenv(EnvAccountPolicy)) == "" {
			fail(EnvAccountPolicy, errors.New("is required: choose personal, groups or both"))
		} else {
			fail(EnvAccountPolicy, errors.New("must be exactly personal, groups or both"))
		}
	}

	if a.AuditRetention, err = audit.ParseRetentionDays(getenv(EnvAuditRetentionDays)); err != nil {
		fail(EnvAuditRetentionDays, errors.New("expected 30 to 3650 whole days"))
	}
	if raw := getenv(EnvGroupMappings); raw != "" {
		if a.GroupMappings, err = groupMappings(raw, a.IssuerURL); err != nil || a.Policy == provision.PolicyPersonal {
			fail(EnvGroupMappings, errors.New("expected unique [issuer, group, tenant UUID, role] entries for a group-enabled policy"))
		}
	}
	if a.GroupCreators, err = groupCreators(getenv(EnvGroupCreators), a.IssuerURL); err != nil {
		fail(EnvGroupCreators, err)
	}

	if dsn := strings.TrimSpace(getenv(EnvDatabaseURL)); dsn == "" {
		fail(EnvDatabaseURL, errors.New("is required"))
	} else {
		a.DatabaseURL = Secret{dsn}
	}

	if a.SessionKey, err = parseSessionKey(getenv(EnvSessionKey)); err != nil {
		fail(EnvSessionKey, err)
	}

	if a.MaxSessions, err = positiveInt(getenv(EnvMaxSessions), true, 0); err != nil {
		fail(EnvMaxSessions, err)
	}
	if a.MaxLoginTransactions, err = positiveInt(getenv(EnvMaxLoginTransactions), true, 0); err != nil {
		fail(EnvMaxLoginTransactions, err)
	}
	if a.DBMaxConns, err = positiveInt(getenv(EnvDBMaxConns), false, defaultDBMaxConns); err != nil {
		fail(EnvDBMaxConns, err)
	}
	if a.LoginStartsPerPeer, err = positiveInt(getenv(EnvLoginStartsPerPeer), false, oidc.DefaultLoginStartsPerPeer); err != nil {
		fail(EnvLoginStartsPerPeer, err)
	}
	if a.LoginStartsTotal, err = positiveInt(getenv(EnvLoginStartsTotal), false, oidc.DefaultLoginStartsTotal); err != nil {
		fail(EnvLoginStartsTotal, err)
	}
	if a.LoginStartsPerPeer > 0 && a.LoginStartsTotal > 0 && a.LoginStartsPerPeer > a.LoginStartsTotal {
		fail(EnvLoginStartsPerPeer, errors.New("must not exceed "+EnvLoginStartsTotal))
	}

	if len(errs) > 0 {
		return Auth{}, errs
	}
	return a, nil
}

// positiveInt parses a strictly positive integer. An empty value is an error
// when required and def otherwise.
func positiveInt(raw string, required bool, def int) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if required {
			return 0, errors.New("is required and must be a positive integer")
		}
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > math.MaxInt32 {
		return 0, errors.New("must be a positive integer")
	}
	return n, nil
}

// parseHTTPSURL accepts an absolute https URL without credentials, query or
// fragment. There is no plain http exception: the issuer is a remote trust
// anchor, also in development.
func parseHTTPSURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("is required")
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return "", errors.New("is not a valid URL")
	case u.Scheme != "https":
		return "", errors.New("must be an absolute https URL")
	case u.Hostname() == "":
		return "", errors.New("must include a host")
	case u.User != nil:
		return "", errors.New("must not embed credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return "", errors.New("must not include a query or fragment")
	}
	return raw, nil
}

// parseHTTPSOrigin accepts exactly scheme://host[:port] over https and returns
// it normalized (lower case host, default port removed).
func parseHTTPSOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("is required")
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return "", errors.New("is not a valid origin")
	case u.Scheme != "https":
		return "", errors.New("must be an https origin")
	case u.Hostname() == "" || strings.Contains(raw, "*"):
		return "", errors.New("must be a single host, wildcards are refused")
	case u.User != nil || u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return "", errors.New("must be scheme://host[:port] only, without path, query, fragment or credentials")
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	out := "https://" + host
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", errors.New("port must be between 1 and 65535")
		}
		if n != 443 {
			out += ":" + strconv.FormatUint(n, 10)
		}
	}
	return out, nil
}

func parseSessionKey(raw string) (Secret, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Secret{}, errors.New("is required")
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		if key, err = base64.RawStdEncoding.DecodeString(raw); err != nil {
			return Secret{}, errors.New("must be standard base64")
		}
	}
	if len(key) < minSessionKeySize {
		return Secret{}, fmt.Errorf("must decode to at least %d bytes", minSessionKeySize)
	}
	return Secret{string(key)}, nil
}

// Bind creation rights to both claims so changing realms cannot transfer a grant.
func groupCreators(raw, issuer string) (groups.CreationAuthorizer, error) {
	if raw == "" {
		return groups.DenyAllCreation{}, nil
	}
	var pairs [][]string
	invalid := errors.New("expected a JSON array of [issuer, subject] pairs for the configured issuer")
	if json.Unmarshal([]byte(raw), &pairs) != nil || pairs == nil {
		return nil, invalid
	}
	allow := groups.NewCreationAllowlist()
	for _, pair := range pairs {
		if len(pair) != 2 || pair[0] != issuer || strings.TrimSpace(pair[1]) == "" || strings.ContainsRune(pair[1], 0) {
			return nil, invalid
		}
		allow[groups.Identity{Issuer: issuer, Subject: pair[1]}] = struct{}{}
	}
	// Keep the subject list out of configuration diagnostics.
	return groups.CreationAuthorizerFunc(allow.AuthorizeGroupCreation), nil
}

func groupMappings(raw, issuer string) (*groupsync.MappingTable, error) {
	var rows [][]string
	if json.Unmarshal([]byte(raw), &rows) != nil || rows == nil {
		return nil, groupsync.ErrInvalidMapping
	}
	var mappings []groupsync.Mapping
	for _, row := range rows {
		if len(row) != 4 || row[0] != issuer {
			return nil, groupsync.ErrInvalidMapping
		}
		tid, err := tenant.Parse(row[2])
		if err != nil {
			return nil, groupsync.ErrInvalidMapping
		}
		mappings = append(mappings, groupsync.Mapping{Issuer: issuer, GroupID: row[1], TenantID: tid, MaxRole: access.Role(row[3])})
	}
	return groupsync.NewMappingTable(mappings...)
}
