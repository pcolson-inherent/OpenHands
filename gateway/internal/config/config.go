// Package config loads the gateway configuration from the environment.
//
// The configuration is the only source of the kagent destination: nothing a
// browser sends can select or influence it. Loading fails closed, there is no
// default kagent target and no fallback backend.
//
// # Managed browser authentication
//
// Login, sessions and account provisioning are off unless
// GATEWAY_AUTH_ENABLED=true. When they are on, every variable below is
// validated before any listener or database connection is opened, and the
// load fails with the name of each missing or invalid variable. Secrets are
// held in Secret values that render as "[redacted]" and error messages never
// echo a configured value.
//
//	GATEWAY_AUTH_ENABLED             true or false (default false)
//	GATEWAY_OIDC_ISSUER_URL          https URL of the realm, exactly the token "iss"
//	GATEWAY_OIDC_CLIENT_ID           OIDC client id (the sole audience of ID tokens)
//	GATEWAY_OIDC_CLIENT_SECRET       optional secret of a confidential client
//	GATEWAY_PUBLIC_ORIGIN            https origin browsers use, scheme://host[:port]
//	GATEWAY_ACCOUNT_POLICY           personal, groups or both (no default)
//	GATEWAY_GROUP_CREATORS           optional JSON array of [issuer, subject] pairs
//	GATEWAY_DATABASE_URL             PostgreSQL DSN (secret)
//	GATEWAY_SESSION_KEY              standard base64 of at least 32 random bytes (secret)
//	GATEWAY_MAX_SESSIONS             positive capacity of the shared session store
//	GATEWAY_MAX_LOGIN_TRANSACTIONS   positive capacity of pending logins
//	GATEWAY_DB_MAX_CONNS             optional positive pool size (default 10)
//	GATEWAY_LOGIN_STARTS_PER_PEER    optional positive per-minute budget per socket peer
//	GATEWAY_LOGIN_STARTS_TOTAL       optional positive per-minute budget per replica
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	// EnvKagentURL names the variable holding the kagent controller base URL.
	EnvKagentURL = "GATEWAY_KAGENT_URL"
	// EnvListenAddr names the variable holding the listen address.
	EnvListenAddr = "GATEWAY_LISTEN_ADDR"

	defaultListenAddr = ":8080"
)

// Config is a validated gateway configuration.
type Config struct {
	ListenAddr string
	KagentURL  *url.URL
	// Auth is the managed browser authentication. Its zero value is disabled.
	Auth Auth
}

// Load reads and validates the configuration. Error messages name the
// offending variable but never echo its value, which may carry a secret.
func Load(getenv func(string) string) (Config, error) {
	var errs []error

	listen := strings.TrimSpace(getenv(EnvListenAddr))
	if listen == "" {
		listen = defaultListenAddr
	}
	if err := validateListenAddr(listen); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", EnvListenAddr, err))
	}

	kagent, err := parseKagentURL(getenv(EnvKagentURL))
	if err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", EnvKagentURL, err))
	}

	auth, authErrs := loadAuth(getenv)
	errs = append(errs, authErrs...)

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return Config{ListenAddr: listen, KagentURL: kagent, Auth: auth}, nil
}

func validateListenAddr(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("must be host:port or :port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return errors.New("port must be a number between 0 and 65535")
	}
	return nil
}

func parseKagentURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("is required, the gateway has no default kagent target")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("is not a valid URL")
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, errors.New("must be an absolute http or https URL")
	case u.Hostname() == "":
		return nil, errors.New("must include a host")
	case u.User != nil:
		return nil, errors.New("must not embed credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return nil, errors.New("must not include a query or fragment")
	}
	return u, nil
}
