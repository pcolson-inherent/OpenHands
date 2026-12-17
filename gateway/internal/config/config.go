// Package config loads the gateway configuration from the environment.
//
// The configuration is the only source of the kagent destination: nothing a
// browser sends can select or influence it. Loading fails closed, there is no
// default kagent target and no fallback backend.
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

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return Config{ListenAddr: listen, KagentURL: kagent}, nil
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
