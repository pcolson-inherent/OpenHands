package config_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/config"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestLoadReadsServerOwnedKagentTarget(t *testing.T) {
	cfg, err := config.Load(env(map[string]string{
		"GATEWAY_KAGENT_URL":  "http://kagent-controller.kagent.svc:8083/api",
		"GATEWAY_LISTEN_ADDR": "127.0.0.1:9090",
	}))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if got := cfg.KagentURL.String(); got != "http://kagent-controller.kagent.svc:8083/api" {
		t.Errorf("KagentURL = %q", got)
	}
	if cfg.ListenAddr != "127.0.0.1:9090" {
		t.Errorf("ListenAddr = %q", cfg.ListenAddr)
	}
}

func TestLoadDefaultsListenAddrButNeverTheKagentTarget(t *testing.T) {
	cfg, err := config.Load(env(map[string]string{"GATEWAY_KAGENT_URL": "https://kagent.internal"}))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want :8080", cfg.ListenAddr)
	}

	if _, err := config.Load(env(nil)); err == nil {
		t.Fatal("Load without GATEWAY_KAGENT_URL succeeded; there must be no default kagent target")
	}
}

func TestLoadRejectsInvalidConfigurationWithoutEchoingValues(t *testing.T) {
	cases := map[string]map[string]string{
		"blank kagent url":         {"GATEWAY_KAGENT_URL": "   "},
		"relative kagent url":      {"GATEWAY_KAGENT_URL": "/api"},
		"missing host":             {"GATEWAY_KAGENT_URL": "https:///api"},
		"unsupported scheme":       {"GATEWAY_KAGENT_URL": "ftp://kagent.internal"},
		"credentials in url":       {"GATEWAY_KAGENT_URL": "https://admin:s3cret@kagent.internal"},
		"query in url":             {"GATEWAY_KAGENT_URL": "https://kagent.internal/?token=s3cret"},
		"fragment in url":          {"GATEWAY_KAGENT_URL": "https://kagent.internal/#s3cret"},
		"unparseable url":          {"GATEWAY_KAGENT_URL": "https://kagent.internal:port/s3cret"},
		"listen addr without port": {"GATEWAY_KAGENT_URL": "https://kagent.internal", "GATEWAY_LISTEN_ADDR": "localhost"},
		"listen addr bad port":     {"GATEWAY_KAGENT_URL": "https://kagent.internal", "GATEWAY_LISTEN_ADDR": ":http"},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := config.Load(env(values))
			if err == nil {
				t.Fatal("Load succeeded, want error")
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("error leaks a configured value: %v", err)
			}
		})
	}
}

// managedEnv is a complete managed-authentication configuration. Tests derive
// from it and break one variable at a time.
func managedEnv(override map[string]string) map[string]string {
	values := map[string]string{
		"GATEWAY_KAGENT_URL":             "http://kagent.internal:8083",
		"GATEWAY_AUTH_ENABLED":           "true",
		"GATEWAY_OIDC_ISSUER_URL":        "https://sso.example/realms/openhands",
		"GATEWAY_OIDC_CLIENT_ID":         "openhands-gateway",
		"GATEWAY_PUBLIC_ORIGIN":          "https://canvas.example",
		"GATEWAY_ACCOUNT_POLICY":         "both",
		"GATEWAY_DATABASE_URL":           "postgres://gateway:db-s3cret@db.internal:5432/gateway",
		"GATEWAY_SESSION_KEY":            base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		"GATEWAY_MAX_SESSIONS":           "5000",
		"GATEWAY_MAX_LOGIN_TRANSACTIONS": "2000",
	}
	for k, v := range override {
		if v == "" {
			delete(values, k)
		} else {
			values[k] = v
		}
	}
	return values
}

func TestManagedAuthenticationIsDisabledUnlessExplicitlyEnabled(t *testing.T) {
	for name, values := range map[string]map[string]string{
		"unset":           {"GATEWAY_KAGENT_URL": "https://kagent.internal"},
		"false":           {"GATEWAY_KAGENT_URL": "https://kagent.internal", "GATEWAY_AUTH_ENABLED": "false"},
		"ignores details": {"GATEWAY_KAGENT_URL": "https://kagent.internal", "GATEWAY_OIDC_ISSUER_URL": "http://nope", "GATEWAY_ACCOUNT_POLICY": "x"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.Load(env(values))
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if cfg.Auth.Enabled {
				t.Fatal("managed authentication is enabled without GATEWAY_AUTH_ENABLED=true")
			}
		})
	}
}

func TestLoadReadsACompleteManagedConfiguration(t *testing.T) {
	cfg, err := config.Load(env(managedEnv(map[string]string{
		"GATEWAY_OIDC_CLIENT_SECRET":    "client-s3cret",
		"GATEWAY_DB_MAX_CONNS":          "25",
		"GATEWAY_LOGIN_STARTS_PER_PEER": "10",
		"GATEWAY_LOGIN_STARTS_TOTAL":    "100",
		"GATEWAY_PUBLIC_ORIGIN":         "https://Canvas.Example:443",
	})))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	a := cfg.Auth
	if !a.Enabled || a.IssuerURL != "https://sso.example/realms/openhands" || a.ClientID != "openhands-gateway" {
		t.Errorf("unexpected OIDC settings: %+v", a)
	}
	if a.PublicOrigin != "https://canvas.example" || a.RedirectURL != "https://canvas.example/auth/callback" {
		t.Errorf("origin %q redirect %q", a.PublicOrigin, a.RedirectURL)
	}
	if a.Policy != provision.PolicyBoth {
		t.Errorf("policy = %q", a.Policy)
	}
	if len(a.SessionKey.Reveal()) != 32 || a.DatabaseURL.Reveal() == "" || a.ClientSecret.Reveal() != "client-s3cret" {
		t.Errorf("secrets were not decoded")
	}
	if a.MaxSessions != 5000 || a.MaxLoginTransactions != 2000 || a.DBMaxConns != 25 ||
		a.LoginStartsPerPeer != 10 || a.LoginStartsTotal != 100 {
		t.Errorf("limits: %+v", a)
	}
}

func TestManagedDefaultsAreOnlyForNonSecretTuning(t *testing.T) {
	cfg, err := config.Load(env(managedEnv(nil)))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Auth.DBMaxConns != 10 || cfg.Auth.LoginStartsPerPeer != 60 || cfg.Auth.LoginStartsTotal != 800 {
		t.Errorf("defaults: %+v", cfg.Auth)
	}
}

func TestLoadRejectsIncompleteOrUnsafeManagedConfigurationWithoutEchoingValues(t *testing.T) {
	cases := map[string]map[string]string{
		"invalid switch":             {"GATEWAY_AUTH_ENABLED": "yes"},
		"missing issuer":             {"GATEWAY_OIDC_ISSUER_URL": ""},
		"http issuer":                {"GATEWAY_OIDC_ISSUER_URL": "http://sso.example/realms/x"},
		"loopback http issuer":       {"GATEWAY_OIDC_ISSUER_URL": "http://localhost:8080/realms/x"},
		"issuer credentials":         {"GATEWAY_OIDC_ISSUER_URL": "https://u:s3cret@sso.example/realms/x"},
		"issuer query":               {"GATEWAY_OIDC_ISSUER_URL": "https://sso.example/realms/x?s3cret=1"},
		"missing client id":          {"GATEWAY_OIDC_CLIENT_ID": ""},
		"missing origin":             {"GATEWAY_PUBLIC_ORIGIN": ""},
		"http origin":                {"GATEWAY_PUBLIC_ORIGIN": "http://canvas.example"},
		"loopback http origin":       {"GATEWAY_PUBLIC_ORIGIN": "http://localhost:3000"},
		"origin with path":           {"GATEWAY_PUBLIC_ORIGIN": "https://canvas.example/app"},
		"origin with trailing slash": {"GATEWAY_PUBLIC_ORIGIN": "https://canvas.example/"},
		"wildcard origin":            {"GATEWAY_PUBLIC_ORIGIN": "https://*.example"},
		"missing policy":             {"GATEWAY_ACCOUNT_POLICY": ""},
		"unknown policy":             {"GATEWAY_ACCOUNT_POLICY": "everyone"},
		"policy case":                {"GATEWAY_ACCOUNT_POLICY": "Both"},
		"missing database":           {"GATEWAY_DATABASE_URL": ""},
		"missing session key":        {"GATEWAY_SESSION_KEY": ""},
		"session key not base64":     {"GATEWAY_SESSION_KEY": "not base64 s3cret!"},
		"short session key":          {"GATEWAY_SESSION_KEY": base64.StdEncoding.EncodeToString([]byte("s3cret-short"))},
		"missing session limit":      {"GATEWAY_MAX_SESSIONS": ""},
		"zero session limit":         {"GATEWAY_MAX_SESSIONS": "0"},
		"negative session limit":     {"GATEWAY_MAX_SESSIONS": "-1"},
		"text session limit":         {"GATEWAY_MAX_SESSIONS": "many"},
		"missing login limit":        {"GATEWAY_MAX_LOGIN_TRANSACTIONS": ""},
		"zero login limit":           {"GATEWAY_MAX_LOGIN_TRANSACTIONS": "0"},
		"zero pool":                  {"GATEWAY_DB_MAX_CONNS": "0"},
		"zero per peer":              {"GATEWAY_LOGIN_STARTS_PER_PEER": "0"},
		"negative total":             {"GATEWAY_LOGIN_STARTS_TOTAL": "-5"},
		"per peer above total":       {"GATEWAY_LOGIN_STARTS_PER_PEER": "50", "GATEWAY_LOGIN_STARTS_TOTAL": "10"},
	}
	for name, override := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := config.Load(env(managedEnv(override)))
			if err == nil {
				t.Fatal("Load succeeded, want error")
			}
			for _, secret := range []string{"s3cret", "db-s3cret", "client-s3cret"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaks a configured value: %v", err)
				}
			}
		})
	}
}

func TestLoadReportsEveryMissingManagedVariableAtOnce(t *testing.T) {
	_, err := config.Load(env(map[string]string{
		"GATEWAY_KAGENT_URL":   "https://kagent.internal",
		"GATEWAY_AUTH_ENABLED": "true",
	}))
	if err == nil {
		t.Fatal("Load succeeded without any managed variable")
	}
	for _, name := range []string{
		"GATEWAY_OIDC_ISSUER_URL", "GATEWAY_OIDC_CLIENT_ID", "GATEWAY_PUBLIC_ORIGIN", "GATEWAY_ACCOUNT_POLICY",
		"GATEWAY_DATABASE_URL", "GATEWAY_SESSION_KEY", "GATEWAY_MAX_SESSIONS", "GATEWAY_MAX_LOGIN_TRANSACTIONS",
	} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
}

func TestSecretsNeverRenderInFormattedOutput(t *testing.T) {
	cfg, err := config.Load(env(managedEnv(map[string]string{"GATEWAY_OIDC_CLIENT_SECRET": "client-s3cret"})))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("config", "auth", cfg.Auth, "secret", cfg.Auth.ClientSecret)
	rendered := fmt.Sprintf("%v|%+v|%#v|%s|%s", cfg, cfg.Auth, cfg.Auth, cfg.Auth.DatabaseURL, logs.String())
	j, _ := json.Marshal(cfg.Auth)
	rendered += string(j)
	for _, secret := range []string{"s3cret", "client-s3cret", "db-s3cret"} {
		if strings.Contains(rendered, secret) {
			t.Errorf("a secret is rendered: %s", rendered)
		}
	}
	keyB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	if strings.Contains(rendered, keyB64) || strings.Contains(rendered, string(bytes.Repeat([]byte{7}, 32))) {
		t.Error("the session key is rendered")
	}
}

func TestBrowserOriginPorts(t *testing.T) {
	for port, suffix := range map[string]string{"0443": "", "008080": ":8080", "65536": "invalid", "0": "invalid"} {
		cfg, err := config.Load(env(managedEnv(map[string]string{"GATEWAY_PUBLIC_ORIGIN": "https://canvas.example:" + port})))
		if suffix == "invalid" {
			if err == nil {
				t.Errorf("accepted port %s", port)
			}
			continue
		}
		want := "https://canvas.example" + suffix
		if err != nil || cfg.Auth.PublicOrigin != want || cfg.Auth.RedirectURL != want+"/auth/callback" {
			t.Errorf("port %s: origin %q, err %v", port, cfg.Auth.PublicOrigin, err)
		}
	}
}

func TestGroupCreationRequiresAnExplicitIdentity(t *testing.T) {
	const issuer = "https://sso.example/realms/openhands"
	const key = "GATEWAY_GROUP_CREATORS"
	const subject = "private-subject"
	for _, tc := range []struct {
		raw            string
		valid, allowed bool
	}{
		{"", true, false}, {"[]", true, false},
		{`[["https://sso.example/realms/openhands","private-subject"]]`, true, true},
		{`[["https://other.example","private-subject"]]`, false, false},
		{`[["https://sso.example/realms/openhands",""]]`, false, false},
		{`[["private-subject"]]`, false, false},
		{`null`, false, false},
	} {
		cfg, err := config.Load(env(managedEnv(map[string]string{key: tc.raw})))
		if (err == nil) != tc.valid || strings.Contains(fmt.Sprint(err, cfg), subject) {
			t.Fatalf("invalid result or leaked subject for %q", tc.raw)
		}
		if err != nil {
			continue
		}
		check := cfg.Auth.GroupCreators.AuthorizeGroupCreation
		if (check(t.Context(), groups.Identity{Issuer: issuer, Subject: subject}) == nil) != tc.allowed {
			t.Errorf("wrong creation permission for %q", tc.raw)
		}
		if check(t.Context(), groups.Identity{Issuer: "https://other.example", Subject: subject}) == nil {
			t.Fatal("cross-issuer authorization")
		}
	}
}

func TestGroupMappingValidation(t *testing.T) {
	const row = `["https://sso.example/realms/openhands","sensitive-group","3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f","member"]`
	for _, raw := range []string{"null", "[[]]", "[" + row + "," + row + "]", "[" + strings.Replace(row, "member", "owner", 1) + "]", "[" + strings.Replace(row, "sso.example", "other.example", 1) + "]"} {
		_, err := config.Load(env(managedEnv(map[string]string{"GATEWAY_GROUP_MAPPINGS": raw})))
		if err == nil || strings.Contains(err.Error(), "sensitive-group") {
			t.Fatal("accepted or exposed invalid mapping")
		}
	}
}
