package config_test

import (
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/config"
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
