// Command gateway is the managed-mode gateway of Agent Canvas.
//
// Identity, tenant authorization and the kagent adapter are not all wired yet.
// Browser login, sessions and account provisioning exist but stay off unless
// GATEWAY_AUTH_ENABLED=true (see package config for every variable). Whatever
// the switch, the tenant authorizer, the agent catalog and the kagent check are
// httpapi.Unwired: readiness stays false and authenticated requests with a
// valid tenant ID fail at authorization until the adapters are connected.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/config"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/session"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Getenv, os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}

// overrides are test seams. The zero value is the production behavior.
type overrides struct {
	// httpClient replaces the OIDC discovery and token client, so a test can
	// trust the private CA of a fake provider.
	httpClient *http.Client
	// tuneSession adjusts the session manager configuration, for instance to
	// shorten its sweep and purge intervals.
	tuneSession func(*session.Config)
	// transactionPurgeInterval replaces the default of one minute.
	transactionPurgeInterval time.Duration
}

// run validates the configuration, then serves until ctx is cancelled. It
// returns before opening any listener when the configuration is invalid or,
// with managed authentication enabled, when the database is unreachable or its
// schema is not applied. onListening, when non-nil, receives the bound address.
func run(ctx context.Context, getenv func(string) string, stderr io.Writer, onListening func(net.Addr)) error {
	return runWith(ctx, getenv, stderr, onListening, overrides{})
}

func runWith(ctx context.Context, getenv func(string) string, stderr io.Writer, onListening func(net.Addr), ov overrides) error {
	cfg, err := config.Load(getenv)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))

	// cfg.KagentURL is consumed by the kagent adapter once the delegation
	// contract is validated. Until then nothing may reach kagent, and the
	// tenant authorizer and the catalog stay unwired: no business route can
	// succeed and readiness stays false.
	unwired := httpapi.Unwired{}
	deps := httpapi.Deps{
		Authenticator: unwired,
		Authorizer:    unwired,
		Catalog:       unwired,
		Checks:        map[string]httpapi.Checker{"identity": unwired, "tenants": unwired, "kagent": unwired},
		Logger:        logger,
	}

	var managed *managedStack
	if cfg.Auth.Enabled {
		// Everything below happens before the listener opens: any failure
		// stops the process with nothing served.
		managed, err = wireManaged(ctx, cfg.Auth, logger, ov)
		if err != nil {
			return err
		}
		defer managed.close()
		deps.Authenticator = managed.sessions
		deps.Checks["identity"] = managed
		logger.Info("managed authentication enabled",
			"issuer", cfg.Auth.IssuerURL, "origin", cfg.Auth.PublicOrigin, "policy", string(cfg.Auth.Policy))
	} else {
		logger.Info("managed authentication disabled, set GATEWAY_AUTH_ENABLED=true to enable it")
	}

	api, err := httpapi.New(deps)
	if err != nil {
		return err
	}
	handler := api
	if managed != nil {
		handler = managed.mount(api)
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	if onListening != nil {
		onListening(ln.Addr())
	}

	// Background maintenance runs for the life of the server and is stopped,
	// and awaited, only after the server stopped accepting requests.
	bg, stopBackground := context.WithCancel(context.Background())
	var background sync.WaitGroup
	defer func() {
		stopBackground()
		background.Wait()
	}()
	if managed != nil {
		managed.startBackground(bg, &background)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
