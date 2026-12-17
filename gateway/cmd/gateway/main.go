// Command gateway is the managed-mode gateway of Agent Canvas.
//
// This lot ships the HTTP contract and the fail-closed skeleton. Identity,
// tenant authorization and the kagent adapter are not implemented yet, so they
// are wired to httpapi.Unwired: probes work, readiness stays false and every
// business route answers 503.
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
	"syscall"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/config"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Getenv, os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}

// run validates the configuration, then serves until ctx is cancelled. It
// returns before opening any listener when the configuration is invalid.
// onListening, when non-nil, receives the bound address.
func run(ctx context.Context, getenv func(string) string, stderr io.Writer, onListening func(net.Addr)) error {
	cfg, err := config.Load(getenv)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	// cfg.KagentURL is consumed by the kagent adapter once the delegation
	// contract is validated. Until then nothing may reach kagent.
	unwired := httpapi.Unwired{}
	handler, err := httpapi.New(httpapi.Deps{
		Authenticator: unwired,
		Authorizer:    unwired,
		Catalog:       unwired,
		Checks:        map[string]httpapi.Checker{"identity": unwired, "tenants": unwired, "kagent": unwired},
		Logger:        slog.New(slog.NewTextHandler(stderr, nil)),
	})
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	if onListening != nil {
		onListening(ln.Addr())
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
