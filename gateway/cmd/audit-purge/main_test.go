package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
)

const secretPassword = "s3cr3t-p4ssw0rd"

var (
	fixedNow = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	dsnFor   = "postgres://purger:" + secretPassword + "@db.internal:5432/gateway"
)

func env(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

// fakeStore records what the command asked of the database.
type fakeStore struct {
	dbTime     time.Time
	timeErr    error
	purgeErr   error
	deleted    int64
	cutoffs    []time.Time
	closed     bool
	purgeCalls int
}

func (f *fakeStore) DatabaseTime(context.Context) (time.Time, error) { return f.dbTime, f.timeErr }

func (f *fakeStore) DeleteBefore(_ context.Context, cutoff time.Time) (int64, error) {
	f.purgeCalls++
	f.cutoffs = append(f.cutoffs, cutoff)
	return f.deleted, f.purgeErr
}

func (f *fakeStore) Close() error { f.closed = true; return nil }

type harness struct {
	store      *fakeStore
	opened     int
	openErr    error
	openedWith string
	stderr     bytes.Buffer
}

func (h *harness) run(ctx context.Context, getenv func(string) string) int {
	return run(ctx, getenv, &h.stderr, deps{
		now: func() time.Time { return fixedNow },
		open: func(_ context.Context, dsn string) (store, error) {
			h.opened++
			h.openedWith = dsn
			if h.openErr != nil {
				return nil, h.openErr
			}
			return h.store, nil
		},
	})
}

func newHarness() *harness { return &harness{store: &fakeStore{dbTime: fixedNow}} }

func TestConfigurationErrorsStopBeforeAnyConnection(t *testing.T) {
	cases := map[string]func(string) string{
		"missing DSN":             env(),
		"blank DSN":               env(envPurgeDSN, "  "),
		"retention below 30":      env(envPurgeDSN, dsnFor, "GATEWAY_AUDIT_RETENTION_DAYS", "29"),
		"retention not a number":  env(envPurgeDSN, dsnFor, "GATEWAY_AUDIT_RETENTION_DAYS", "a year"),
		"retention above 3650":    env(envPurgeDSN, dsnFor, "GATEWAY_AUDIT_RETENTION_DAYS", "3651"),
		"the gateway's own login": env(envPurgeDSN, dsnFor, "GATEWAY_DATABASE_URL", dsnFor),
		"unparsable DSN":          env(envPurgeDSN, "postgres://purger:"+secretPassword+"@[bad"),
	}
	for name, getenv := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness()

			code := h.run(context.Background(), getenv)

			if code != exitConfig {
				t.Errorf("exit %d, want %d", code, exitConfig)
			}
			if h.opened != 0 {
				t.Error("the database was opened with an invalid configuration")
			}
			if strings.Contains(h.stderr.String(), secretPassword) {
				t.Errorf("the DSN leaked: %s", h.stderr.String())
			}
		})
	}
}

func TestPurgeUsesTheGatewayRetentionVariable(t *testing.T) {
	for name, tc := range map[string]struct {
		days string
		want time.Duration
	}{
		"unset means the default of 365 days": {"", 365 * 24 * time.Hour},
		"the minimum of 30 days":              {"30", 30 * 24 * time.Hour},
		"a custom period":                     {" 90 ", 90 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness()
			h.store.deleted = 7

			code := h.run(context.Background(), env(envPurgeDSN, dsnFor, "GATEWAY_AUDIT_RETENTION_DAYS", tc.days))

			if code != exitOK || h.opened != 1 || !h.store.closed {
				t.Fatalf("exit %d, opened %d, closed %v; stderr: %s", code, h.opened, h.store.closed, h.stderr.String())
			}
			if h.openedWith != dsnFor {
				t.Error("the command did not connect with its own DSN")
			}
			if want := fixedNow.Add(-tc.want); len(h.store.cutoffs) != 1 || !h.store.cutoffs[0].Equal(want) {
				t.Errorf("cutoffs %v, want [%v]", h.store.cutoffs, want)
			}
			if out := h.stderr.String(); !strings.Contains(out, "deleted=7") || strings.Contains(out, secretPassword) {
				t.Errorf("unexpected report: %s", out)
			}
		})
	}
}

// The cutoff must never be ahead of the clock the database applies its floor
// with, and a clock too far off is no basis to delete anything.
func TestPurgeChecksTheClockAgainstTheDatabase(t *testing.T) {
	retention := 30 * 24 * time.Hour
	for name, tc := range map[string]struct {
		dbOffset   time.Duration // database clock minus this host's clock
		wantExit   int
		wantCutoff time.Time
	}{
		"in step":                          {0, exitOK, fixedNow.Add(-retention)},
		"database a little behind":         {-20 * time.Second, exitOK, fixedNow.Add(-20 * time.Second).Add(-retention)},
		"database a little ahead":          {20 * time.Second, exitOK, fixedNow.Add(-retention)},
		"database far behind this host":    {-2 * time.Minute, exitFailure, time.Time{}},
		"database far ahead of this host":  {2 * time.Minute, exitFailure, time.Time{}},
		"exactly at the tolerance, behind": {-maxClockSkew, exitOK, fixedNow.Add(-maxClockSkew).Add(-retention)},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness()
			h.store.dbTime = fixedNow.Add(tc.dbOffset)

			code := h.run(context.Background(), env(envPurgeDSN, dsnFor, "GATEWAY_AUDIT_RETENTION_DAYS", "30"))

			if code != tc.wantExit {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tc.wantExit, h.stderr.String())
			}
			if tc.wantExit != exitOK {
				if h.store.purgeCalls != 0 {
					t.Error("events were purged on a clock that disagrees with the database")
				}
				if !strings.Contains(h.stderr.String(), "clock") {
					t.Errorf("the failure does not mention the clock: %s", h.stderr.String())
				}
				return
			}
			if len(h.store.cutoffs) != 1 || !h.store.cutoffs[0].Equal(tc.wantCutoff) {
				t.Errorf("cutoffs %v, want [%v]", h.store.cutoffs, tc.wantCutoff)
			}
		})
	}
}

func TestFailuresAreReportedWithoutLeakingTheSecret(t *testing.T) {
	leak := fmt.Errorf("dial postgres://purger:%s@db.internal:5432/gateway: connection refused driver-canary", secretPassword)
	for name, tc := range map[string]struct {
		mutate  func(*harness)
		wantMsg string
	}{
		"cannot connect": {func(h *harness) { h.openErr = leak }, "connect"},
		"clock query fails": {func(h *harness) {
			h.store.timeErr = leak
		}, "clock"},
		"database refuses the cutoff": {func(h *harness) {
			h.store.purgeErr = fmt.Errorf("pgstore: %w", audit.ErrInvalidRetention)
		}, "refused"},
		"purge fails": {func(h *harness) {
			h.store.purgeErr = fmt.Errorf("%w: %w", audit.ErrUnavailable, leak)
		}, "failed"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness()
			tc.mutate(h)

			code := h.run(context.Background(), env(envPurgeDSN, dsnFor))

			out := h.stderr.String()
			if strings.Contains(out, "driver-canary") {
				t.Error("raw driver diagnostic leaked")
			}
			if code != exitFailure {
				t.Errorf("exit %d, want %d", code, exitFailure)
			}
			if strings.Contains(out, secretPassword) {
				t.Errorf("the password reached the output: %s", out)
			}
			if !strings.Contains(out, tc.wantMsg) {
				t.Errorf("output lacks %q: %s", tc.wantMsg, out)
			}
			if h.opened == 1 && h.openErr == nil && !h.store.closed {
				t.Error("the connection was not closed")
			}
		})
	}
}

func TestACancelledRunStopsCleanly(t *testing.T) {
	h := newHarness()
	h.store.purgeErr = fmt.Errorf("%w: %w", audit.ErrUnavailable, context.Canceled)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	code := h.run(ctx, env(envPurgeDSN, dsnFor))

	if code != exitFailure || !strings.Contains(h.stderr.String(), "interrupted") {
		t.Fatalf("exit %d, stderr: %s", code, h.stderr.String())
	}
}

func TestNoErrorIsSwallowed(t *testing.T) {
	h := newHarness()
	h.store.purgeErr = errors.New("boom")

	if code := h.run(context.Background(), env(envPurgeDSN, dsnFor)); code != exitFailure {
		t.Fatalf("exit %d, want %d", code, exitFailure)
	}
}
