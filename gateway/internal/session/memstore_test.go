package session_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/session"
	"github.com/pcolson-inherent/openhands/gateway/internal/session/sessiontest"
)

func TestMemoryStoreHonoursTheStoreContract(t *testing.T) {
	sessiontest.RunStoreContract(t, func(*testing.T) session.Store { return session.NewMemoryStore(100) })
}

func TestMemoryStoreRefusesBeyondItsBound(t *testing.T) {
	s := session.NewMemoryStore(1)
	rec := func(id string) session.Record {
		return session.Record{ID: id, Key: "k" + id, ExpiresAt: time.Now().Add(time.Hour), LastSeenAt: time.Now()}
	}
	if err := s.Create(context.Background(), rec("1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(context.Background(), rec("2")); !errors.Is(err, session.ErrFull) {
		t.Fatalf("err = %v", err)
	}
}
