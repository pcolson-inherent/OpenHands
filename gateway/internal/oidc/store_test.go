package oidc

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMemoryStoreTakeIsSingleUseUnderConcurrency(t *testing.T) {
	now := time.Now()
	s := NewMemoryStore(func() time.Time { return now }, 100)
	ctx := context.Background()
	if err := s.Save(ctx, "k", Transaction{Nonce: "n", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}

	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if tx, err := s.Take(ctx, "k"); err == nil {
				if tx.Nonce != "n" {
					t.Errorf("wrong transaction %+v", tx)
				}
				wins.Add(1)
			} else if !errors.Is(err, ErrTransactionNotFound) {
				t.Errorf("unexpected error %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d callers consumed the same transaction, want exactly 1", wins.Load())
	}
}

func TestMemoryStoreDropsExpiredAndBoundsMemory(t *testing.T) {
	now := time.Now()
	s := NewMemoryStore(func() time.Time { return now }, 2)
	ctx := context.Background()
	for _, k := range []string{"a", "b"} {
		if err := s.Save(ctx, k, Transaction{ExpiresAt: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Save(ctx, "c", Transaction{ExpiresAt: now.Add(time.Minute)}); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("Save beyond capacity = %v, want ErrStoreFull", err)
	}

	now = now.Add(2 * time.Minute) // everything expired: space is reclaimed
	if err := s.Save(ctx, "c", Transaction{ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatalf("Save after expiry: %v", err)
	}
	if _, err := s.Take(ctx, "a"); !errors.Is(err, ErrTransactionNotFound) {
		t.Fatalf("expired entry still served: %v", err)
	}
}
