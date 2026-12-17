package audittest_test

import (
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit/audittest"
)

func TestMemoryStoreHonoursTheStoreContract(t *testing.T) {
	audittest.RunStoreSuite(t, func(testing.TB) audittest.Store { return audittest.NewMemoryStore() })
}
