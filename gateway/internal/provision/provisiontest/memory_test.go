package provisiontest_test

import (
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision/provisiontest"
)

func TestMemoryPassesTheStoreContract(t *testing.T) {
	provisiontest.RunStoreContract(t, func(*testing.T) provision.Store { return provisiontest.NewMemory() })
}
