package groupsynctest_test

import (
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync/groupsynctest"
)

func TestMemoryStoreContract(t *testing.T) {
	groupsynctest.RunStoreContract(t, func(t *testing.T) groupsynctest.Fixture {
		return groupsynctest.NewMemory()
	})
}
