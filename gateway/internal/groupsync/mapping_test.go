package groupsync_test

import (
	"errors"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func TestMappingTableMatchesExactIssuerAndGroupAndRejectsOwner(t *testing.T) {
	tA := mustTenant(t, tenantAID)
	valid := groupsync.Mapping{Issuer: issuer, GroupID: "/platform/admins", TenantID: tA, MaxRole: access.RoleAdmin}
	table, err := groupsync.NewMappingTable(valid)
	if err != nil {
		t.Fatal(err)
	}
	if table.Len() != 1 {
		t.Fatalf("len = %d, want 1", table.Len())
	}
	got, ok := table.Lookup(issuer, "/platform/admins")
	if !ok || got != valid {
		t.Fatalf("Lookup exact = %#v ok=%v, want %#v", got, ok, valid)
	}
	for _, tc := range []struct{ issuer, group string }{
		{otherIssuer, "/platform/admins"},
		{issuer, "/platform/admin"},
		{issuer, "/platform/admins "},
		{issuer, " /platform/admins"},
		{issuer, "/Platform/admins"},
	} {
		if _, ok := table.Lookup(tc.issuer, tc.group); ok {
			t.Errorf("Lookup(%q, %q) matched, want exact match only", tc.issuer, tc.group)
		}
	}

	for name, entry := range map[string]groupsync.Mapping{
		"owner ceiling": {
			Issuer: issuer, GroupID: "/platform/owners", TenantID: tA, MaxRole: access.RoleOwner,
		},
		"unknown role": {
			Issuer: issuer, GroupID: "/platform/unknown", TenantID: tA, MaxRole: access.Role("superuser"),
		},
		"empty role": {
			Issuer: issuer, GroupID: "/platform/empty", TenantID: tA, MaxRole: "",
		},
		"blank issuer": {
			Issuer: "  ", GroupID: "/platform/admins", TenantID: tA, MaxRole: access.RoleMember,
		},
		"blank group": {
			Issuer: issuer, GroupID: " ", TenantID: tA, MaxRole: access.RoleMember,
		},
		"zero tenant": {
			Issuer: issuer, GroupID: "/platform/zero", TenantID: tenant.ID{}, MaxRole: access.RoleMember,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := groupsync.NewMappingTable(entry); !errors.Is(err, groupsync.ErrInvalidMapping) {
				t.Fatalf("err = %v, want ErrInvalidMapping", err)
			}
		})
	}

	if _, err := groupsync.NewMappingTable(valid, valid); !errors.Is(err, groupsync.ErrInvalidMapping) {
		t.Fatalf("duplicate mapping err = %v, want ErrInvalidMapping", err)
	}
}

func TestCanSyncRoleExcludesOwner(t *testing.T) {
	for _, role := range []access.Role{access.RoleAdmin, access.RoleMember, access.RoleReader} {
		if !groupsync.CanSyncRole(role) {
			t.Errorf("CanSyncRole(%q) = false, want true", role)
		}
	}
	for _, role := range []access.Role{access.RoleOwner, "", "superuser"} {
		if groupsync.CanSyncRole(role) {
			t.Errorf("CanSyncRole(%q) = true, want false", role)
		}
	}
}
