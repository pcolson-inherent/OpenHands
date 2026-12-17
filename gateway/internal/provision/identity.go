package provision

import (
	"fmt"
	"log/slog"
	"sort"
	"unicode"
	"unicode/utf8"
)

const (
	maxIssuer  = 2048
	maxSubject = 255 // OIDC Core: sub is at most 255 ASCII characters
)

// Identity is the part of the verified OIDC identity that provisioning needs,
// copied from the gateway's oidc.Identity (Issuer, Subject, Groups). Only the
// pair (Issuer, Subject) designates an account. There is deliberately no email
// or name field: the gateway stores neither, so they cannot be used to find,
// match or merge an account, and they cannot reach the storage.
//
// Every field is personal data. The type prints as a fixed placeholder with
// fmt and slog so that it cannot leak through a log line by accident.
type Identity struct {
	Issuer  string
	Subject string
	Groups  []string
}

const redacted = "[redacted identity]"

// String implements fmt.Stringer.
func (Identity) String() string { return redacted }

// GoString implements fmt.GoStringer (%#v).
func (Identity) GoString() string { return redacted }

// LogValue implements slog.LogValuer.
func (Identity) LogValue() slog.Value { return slog.StringValue(redacted) }

func (id Identity) validate() error {
	if err := validKey(id.Issuer, maxIssuer); err != nil {
		return fmt.Errorf("%w: issuer %s", ErrInvalidIdentity, err)
	}
	if err := validKey(id.Subject, maxSubject); err != nil {
		return fmt.Errorf("%w: subject %s", ErrInvalidIdentity, err)
	}
	return nil
}

// validKey checks a value that is compared exactly. It is never trimmed or
// rewritten: two distinct strings stay two distinct keys.
func validKey(s string, max int) error {
	switch {
	case s == "":
		return fmt.Errorf("is empty")
	case len(s) > max:
		return fmt.Errorf("is too long")
	case !utf8.ValidString(s):
		return fmt.Errorf("is not valid UTF-8")
	}
	blank := true
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("contains a control character")
		}
		if !unicode.IsSpace(r) {
			blank = false
		}
	}
	if blank {
		return fmt.Errorf("is blank")
	}
	return nil
}

// normalizeGroups returns the non-empty groups, deduplicated and sorted, so
// that equal memberships compare equal. Groups are not trimmed or case folded.
func normalizeGroups(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, g := range in {
		if g == "" || !utf8.ValidString(g) {
			continue
		}
		if _, dup := seen[g]; dup {
			continue
		}
		seen[g] = struct{}{}
		out = append(out, g)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}
