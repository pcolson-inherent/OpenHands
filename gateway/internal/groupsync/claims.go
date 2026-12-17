package groupsync

import (
	"fmt"
	"log/slog"
	"sort"
	"unicode"
	"unicode/utf8"
)

const (
	maxIssuerLen  = 2048
	maxSubjectLen = 255
	maxGroupIDLen = 1024
)

// VerifiedClaims is the part of a verified OIDC identity that group
// reconciliation needs, copied from the gateway's oidc.Identity (Issuer,
// Subject, Groups) after signature, issuer, audience, expiry and nonce checks
// have passed. It must never be built from a browser header, query parameter
// or body field.
//
// An account is designated only by the exact pair (Issuer, Subject), compared
// byte for byte. Email and display name are deliberately absent. Group ids are
// compared exactly too: they are never trimmed, lower-cased or pattern-matched.
//
// Every field is personal data. The type prints as a fixed placeholder with
// fmt and slog so it cannot leak through a log line by accident.
type VerifiedClaims struct {
	Issuer  string
	Subject string
	Groups  []string
}

const redactedClaims = "[redacted claims]"

// String implements fmt.Stringer.
func (VerifiedClaims) String() string { return redactedClaims }

// GoString implements fmt.GoStringer (%#v).
func (VerifiedClaims) GoString() string { return redactedClaims }

// LogValue implements slog.LogValuer.
func (VerifiedClaims) LogValue() slog.Value { return slog.StringValue(redactedClaims) }

func normalizeClaims(in VerifiedClaims) (VerifiedClaims, error) {
	if err := validExactKey(in.Issuer, maxIssuerLen); err != nil {
		return VerifiedClaims{}, fmt.Errorf("%w: issuer %s", ErrInvalidClaims, err)
	}
	if err := validExactKey(in.Subject, maxSubjectLen); err != nil {
		return VerifiedClaims{}, fmt.Errorf("%w: subject %s", ErrInvalidClaims, err)
	}
	return VerifiedClaims{
		Issuer:  in.Issuer,
		Subject: in.Subject,
		Groups:  normalizeGroups(in.Groups),
	}, nil
}

// validExactKey validates a value that is compared exactly. It is never
// trimmed or rewritten: two distinct strings stay two distinct keys.
func validExactKey(s string, max int) error {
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

// normalizeGroups drops malformed entries, deduplicates exact strings and
// sorts them so equal claim sets compare equal. It never trims or case-folds;
// an unknown or malformed group simply maps to nothing.
func normalizeGroups(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, g := range in {
		if validExactKey(g, maxGroupIDLen) != nil {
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
