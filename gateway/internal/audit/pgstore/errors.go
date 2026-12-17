package pgstore

import "errors"

// SQLSTATE classes this package maps to audit sentinels.
const (
	sqlNotNullViolation = "23502"
	sqlUniqueViolation  = "23505"
	sqlCheckViolation   = "23514"
	// sqlInvalidParameterValue is what audit_purge_before() raises for a
	// cutoff younger than the minimum retention (migration 0028).
	sqlInvalidParameterValue = "22023"
)

// sqlState returns the SQLSTATE of a driver error, or "". It reads it through
// the SQLState() method that pgx (*pgconn.PgError) provides, so the package
// does not import a driver.
func sqlState(err error) string {
	var e interface{ SQLState() string }
	if errors.As(err, &e) {
		return e.SQLState()
	}
	return ""
}

// rejectedByTheSchema reports a value the table constraints refused: a check or
// not null violation, or a malformed value (class 22: out of range, invalid
// text representation).
func rejectedByTheSchema(err error) bool {
	switch s := sqlState(err); {
	case s == sqlNotNullViolation, s == sqlCheckViolation:
		return true
	case len(s) == 5 && s[:2] == "22":
		return true
	}
	return false
}
