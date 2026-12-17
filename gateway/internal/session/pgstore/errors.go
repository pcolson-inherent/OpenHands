package pgstore

import "errors"

// SQLSTATE codes this package reacts to.
const (
	sqlUniqueViolation = "23505"
)

// sqlState returns the SQLSTATE of a driver error, or "". It reads it through
// the SQLState() method that pgx (*pgconn.PgError) and lib/pq style errors
// provide, so the package does not import a driver.
func sqlState(err error) string {
	var e interface{ SQLState() string }
	if errors.As(err, &e) {
		return e.SQLState()
	}
	return ""
}

func isUniqueViolation(err error) bool { return sqlState(err) == sqlUniqueViolation }

// advisory lock names, hashed by PostgreSQL to a 64 bit key.
const (
	lockSessions     = "openhands-gateway/pgstore/web_sessions"
	lockTransactions = "openhands-gateway/pgstore/oidc_login_transactions"
)
