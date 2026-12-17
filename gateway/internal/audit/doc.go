// Package audit is the append-only journal of access
// decisions and administration events of the managed mode (issue #27). It
// answers three questions: what was decided, for whom and where, and who may
// read that record.
//
// The package has no I/O of its own. Storage and authorisation are narrow
// interfaces (Appender, Querier, Purger, Authorizer, MembershipSource) that the
// durable store and the access layer of issue #12 plug into later. It defines
// no route, no migration and no network contract.
//
// What an event holds. Every field is typed and drawn from a closed or
// syntactically strict set: the server time, a random event id, the
// correlation id of the request, the gateway account (UUID) and the tenant
// (UUID), an operation from the access matrix, an allow or deny outcome, a
// reason code from the closed access.Reason set, the kind and UUID of the
// resource, and for a role change the previous and the new role. There is no
// message, no free text and no map: a prompt, a token, an e-mail address or an
// error string has nowhere to be written, and a value that does not fit its
// type is refused (ErrInvalidEntry) rather than stored.
//
// Server time. Callers cannot supply a time: Logger stamps the event with its
// own clock, in UTC, at microsecond precision.
//
// Reading. Reader.List answers one tenant at a time. The actor must hold the
// owner or admin role in that very tenant, checked by an Authorizer at every
// call (nothing is cached, so a demotion takes effect on the next read). A
// refusal returns ErrForbidden without data and is itself journaled in the
// tenant that was targeted, so the owners of a tenant can see who tried to read
// their journal. A successful read is journaled before any data is returned:
// if that trace cannot be written the read fails. Store results are checked
// again, and one event of another tenant fails the whole read (ErrIsolation).
//
// Retention. See Retention: a global period, configurable within bounds, that
// hides expired events from readers at once and lets Purge delete them.
package audit
