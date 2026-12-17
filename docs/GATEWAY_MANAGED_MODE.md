# Managed mode (tenant gateway)

Managed mode is a separate way of running Canvas for deployments where every
execution goes through kagent behind the tenant gateway. It is **off by
default** and is selected only at build time:

```bash
VITE_GATEWAY_ENABLED=true npm run build
```

Any other value (unset, `false`, `1`, `TRUE`) keeps the local and Cloud Canvas
exactly as before. Managed mode never turns on by itself and never falls back to
the local mode: when the gateway is down or the session is gone, the screen says
so and nothing runs.

## What it serves

It replaces the local Canvas app with the gateway screens. It starts no local
backend probe, onboarding, pairing, DigitalOcean bridge, model lookup or
analytics.

| URL | Screen |
|---|---|
| `/` or `/spaces` | Redirects to the first space the gateway lists (the personal one) |
| `/spaces/:tenantId` | The space, or "unavailable" when the account cannot open it |

The URL is the only place the selected space lives. A reload, or a second tab,
restores exactly the space in its own URL without persisting account or space data in
`localStorage` or `sessionStorage`. The language preference can persist separately.
Managed builds use system fonts and do not request Google Fonts.

A space the account cannot open (removed, archived, never granted, malformed id)
gets one screen that shows no name, role or history. The same goes for an
expired session, which offers sign in and returns to the same URL.

When a tab regains focus, Canvas hides the previous account and spaces while
it refreshes access. It checks the session before and after the space list.
If the identity or CSRF token changes, Canvas discards the result and offers
a retry. The gateway authorizes each operation independently.

## Account and space isolation

Managed mode keeps nothing about an account in the browser and never mixes two
accounts or two spaces.

- **One backend, from the gateway only.** The backend registry ignores the
  `openhands-backends` and `openhands-active-backend` keys, the launcher and
  locked Cloud backends, `VITE_BACKEND_BASE_URL`, `VITE_SESSION_API_KEY`,
  `VITE_LOCK_TO_CLOUD`, `VITE_WORKING_DIR`, `VITE_AUTH_REQUIRED`, their
  injected window equivalents and `?backend=`/`?org=` links. Adding, editing,
  removing or selecting a backend does nothing, and no key is written. Local
  mode reads and writes all of these exactly as before.
- **Scoped by account and space.** While the gateway lists the space in the
  URL for the signed in account, the registry holds one backend whose id is
  `managed:<issuer>:<subject>:<tenant id>` (each part URI-encoded, so two
  scopes never collide). It has no host and no key. Every cache keyed by
  backend id is therefore keyed by account and space. While access is being
  checked, unavailable or refused, or the space is not listed, there is no
  backend at all.
- **Leaving a space** removes queries without observers at the time of the
  switch, except the access check. Still-observed queries follow the normal
  garbage collection schedule once detached. Backend keys isolate their data.
  The current managed workspace does not mount Canvas conversation caches.
- **Signing out** (after the gateway accepts it) clears the registry, every
  cached query and Canvas keys in `localStorage` and `sessionStorage`
  (`openhands-*`, `oh:*`, `conversation-state-*`, `pending-task-draft-*`,
  `conversation-draft-revision-*`, `archived-conversations`, `pinned-conversations`,
  `home-store` and `conversation-panel-preferences`).
  Language and unrelated applications’ keys survive. This storage cleanup
  leaves cookies and third-party analytics keys alone. A refused sign out clears nothing.
- **A lost session** (401, expiry) clears the same data, keeping only the
  access check the sign in screen still observes.
- **A different account** than the one the page showed (the session cookie
  was replaced in another tab) clears the same data and reloads the page, so
  nothing held in memory survives.
- **A new page load** removes those same keys before the app reads storage, so
  data left by an earlier session or another account is never shown.

## Gateway contract used

All calls are same origin, with the session cookie, at the origin root (they are
not prefixed by `VITE_BASE_PATH`). The serving reverse proxy must route
`/auth/*` and `/v1/*` to the gateway.

| Call | Use |
|---|---|
| `GET /auth/session` | Identity, `expires_at` and `csrf_token`; 401 means signed out |
| `GET /auth/login?return_to=<local path>` | Browser navigation to sign in |
| `POST /auth/logout` with `X-CSRF-Token` | Ends the session; 204, or 200 `{ "redirect": url }` to follow |
| `GET /v1/tenants` | `{ "tenants": [{ id, kind, name, role }], "can_create_group"?: true }`, personal space first |

A personal space has `name: null`; Canvas shows its own translated label. A
response that does not match the contract is treated as "gateway unavailable".

## Group management

A group space offers the controls its role allows. They only decide what is
shown: the gateway decides every write, and its refusal always wins.

| Control | Shown to | Call |
|---|---|---|
| Create a group | the account, only when `can_create_group` is `true` | `POST /v1/groups` `{ "name" }`, 201 |
| Rename | owner, admin | `PATCH /v1/groups/{id}` `{ "name" }`, 200 |
| Archive (asks to confirm) | owner | `DELETE /v1/groups/{id}`, 200 |
| Leave (asks to confirm) | every role except owner | `POST /v1/tenants/{id}/leave`, 204 |

Every write is same origin, uses the session cookie, sends the session's
`csrf_token` in `X-CSRF-Token` (the browser adds `Origin`) and never sends an
identity, a tenant or an id the client chose. A personal space has no controls.

**Group creation permission.** Creation is
allowed by an explicit capability, never inferred from a role or a group
membership. Canvas reads the top level boolean `can_create_group` of
`GET /v1/tenants`, from the same request that lists the spaces, so it is
refreshed with them. Only the JSON value `true` enables the button; absent,
`false`, `null`, a string or any other value hides it. The gateway must still
authorize `POST /v1/groups` itself (`GATEWAY_GROUP_CREATORS`, 403 otherwise).
The managed gateway declares the optional field in the OpenAPI SpaceList
schema. A group disappears from the list once archived. The group write
routes require registration behind the same Origin and CSRF middleware as
membership changes. The leave endpoint returns 409 for a synchronized-only
membership. A separate synchronized grant can preserve group access after a
manual membership ends.

After every success, and after a 401, 403, 404 or 409, Canvas revalidates the
whole access query (session and spaces) and shows what the gateway lists now.
A 403 or 404 shows the same refusal for a missing or inaccessible group.
A 409 with `synced_membership` explains that synchronization controls access.
Other conflicts show that the group changed. A successful leave confirms
removal of direct membership only. A name refusal (400 `invalid_name`) or an outage keeps the form open
and changes nothing. A 401 shows the sign in screen. Nothing is applied
locally, nothing is retried and there is no fallback.

After a creation Canvas opens the new space, and after an archive or a leave it
returns to the first listed space.

## Members

The add form starts with the reader role. Granting a stronger role requires
an explicit selection. A change to the set of assignable roles resets the
form. A failed submission keeps the account ID available for correction.

The space of a group the account owns or administers lists its members. The
gateway only serves the list to those two roles, so Canvas mounts it for them
alone (never in a personal space, never for a member or a reader) and never
requests it otherwise.

| Control | Call |
|---|---|
| List with effective role and manual/synchronized sources | `GET /v1/tenants/{id}/members` |
| Add by account UUID | `POST /v1/tenants/{id}/members` `{ "user_id", "role" }`, 201 |
| Change a role | `PATCH /v1/tenants/{id}/members/{user_id}` `{ "role" }`, 200 |
| Remove | `DELETE /v1/tenants/{id}/members/{user_id}`, 204 |
| Transfer ownership | `POST /v1/tenants/{id}/ownership-transfer` `{ "user_id" }`, 200 |

Each change asks for confirmation, reads the CSRF token from the live session
right before it is sent, and is not sent at all when that session belongs to
another account than the one the list was read for. The tenant and the acting
account are never part of a body. The gateway's refusals are shown by closed
reason, never with its own text.

The screen keeps what it shows in step with the gateway:

- The list is read for the account the space screen shows. A session of another
  account (changed in another tab) is refused before any list is requested, and
  the access is revalidated, which replaces the page until the new account's
  spaces are known. Rows are never kept across a group or an account change.
- A transfer revalidates access, because the former owner becomes an
  administrator: the archive control disappears and the notice says so.
- A refused change (403, 404, 409 other than the two explanatory ones, a
  failed CSRF or Origin check) revalidates access and shows "refused, access
  refreshed". The two explanatory refusals (`owner_must_transfer` and
  `synced_membership`) keep access as it is.
- A refused list read revalidates access once per account, group and role. If
  the gateway still lists the same role, the screen then shows "no access"
  instead of reading again, so a gateway that disagrees with itself never makes
  the page reload in a loop.
- A 401 revalidates access too, which shows the sign in screen.

## Not included yet

No kagent session exists at this stage: a space shows that execution is not
connected, and offers nothing to run.

## Browser regression test

From the repository root with npm dependencies installed, Go, Node and Docker
available, run the following commands.

```sh
npx --no-install playwright install chromium --only-shell
VITE_GATEWAY_ENABLED=true VITE_DO_NOT_TRACK=1 npm run build
cd gateway
GATEWAY_CANVAS_E2E=1 GATEWAY_PG_REQUIRED=1 go test -race -count=1 -run '^TestCanvasSpaceSelection$' ./cmd/gateway
```

The test serves the production build and gateway over loopback TLS, with a
disposable PostgreSQL database and a simulated OIDC issuer. Chromium signs
in and opens two spaces in separate tabs. Both selections survive a reload.
The test then leaves the group through the authenticated API, reloads the
former URL and verifies that both tabs lose the group name. The user then
creates and renames a group, adds a member, promotes them to admin, transfers
ownership and leaves. Finally the user archives a second group and signs out.
No model runs.
To record both tabs, set GATEWAY_VIDEO_DIR to an absolute, empty directory.
