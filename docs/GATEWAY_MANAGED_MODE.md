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

**`can_create_group` contract (to be provided by the gateway).** Creation is
allowed by an explicit capability, never inferred from a role or a group
membership. Canvas reads the top level boolean `can_create_group` of
`GET /v1/tenants`, from the same request that lists the spaces, so it is
refreshed with them. Only the JSON value `true` enables the button; absent,
`false`, `null`, a string or any other value hides it. The gateway must still
authorize `POST /v1/groups` itself (`GATEWAY_GROUP_CREATORS`, 403 otherwise).
The field is not in `gateway/api/openapi.json` yet.

**Backend prerequisites.** At commits `e32a54e` (groups) and `9d9b890`
(memberships), the gateway mounts only the membership routes behind the session
and enforces `Origin` and `X-CSRF-Token` on them. The `/v1/groups` handler is
not mounted, does not check `Origin` or `X-CSRF-Token` and is not in the served
OpenAPI. Create, rename and archive therefore need that integration (session
middleware, the same `Origin` and CSRF checks as the membership routes,
OpenAPI entries, `can_create_group`) before they can work end to end. Leave
already matches the served contract.

After every success, and after a 401, 403, 404 or 409, Canvas revalidates the
whole access query (session and spaces) and shows what the gateway lists now.
A 403 or 404 is shown as "refused, access refreshed" and a 409 as "the group
changed", with no distinction between a missing group and one the account may
not open. A name refusal (400 `invalid_name`) or an outage keeps the form open
and changes nothing. A 401 shows the sign in screen. Nothing is applied
locally, nothing is retried and there is no fallback.

After a creation Canvas opens the new space, and after an archive or a leave it
returns to the first listed space. Members, roles and ownership transfer are not
part of this screen.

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
former URL, checks that the name is absent and signs out. No model runs.
To record both tabs, set GATEWAY_VIDEO_DIR to an absolute, empty directory.
