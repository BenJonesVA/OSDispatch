# OSDispatch

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-20-339933?logo=node.js&logoColor=white)](Dockerfile)
[![Docker Compose](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![Express](https://img.shields.io/badge/express-4.x-000000?logo=express&logoColor=white)](package.json)
[![Socket.io](https://img.shields.io/badge/socket.io-4.x-010101?logo=socket.io&logoColor=white)](package.json)

Real-time driver dispatch and tracking system. Drivers open a mobile webpage (no
native app), grant location permission, and stream their coordinates to a
dispatcher dashboard over Socket.io. Built with Express, Socket.io, Leaflet,
Postgres, and nginx, all run via Docker Compose.

## Screenshots

| | |
|---|---|
| **Sign in** — driver PIN / dispatcher password tabs | **Live dispatch dashboard** — fleet map with active driver markers |
| ![Driver sign-in](docs/screenshots/01-login-driver.png) | ![Dispatch dashboard](docs/screenshots/03-dispatch-dashboard.png) |
| **Driver check-in** — off shift / on shift | **Trip history** — replayable route with distance/speed stats |
| ![Driver off shift](docs/screenshots/06-driver-off-shift.png) | ![Trip history](docs/screenshots/05-history.png) |

<details>
<summary>More screenshots (dispatcher sign-in, driver on shift, manage drivers)</summary>

| | |
|---|---|
| ![Dispatcher sign-in](docs/screenshots/02-login-dispatcher.png) | ![Driver on shift](docs/screenshots/07-driver-on-shift.png) |
| ![Manage drivers](docs/screenshots/04-manage-drivers.png) | |

</details>

## Quick start

```bash
docker compose up -d
```

This pulls the prebuilt app image, `ghcr.io/benjonesva/osdispatch:latest`
(amd64 and arm64), so there is nothing to build locally.

Then open **http://localhost:3331** (nginx is the only published port; the
app and database are internal to the Docker network).

To update to the newest image:

```bash
docker compose pull && docker compose up -d
```

To run local code changes instead, build over the same tag, then start the
stack:

```bash
docker build -t ghcr.io/benjonesva/osdispatch:latest .
docker compose up -d
```

## Default credentials

The stack ships with two **placeholder** accounts, seeded automatically the
first time it boots (from `db/seed-users.example.json`, since no
`db/seed-users.json` exists yet):

| Role | Sign-in | Value |
|---|---|---|
| Driver | Driver code | `driver1` |
| Driver | PIN | `1234` |
| Dispatcher | Username | `dispatch1` |
| Dispatcher | Password | `change-me-dispatch` |

Sign in at `http://localhost:3331/login` — there's a **Driver** tab (code +
4-digit PIN) and a **Dispatcher** tab (username + password).

**Change these before using this anywhere but local testing.** Once logged in
as `dispatch1`, use **Manage Drivers** in the dispatch dashboard header to add
real driver accounts, reset PINs, or deactivate drivers — no rebuild required.
Dispatcher accounts are still managed via `db/seed-users.json` (see below);
there's no in-app UI for creating additional dispatchers in this version.

To replace the placeholder accounts with real ones from the start, create
`db/seed-users.json` (same shape as `db/seed-users.example.json` — driver
entries use `"pin"`, dispatcher entries use `"password"`), then uncomment the
`volumes` lines under `app` in `docker-compose.yml` and run
`docker compose up -d`. The file must be readable by the container's non-root
user (e.g. `chmod 644`). It is mounted at runtime and excluded from image
builds, so your credentials never end up in an image. The seed step only ever
creates missing accounts — it never overwrites a credential you've since
changed in the database.

## Roles

- **Driver** (`/driver`) — Start/End Shift toggle, streams GPS location every
  ~7s while on shift. Requires a driver login (code + PIN).
- **Dispatcher** (`/dispatch`) — live map with driver markers, breadcrumb
  trails, and per-driver distance/speed. Requires a dispatcher login
  (username + password). Includes a **Manage Drivers** page
  (`/dispatch/drivers`) for creating, editing, deactivating/reactivating
  drivers and resetting PINs, and a **Trip History** page
  (`/dispatch/history`) for replaying a driver's route over a date/time
  range, with distance/duration/speed summaries and flagged speeding events.

## Configuration

Copy `.env.example` to `.env` and adjust as needed:

- `HTTP_PORT` — host port nginx publishes (default `3331`).
- `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` — Postgres credentials.
- `SESSION_SECRET` — express-session signing secret; set a long random value
  outside of local testing.
- `UNITS` — `metric` (default) or `imperial`. Distance/speed are always
  computed and stored in km / km/h regardless of this setting; it only
  affects how the dispatch dashboard displays them.
- `SPEED_LIMIT_LOOKUP` — `true` (default) or `false`. When enabled, each ping
  is tagged with the posted speed limit for the nearest tagged road (see
  below); set to `false` to disable if the app container has no outbound
  internet access.
- `CARTO_API_KEY` — CARTO now requires an API key on requests to its basemap
  tiles (`basemaps.cartocdn.com`), which the dispatch and history map pages
  use for the base map. Get a free key from
  [carto.com/basemaps](https://carto.com/basemaps) and set it here; the
  server hands it to those pages via `/api/config` and they append it to the
  tile URL as `?api_key=...`. Leave blank to request tiles unauthenticated —
  CARTO may rate-limit or reject those requests.

## TLS / hostname

This nginx service terminates plain HTTP only — it's meant to sit behind a
separate TLS-terminating reverse proxy (e.g. Nginx Proxy Manager) that owns
the real hostname and certificate, and forwards to this stack's published
port. The app detects HTTPS via the `X-Forwarded-Proto` header (see
`nginx/default.conf`, which passes that header through rather than
overwriting it) and adjusts session cookies and HSTS accordingly — no app
config changes needed on this side when you add that proxy.

**Browsers block the geolocation prompt entirely on non-`localhost`,
non-HTTPS origins** — until a TLS-terminating proxy is actually in front of
this, `/driver` will not be able to request location from a real phone, no
matter what. `localhost` testing works either way.

## Known limitations

- **4-digit driver PINs** are a small keyspace (10,000 combinations). Login
  is rate-limited (10 attempts / 15 minutes per IP) to slow down brute-force
  guessing, but PINs are inherently weaker than passwords — treat driver
  accounts as lower-privilege by design.
- Driver "deletion" is a soft **deactivate**, not a hard delete — this
  preserves their historical `location_pings` rows (which reference the
  driver by foreign key) for reporting/audit.
- **Speed limits** are looked up from OpenStreetMap's public Overpass API —
  the nearest tagged road within 25m of each ping, cached to a ~111m grid and
  globally rate-limited to stay well under Overpass's fair-use policy. This
  means it's best-effort, not exhaustive: unmapped/untagged roads, cache
  misses under load, or an unreachable Overpass instance all just leave that
  ping's speed limit `null` rather than blocking or retrying aggressively.
  There's no OSM/Valhalla map-matching pipeline behind this — it's a nearby-
  way lookup, not routing.

## Project layout

```
dispatch tracker/
├── docker-compose.yml     # postgres + app + nginx
├── Dockerfile             # app image (node:20-alpine)
├── .github/workflows/     # builds and publishes the app image to GHCR
├── nginx/default.conf     # reverse proxy + WebSocket upgrade config
├── server.js              # Express + Socket.io + auth + telemetry
├── docs/screenshots/      # README screenshots
├── db/
│   ├── schema.sql         # idempotent schema, runs on every boot
│   ├── seed.js            # seeds users from seed-users.json (or the example)
│   └── seed-users.example.json
└── views/
    ├── login.html         # driver PIN / dispatcher password tabs
    ├── driver.html         # driver check-in page
    ├── dispatch.html       # dispatcher map dashboard
    ├── drivers.html        # driver management (dispatcher-only)
    └── history.html        # per-driver trip history, route replay + speeding events
```

## License

MIT — see [LICENSE](LICENSE).
