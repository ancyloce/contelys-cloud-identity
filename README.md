# Identity

Identity is the Contelys Cloud **domain service** that owns **principals**, **sessions**, **admission**, **internal tokens**, **workload tokens**, and whole-principal **strict revocation**. It builds around an external **identity provider** (Keycloak) for credentials and login flows; it does not own organizations, roles, or per-resource authorization.

## Interfaces

### HTTP Endpoints

External routes are declared in [route-fragment.yaml](route-fragment.yaml) for **Edge** to publish on the external **listener**. Internal routes are reached through Edge's internal listener or loopback hop.

| Method & Path | Listener / Auth | Traffic Class | Purpose |
| --- | --- | --- | --- |
| `POST /api/identity/v1/registrations` | External, anonymous | `authentication` | Start principal registration |
| `GET /api/identity/v1/session/sign-in` | External, anonymous | `authentication` | Redirect browser to the identity provider sign-in flow |
| `GET /api/identity/v1/session/callback` | External, anonymous | `authentication` | Exchange OIDC authorization code and establish a session |
| `POST /api/identity/v1/session/sign-out` | External, internal token | `api` | End the session named by the caller's internal token |
| `GET /api/identity/v1/me` | External, internal token | `api` | Return the authenticated principal's profile |
| `GET /internal/v1/authentication` | Internal (Edge mTLS) | — | Authenticate a caller's credential, check admission, and issue an internal token and limit key |
| `GET /internal/v1/keys` | Internal | — | Serve the JWKS public key set for internal and workload tokens (available during startup replay) |
| `POST /internal/v1/workload-tokens` | Internal (deployable secret) | — | Issue a short-lived workload token scoped to one target deployable and operation set |
| `POST /internal/v1/principal-lookups` | Internal (workload token `lookUpPrincipals`) | — | Look up principals for another deployable |
| `POST /internal/v1/back-channel-logout` | Internal (Keycloak) | — | Receive OIDC back-channel logout notifications from Keycloak |
| `GET /livez`, `GET /readyz`, `GET /revision`, `GET /metrics` | Probes / Prometheus | — | Liveness, readiness, build revision, and Prometheus metrics |

Until startup revocation replay from Kafka finishes, all routes except `GET /internal/v1/keys` return `503`.

### Event Families

Identity produces the `identity.principal` **event family** via a transactional outbox (keyed by principal identifier) and reads it back at startup to re-apply revocations after a database restore.

| Direction | Topic | Event Types |
| --- | --- | --- |
| Produced (and replayed at startup) | `identity.principal` | `PrincipalRegistered`, `SessionEnded`, `PrincipalDisabled`, `PrincipalEnabled`, `PrincipalErased` |

### CLI & Operator Commands

The binary defaults to serving HTTPS, River background jobs, and the outbox relay in one process.

| Command | Purpose |
| --- | --- |
| `identity -config <file>` | Serve HTTPS endpoints, River jobs, and the outbox relay |
| `identity health -config <file>` | Probe the running instance's readiness endpoint (used by container `HEALTHCHECK`) |
| `identity disable -config <file> -principal <id> -reason <text> -operator <name>` | Record a strict revocation that disables a principal |
| `identity enable -config <file> -principal <id> -reason <text> -operator <name>` | Record an operation that re-enables a disabled principal |
| `identity erase -config <file> -principal <id> -reason <text> -operator <name>` | Record a strict revocation and erasure of a principal |

## Dependencies & Runtime

- **PostgreSQL**: Primary store (`pgx/v5`, `sqlc`, `goose` migrations under `internal/infrastructure/postgres/migrations/`) and River job queue for registration, cleanup, and **minimum authority version** fan-out.
- **Keycloak**: External identity provider (OIDC code exchange and Admin API); realm configuration, password blacklist, and custom `contelys` theme live in `realm/`.
- **Kafka**: Event publishing via `franz-go` and startup revocation replay on `identity.principal`.
- **Edge internal listener**: Used to install minimum authority versions on **registered domain services**.
- **Observability**: Prometheus metrics on `/metrics` with alert rules in [alerts/identity.rules.yaml](alerts/identity.rules.yaml); optional OTLP/HTTPS trace export.
- **Container image**: Built by [Dockerfile](Dockerfile) (`FROM scratch`, non-root `65532:65532`, port `8443`, default `-config /etc/identity/config.yaml`, `HEALTHCHECK` via `/identity health`).

## Configuration

Identity reads a single YAML file passed via `-config <file>`. Secrets are never passed in environment variables; every secret is referenced as a file path (`*_file` or PEM key path). See the `settings` struct in [cmd/identity/main.go](cmd/identity/main.go) for exact validation rules.

| Section | Purpose | Notes |
| --- | --- | --- |
| `listen` | HTTPS bind address (e.g. `:8443`) | Required |
| `tls` | Server `certificate`, `key`, and installation `authority` CA | Required; verifies mTLS client certificates |
| `database` | PostgreSQL `url` (without password) and `password_file` | Required; secret in file |
| `signing_keys` | Ed25519 signing keys (`internal`, `workload`) and `published` rotation public keys | Required; PEM key files |
| `application_origin` | Authoring app origin for sign-in redirects and callbacks | Required |
| `keycloak` | `public_url`, `internal_url`, `realm`, OIDC and Admin API client IDs and `*_secret_file` paths | Required; secrets in files |
| `kafka` | `brokers` list and `tls` flag | Required; uses `tls.authority` when `tls: true` |
| `edge` | `internal_url` of Edge's internal listener | Required |
| `access_files` | Directory of mounted access files (`access/<slug>.yaml`) | Required; read at startup |
| `secret_digests` | Map of deployable slug to SHA-256 hex digest(s) for workload-token auth | Supports two digests during rotation |
| `telemetry` | `collector_url` for OTLP/HTTPS spans | Optional; spans dropped if unset |

## Development & Verification

From the **parent repository** root (targets defined in [project.json](project.json)):

```sh
npx nx run identity:lint          # go vet, gofmt, layers/seams/comments tests, gitleaks (Docker)
npx nx run identity:test          # unit tests
npx nx run identity:build         # compile check
npx nx run identity:image         # build contelys/identity Docker image
npx nx run identity:contract-test # contract tests (depends on image; requires contracts/ mounted)
npx nx run identity:scenario-test # end-to-end Docker scenarios (depends on image)
```

Standalone inside this **sub-repository**:

```sh
GOWORK=off go test ./...
GOWORK=off go vet ./...
GOWORK=off go build -o /dev/null ./...
docker build --tag contelys/identity .
```

### Directory Layout

- `cmd/identity/` — Composition root, configuration loading, telemetry, and CLI entry points.
- `internal/interfaces/` — HTTP handlers (`httpapi`), operator CLI parsing (`commands`), and River workers (`jobs`).
- `internal/application/` — Use cases (`admission`, `principals`, `registration`, `revocation`, `signin`, `tokens`).
- `internal/domain/` — Domain models and invariants (`operations`, `principals`, `registrations`, `sessions`).
- `internal/infrastructure/` — PostgreSQL/sqlc, Keycloak client, Kafka events, Ed25519 signing, and authority-minimums client.
- `realm/` — Keycloak realm definition, password blacklist, and theme assets.
- `alerts/` — Prometheus alert rules and rule tests.
- `test/` — `layers`, `seams`, `comments`, `contract`, `scenario`, and test fixtures.

## Related Documents

Paths below resolve in a parent-repository checkout (some design and glossary files are not committed to this sub-repository):

- `contracts/openapi/identity/openapi.yaml` — OpenAPI contract for external and internal HTTP operations.
- `contracts/events/identity/` — Schemas for the `identity.principal` event family.
- `contracts/access/identity.yaml` — Workload-token access rules for Identity.
- `docs/LAYOUT.md` — Repository layout and Nx target conventions (parent repository).
- `GLOSSARY.md` — Canonical domain terminology (parent repository).
- `docs/DESIGN.md` — Detailed design for Identity (local working copy).
