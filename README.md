# mcp-cve

An [MCP](https://modelcontextprotocol.io) server that gives AI agents a local, queryable copy of public vulnerability data and lets each agent watch the products it cares about.

It combines four sources:

| Source | What it adds | How it is fetched |
|--------|--------------|-------------------|
| [NVD](https://nvd.nist.gov/developers/vulnerabilities) | CVE records: description, CVSS severity, CPE configurations | full load once, then hourly incremental sync |
| [OSV](https://osv.dev) | package advisories (GitHub GHSA, PYSEC, Go, RustSec …) with affected version ranges, including advisories that have no CVE yet | per-ecosystem incremental sync, hourly |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | whether a CVE is known to be exploited in the wild, with the remediation due date | whole catalog every 6 hours |
| [FIRST EPSS](https://www.first.org/epss/) | probability of exploitation in the next 30 days | on demand, cached for a day |

Everything an agent asks for is answered from the local database. External APIs are only contacted by the background syncers and, for EPSS, when a result needs a score that isn't cached.

## MCP tools

The MCP endpoint is `/mcp` (streamable HTTP). Every request needs an agent bearer token (see [Authentication](#authentication)).

| Tool | Purpose |
|------|---------|
| `get_cve` | One vulnerability by CVE ID (`CVE-2024-12345`) or OSV ID (`GHSA-…`, `PYSEC-…`, `GO-…`; case-insensitive). Returns the NVD record, the OSV advisories for the same issue with affected ranges and fixed versions, the KEV entry and the EPSS score. |
| `search_cves` | NVD CVEs by keyword, severity, vendor/product CPE substring or publication date; `known_exploited=true` keeps only KEV entries. Paginated. |
| `recent_cves` | CVEs published or modified in the last N hours (max 168). |
| `search_advisories` | OSV advisories by package (`litellm`, `pypi/litellm`), ecosystem, keyword, severity or date; `affects_version` keeps only advisories whose ranges include that version of the package. Paginated. |
| `watch_product` | Subscribe to new vulnerabilities for a vendor or product; returns a `watch_id`. |
| `unwatch_product`, `list_watches` | Manage the calling agent's watches. |
| `get_watch_hits` | Unseen vulnerabilities that matched the agent's watches, enriched with KEV and EPSS. Options: `affects_version` (+ `include_unknown`), `sort=risk`, `mark_seen`. |
| `get_sync_status` | State of every source (NVD, each OSV ecosystem, KEV) and record counts. |

There is also an MCP resource, `cve://watches/{actorID}`. A client that subscribes to it gets `notifications/resources/updated` when a new hit is recorded. The notification only reaches a live session and does not survive a server restart, so agents should still poll `get_watch_hits`.

### How watches match

A watch is a single string, such as `openssl`, `apache struts`, `berriai:litellm` or `pypi/litellm`.

- **NVD CVEs** match when the string is a case-insensitive substring of a CPE `vendor product` pair. `openssl` therefore also matches `lua-openssl`, and `curl` also matches `libcurl`.
- **OSV advisories** match on package names. The product part of the string (after the last `:`, with spaces turned into `-`) must equal the package name or one of its `/`-separated segments. So `litellm` matches `pypi/litellm`, and `gin` matches `go/github.com/gin-gonic/gin`, but `redis` does not match `pypi/types-redis`. Write `ecosystem/name` (for example `pypi/litellm`) to match exactly one package.
- A watch only gets hits for vulnerabilities **published after the watch was created**. History is available through the search tools.
- **One issue produces one hit.** A GHSA advisory, its PYSEC twin and the CVE they alias are linked through their aliases, and only the first of them to arrive is recorded. `related` in the hit lists the other IDs.

### Version checks

`affects_version` evaluates OSV `SEMVER` and `ECOSYSTEM` ranges (`introduced`, `fixed`, `last_affected`, `limit`) and explicit version lists. For each hit the verdict is:

- `yes`: some advisory for the issue includes the version;
- `no`: the advisories have ranges and none of them includes it;
- `unknown`: there is nothing to evaluate. This covers NVD-only CVEs (CPE configurations are not stored as ranges) and `GIT` ranges.

`include_unknown` (default `true`) decides whether `unknown` hits are returned. With `mark_seen`, only the hits that are returned are marked, so a filtered call never hides the rest.

The version comparison is approximate and ecosystem-agnostic: numeric segments compare as numbers, pre-release markers (`dev`, `a`, `b`, `rc`) sort before the release, and `post` sorts after it. That is correct for SemVer, PEP 440, Go and Cargo versions in practice. Treat the verdict as a hint.

## Data sources in detail

### NVD

The first start pages through the whole NVD catalogue (more than 300k CVEs). Without an API key NVD allows 5 requests per 30 s, so the initial load takes several hours; with `NVD_API_KEY` it is much faster. The position is saved after every page, so a restart resumes the load instead of starting over. A failed load is retried every hour. Once the full load has finished, an hourly incremental sync fetches CVEs modified since the previous run.

### OSV

OSV records come from the public data bucket `osv-vulnerabilities.storage.googleapis.com`, not from `api.osv.dev`: the API cannot list everything modified since a given time, and the bucket can. For each ecosystem in `OSV_ECOSYSTEMS` the syncer:

1. reads `<ecosystem>/modified_id.csv`, which lists `<modified>,<id>` for every record;
2. downloads `<ecosystem>/<id>.json` for every record modified after the stored cursor, oldest first, with `OSV_CONCURRENCY` parallel downloads;
3. stores the records and moves the cursor forward every ~200 records.

The cursor makes the sync resumable and incremental. Once the initial load is done, an hourly pass with nothing new costs one CSV download. Records with the same modified time are never split across a checkpoint, so none are skipped.

Malicious-package reports (`MAL-…`) are skipped: they describe packages you should not install, not vulnerabilities in your dependencies, and npm alone has hundreds of thousands of them.

Initial load sizes for the default ecosystems: PyPI about 15k records (roughly 5 minutes at 16 parallel downloads), Go about 10k, npm about 8k, crates.io about 3k. Storage is roughly 50 MB per 15k records.

### CISA KEV

The JSON feed is downloaded every 6 hours and stored whole: entries removed from the catalogue are deleted. The catalogue version is the cursor, so an unchanged feed is not rewritten.

### EPSS

Scores are requested from the FIRST API in batches of up to 100 CVEs when `get_cve` or `get_watch_hits` returns them, and are cached for 24 hours. A failed lookup is logged and the result goes out without a score: EPSS never fails a tool call.

## Configuration

Every option is a flag with an environment variable.

| Environment | Flag | Default | Meaning |
|-------------|------|---------|---------|
| `LISTEN_ADDR` | `--listen-addr` | `:8080` | HTTP listen address |
| `DB_DSN` | `--db-dsn` | `data/cve.db` | SQLite file path, or a `postgres://` / `postgresql://` URL |
| `NVD_API_KEY` | `--nvd-api-key` | | NVD API key (optional, raises the rate limit) |
| `OSV_ECOSYSTEMS` | `--osv-ecosystems` | `PyPI,Go,npm,crates.io` | OSV ecosystems to sync, comma-separated, named as in OSV (`Maven`, `RubyGems`, `NuGet`, `GitHub Actions` …); `none` disables OSV |
| `OSV_CONCURRENCY` | `--osv-concurrency` | `8` | parallel OSV record downloads |
| `KEV_ENABLED` | `--kev` | `true` | sync the CISA KEV catalogue |
| `EPSS_ENABLED` | `--epss` | `true` | look up EPSS scores |
| `HISTORY_RETENTION` | `--history-retention` | `0` (keep) | delete tool-call history older than this, e.g. `720h` |
| `OIDC_ISSUER` | `--oidc-issuer` | | OIDC (Keycloak realm) issuer URL for the admin UI |
| `OIDC_CLIENT_ID` | `--oidc-client-id` | | OIDC client ID |
| `OIDC_CLIENT_SECRET` | `--oidc-client-secret` | | OIDC client secret |
| `PUBLIC_URL` | `--public-url` | | external base URL, used for the OIDC redirect URI |
| `ADMIN_GROUP` | `--admin-group` | `admins` | OIDC group whose members are administrators |
| `SESSION_ENCRYPTION_KEY` | `--session-encryption-key` | | base64 32-byte key that encrypts session refresh tokens (`openssl rand -base64 32`) |
| | `--auth-stub` | `false` | fixed admin identity instead of OIDC: **local development only** |

The OIDC settings are all required unless `--auth-stub` is given.

Outbound HTTPS is needed to `services.nvd.nist.gov`, `osv-vulnerabilities.storage.googleapis.com`, `www.cisa.gov` and `api.first.org`. If you disable a source, its host is no longer needed.

## Authentication

There are two kinds of actors.

- **Agents** use the MCP endpoint with `Authorization: Bearer <token>`. An administrator creates the agent and issues its token in the web UI (Agents) or through the REST API (`POST /api/actors`, `POST /api/actors/{id}/credentials`). Only a hash of the token is stored; the raw value is shown once. Tokens can be revoked.
- **Humans** sign in to the web UI and the `/api` REST endpoints through OIDC. Members of `ADMIN_GROUP` can manage agents and tokens; everyone else gets read-only access.

Every tool call is recorded: actor, tool, input, output preview and duration. The history is browsable in the UI and through `/api/tool-calls`, and pruned according to `HISTORY_RETENTION`.

Example client entry:

```json
"cve": {
  "type": "http",
  "url": "https://cve.example.invalid/mcp",
  "headers": { "Authorization": "Bearer <token>" }
}
```

## HTTP endpoints

| Path | Purpose |
|------|---------|
| `/mcp` | MCP (streamable HTTP), agent bearer token |
| `/api/...` | REST API for the web UI, OIDC session |
| `/auth/login`, `/auth/callback`, `/auth/logout` | OIDC flow |
| `/livez` | liveness: the process is up |
| `/readyz` | readiness: database reachable and migrated, OIDC configured |
| `/` | web UI (React, embedded in the binary) |

If the database is unreachable at startup, the server still starts. It serves `/livez` and a not-ready `/readyz` and keeps retrying the database, then switches to normal operation. The schema is migrated automatically on start; on Postgres an advisory lock keeps replicas from migrating at the same time.

## Running

Local development, SQLite and stub auth:

```sh
make run                          # go run ./cmd/cve --auth-stub --db-dsn data/cve.db
make run ARGS="--osv-ecosystems=PyPI --kev=false"
```

Docker Compose (stub auth, SQLite in a volume):

```sh
docker compose up --build
```

Container image: `ghcr.io/jetmaniack/mcp-cve`, published from `main` as `latest` and `sha-<commit>`, and from `v*` tags as semver tags. The image runs as UID 100. Mount a writable volume for SQLite, or point `DB_DSN` at Postgres.

## Development

```sh
make build        # frontend bundle + binary in bin/mcp-cve
make test         # go test ./...
make test-race
make lint         # golangci-lint
make security     # gosec + govulncheck
make help         # all targets
```

Tests use an in-memory SQLite database (`internal/testutil`). Code that touches SQL must also work on Postgres, which is what production deployments use.

Layout:

```
cmd/cve            entry point, flags, sync loops
internal/nvd       NVD client and syncer
internal/osv       OSV bucket client, syncer, package matching
internal/kev       CISA KEV syncer
internal/epss      EPSS lookup with cache
internal/versions  OSV range evaluation
internal/storage   GORM models and repositories (SQLite and Postgres)
internal/tools/cve MCP tools
internal/mcpserver MCP server, watch resource notifications
internal/auth      agent bearer tokens
internal/humanauth OIDC sessions for the web UI
internal/restapi   REST API for the web UI
web/               React UI (built with esbuild, embedded via internal/frontend)
```
