# Architecture review — Hirkanet

Reviewed the code, not just the docs: `api/app.py`, the three blueprints, `models.py`, `engine/`, `services/`, `collectors/`, `validation/`, `docker-compose.yml`, `Dockerfile`, `gunicorn.conf.py`, tests, and repo state. The test suite was not run because `pytest` is not installed in the review environment.

## Verdict

This is a **well-structured modular monolith** — considerably better than a typical internal Flask tool. The snapshot pipeline, validation boundary, and logging/security baseline are the strongest parts. The main architectural risks are not code organization; they are:

1. **Synchronous firewall I/O inside the web request path**, in a Gunicorn config with no workers/timeout tuning.
2. **Production configuration that fails open** (`APP_ENV` defaults to development).
3. **No session revocation and TLS verification off by default**.
4. **Per-request snapshot loading/hashing** and a few route-level coupling issues that will hurt as devices and policies grow.

**Scorecard**

| Dimension | Rating | Notes |
|---|---|---|
| Layering / separation | Strong | engine / services / collectors / validation are clear |
| Data integrity | Strong | immutable snapshots, checksums, atomic pointer, flock |
| Security baseline | Good | scrypt, CSRF, rate limiting, encrypted credentials, container hardening |
| Scalability / availability | Weak | 1 sync worker, live firewall calls, no job queue |
| Testability | Medium | no app factory; many brittle source-text assertions |
| Operability | Good | health endpoints, JSON logs, migrations, backup/retention scripts |
| Documentation | Strong | `docs/architecture.md` is unusually accurate |
| Frontend structure | Medium | large templates with duplicated inline JS |

---

## 1. What the architecture actually is

```
Browser
  └─ Flask app (api/app.py, app built at import time)
       ├─ admin_bp   → CRUD, device sync
       ├─ client_bp  → evaluation, catalog, risk, DoS
       └─ main_bp    → redirects
            │
            ├─ engine/        pure algorithms (evaluator, risk, DoS audit, CIDR)
            ├─ services/      orchestration (catalog, risk, DoS)
            ├─ collectors/    FortiGate collection + snapshot publication
            ├─ validation/    request-boundary validators
            ├─ models.py      SQLAlchemy → PostgreSQL (or SQLite fallback)
            └─ snapshot_store → /app/data/devices/<uuid>/snapshots/...
```

Two data paths:

- **Snapshot path** — policies/addresses/services/routes/interfaces collected on demand; evaluator, catalog, and risk read only the verified snapshot.
- **Live path** — DoS pages call the FortiGate REST API on every request.

The layering is sound: `engine/` has no Flask dependency, `services/` coordinates, `collectors/` owns external I/O, `validation/` owns input, and `client/access.py` centralizes authorization. That is the right shape for this domain.

### What is genuinely good

- **Snapshot storage is designed correctly.** Staging + fsync + atomic pointer swap, SHA-256 manifests, pointer containment checks, and an exclusive `flock` (`engine/snapshot_store.py`, `collectors/fortigate_collector.py`). This is the part I would least want changed.
- **Authorization is server-side and repeated per route.** `subscription_required`, `get_assigned_devices`, `has_device_access` (`client/access.py`) prevent clients from addressing devices they aren't assigned.
- **Input validation is centralized** in `validation/` rather than scattered across routes.
- **Security baseline is real:** scrypt with legacy-hash upgrade, dummy-hash timing equalization, global CSRF, DB-backed login throttling, trusted hosts, encrypted device credentials, non-root/read-only containers.
- **Observability is better than average:** JSON logs, request IDs, event types, health endpoints, redaction.
- **The evaluator explicitly documents that it is heuristic, not authoritative** — correct framing for a policy candidate ranker.

---

## 2. High-priority findings

### 2.1 Availability: firewall I/O in a single-worker web process

**Evidence**

- `gunicorn.conf.py` sets no `workers`, `threads`, or `timeout` → Gunicorn defaults: **one sync worker, 30 s timeout**.
- `admin/routes.py:503-541` runs `run_device_sync()` inside the HTTP request.
- `client/routes.py:795-947` calls the firewall live for every DoS list/audit/detail request.
- `engine/fortigate_client.py:68-76` retries GETs up to 3 times with the device timeout (default 30 s).

**Why it matters:** one slow firewall or one large sync can block *every* user, then get the worker killed at 30 s. DoS pages can take up to ~90 s worst case. This is the single biggest architectural risk.

**Recommendation**

- At minimum: set explicit `workers`, `threads`, and `timeout` in `gunicorn.conf.py`; add a short-TTL cache for DoS responses per device.
- Proper fix: move sync to a background worker (RQ/Celery/Arq or even a dedicated thread/job table), return `202` + job status to the admin, and add periodic sync.
- Consider snapshotting DoS policies too, so the live path is an exception rather than a second data architecture.

### 2.2 Production configuration fails open

**Evidence**

- `api/app.py:36` — `APP_ENV` defaults to `"development"`.
- `api/app.py:48` — falls back to the literal `"development-only-secret"`.
- `secret_crypto.py:41-52` — falls back to a hardcoded device-credential key.
- `db_url.py:68-87` — silently falls back to SQLite in the repo directory.

**Why it matters:** forgetting `APP_ENV=production` gives insecure cookies, a known session-signing key, a known credential-encryption key, and a local SQLite database. That's a dangerous failure mode for a firewall tool.

**Recommendation:** fail closed. Require an explicit `APP_ENV`, refuse to start in any container without `SECRET_KEY`/`DEVICE_CREDENTIAL_KEY`, and remove the production SQLite fallback (or gate it behind an explicit `ALLOW_SQLITE=true`).

### 2.3 No session revocation

**Evidence:** `models.py:32-72` has no `session_version`/`auth_epoch`; `api/app.py:75-78` loads the user by ID only.

**Why it matters:** after a password change, admin reset, role change, or suspected cookie theft, existing signed cookies remain valid until they expire or `SECRET_KEY` is rotated.

**Recommendation:** add `User.session_version` (or `auth_epoch`), embed it in the session, and validate it in `load_user`. Increment on password change, role change, and admin reset. This also gives you a clean “log out everywhere” action.

### 2.4 TLS verification is off by default

**Evidence:** `models.py:194` (`verify_ssl` default `False`), `engine/fortigate_client.py:48`, `collectors/sync_service.py:97`.

**Why it matters:** the FortiGate API token travels over unverified TLS. An on-path attacker can impersonate the firewall and receive the token.

**Recommendation:** default to `True`; provide a per-device CA bundle or certificate fingerprint for self-signed devices. Make turning verification off an explicit, audited admin action.

### 2.5 No security headers / CSP, while templates rely on inline code

**Evidence:** no `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, or HSTS handler in the app; templates contain 13 `onclick=` handlers and 23 `<script>` blocks (e.g. `templates/client/policy_catalog.html` is 848 lines).

**Why it matters:** the app is one XSS away from session compromise, and inline handlers make a strict CSP impossible.

**Recommendation:** add headers (at the app or reverse proxy), then move inline JS to static modules and adopt a nonce-based CSP. At minimum add `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and HSTS at the TLS terminator.

---

## 3. Medium-priority findings

### 3.1 Snapshot re-read and re-hash per request

`PolicySearchService` (`services/policy_search.py:39-54`) and `RiskAssessmentService` (`services/risk_assessment.py:54-63`) construct a fresh service on every request. `load_snapshot_dataset()` reads all five files and `verify_snapshot()` hashes every file each time (`engine/snapshot_store.py:84-135`). Only the evaluator has a per-device cache (`client/routes.py:87-116`).

**Recommendation:** introduce a shared `SnapshotRepository`/cache keyed by `(device_id, snapshot_id)`, with an LRU and memory budget. Keep checksum verification on load, then serve parsed data from cache. Also let catalog search load only `policies.json` instead of all datasets.

### 3.2 `client/routes.py` is a God module with inconsistent error semantics

951 lines, repeated “resolve device → check access → build service → return JSON” blocks, inline imports, and mixed status codes:

- Catalog and risk return **HTTP 200** with `{"error": "data_unavailable"}` (`client/routes.py:558-561`, `707-710`), which hides real failures from monitoring.
- DoS returns **400** for “no devices assigned”/“access denied” (`_resolve_dos_device`), where 403/404 would be more accurate.
- Some services redirect on missing subscription, others abort with 403.

**Recommendation:** split by feature (`routes/evaluation.py`, `routes/catalog.py`, `routes/risk.py`, `routes/dos.py`), add a shared `get_device_or_404`/`require_device_access` helper, and use typed exceptions (`SnapshotUnavailable`, `DeviceAccessDenied`) with centralized error handlers returning 403/404/503.

### 3.3 No application factory

`api/app.py:35` builds the app at import time, and `init_db(app)` at line 66 retries the database for up to 20 seconds on import. This makes tests slower and config harder to override.

**Recommendation:** adopt `create_app(config=None)` with blueprint registration inside it; keep a thin `wsgi.py`/`api/app.py` module-level `app = create_app()` for Gunicorn. This is a low-risk refactor that pays off in testability.

### 3.4 Database transaction spans network I/O

`admin/routes.py:522-531` runs the sync (network, potentially minutes) while the SQLAlchemy session/transaction is open, then commits. Under PostgreSQL this holds a connection and transaction for the duration.

**Recommendation:** perform collection first, then update `last_sync_*` in a short transaction. This also composes better with a background job model.

### 3.5 Deployment configuration divergence

- The `migrate` service reconstructs `DATABASE_URL` from `POSTGRES_*` (`docker-compose.yml:39-66`), while the app resolves `DATABASE_URL` first (`db_url.py`). If `.env` points elsewhere, migrate and app target different databases.
- PostgreSQL is outside the stack via `host.docker.internal`, which is Docker-Desktop-friendly but awkward on Linux servers.
- No reverse proxy/TLS in the stack; `SESSION_COOKIE_SECURE` makes HTTPS mandatory in production.
- `./uploads` and `./static/uploads` are mounted but unused by application code (`docker-compose.yml:101-104`); tests currently assert they exist (`tests/test_app_container_hardening.py:43-44`).

**Recommendation:** make migrate use the same `resolve_database_url()`; either add a Caddy/nginx service or document the required host proxy; remove the unused mounts and update the tests.

### 3.6 Test suite quality and CI

39 test files, but many assert on source text rather than behavior — e.g. `tests/test_csrf_protection.py:17-18` checks the exact decorator string, and `test_app_container_hardening.py` checks compose strings. Such tests break on harmless refactors and don't prove behavior. The docs record **221 passed, 24 failed**, and `test_no_legacy_user_store.py` asserts `auth/user_store.py` does not exist — but it still does. There is no `.github/` CI.

**Recommendation:** use Flask test-client behavior tests for routes, factory fixtures for app/config, separate `requirements-dev.txt`, and a CI workflow that runs tests + a linter on every push. Then fix or delete the stale tests so green means something.

### 3.7 Repository hygiene

- `fortigate_policy.db` is **tracked in git** (verified via `git ls-files`) — a populated dev database in source control.
- `.env.swp` is present in the working tree.
- `.gitignore` ignores `.env.example`, but the sample file is named `env.example`.
- `pytest` is in the production `requirements.txt`.
- `auth/user_store.py`, `templates/client/dos_policy_form.html`, unused `ChangePasswordForm`, and root-level duplicate `templates/results.html` / `templates/batch_results.html` remain.
- Docker `.dockerignore` does not exclude `*.db`, `tests/`, or `docs/`, so they are copied into the runtime image.

**Recommendation:** untrack the DB, add `*.db`, remove `.env.swp`, fix the sample-file naming, move `pytest` to dev requirements, delete dead code, and extend `.dockerignore`.

---

## 4. Lower-priority / design observations

- **Time convention is mixed.** Models store `datetime.now(timezone.utc)` into naive `DateTime` columns (`models.py:46, 153, 208-219`), while `client/access.py:19` converts aware → naive before comparing. Pick one convention (naive UTC or `DateTime(timezone=True)`) and enforce it.
- **Login rate-limit insert race.** `record_login_failure` (`auth/rate_limit.py:91-102`) selects-then-inserts without handling the unique constraint. Two concurrent failures for a new identifier can raise `DatabaseConflictError` → 409 during login. Use an upsert (`ON CONFLICT`) or retry.
- **Magic service-type strings** (`policy_evaluation`, `policy_risk_assessment`, `dos_policy`) are repeated across `models.py`, `client/access.py`, `client/dashboard_widgets.py`, and seed data. Put them in a constants module/enum to avoid drift.
- **Naming collision:** the `services` DB table is a feature catalog, while `services/` is the application service layer. Consider `features` or `service_catalog`.
- **Multi-vendor readiness is partial.** `Device.device_type` and `auth_username_encrypted`/`auth_password_encrypted` suggest future vendor support, but the collector, evaluator, and DoS client are FortiGate-specific. If multi-vendor is real, define a collector/evaluator interface now rather than letting FortiGate assumptions leak further.
- **No metrics/tracing.** Logs are good, but there are no counters/latencies/SLOs (sync duration, snapshot age, DoS API failures). If this is production, add Prometheus `/metrics` or equivalent.
- **Audit trail is log-only.** Structured audit events are emitted, but there is no append-only audit table. If compliance matters, persist them.
- **Frontend duplication.** Four large templates each implement their own fetch/render/pagination/escape logic. Extract shared ES modules (`api.js`, `table.js`, `escape.js`) and eventually adopt a CSP-compatible pattern.
- **Docs drift.** `docs/architecture.md` is excellent, but it still lists `auth/user_store.py` as dead code to delete even though it exists, says `engine/input_validation.py` is a shim (it is, and it is still imported by `engine/evaluator.py`), and claims test status that can't be verified here.

---

## 5. Suggested target architecture

Keep the modular monolith — it fits the scale — but make these structural changes:

1. **`create_app()` factory** with blueprints registered inside, config injected, and a thin WSGI entrypoint.
2. **Feature-oriented route modules** with a shared device-access/snapshot dependency layer.
3. **Snapshot repository with cache** keyed by `(device_id, snapshot_id)`, shared by evaluator, catalog, and risk.
4. **Background job layer** for device sync (and optionally DoS refresh), with a job status table and a scheduler.
5. **Explicit security middleware**: fail-closed config, security headers, session versioning, TLS verification by default.
6. **CI + test overhaul**: behavior tests via Flask test client, factory fixtures, linter, dependency audit.
7. **Deployment topology**: add a TLS-terminating proxy service, make PostgreSQL a first-class dependency (compose service or documented external host), align migrate/app DB resolution.

### Suggested phased roadmap

**Phase 1 — quick wins (1–2 days)**

- Remove tracked `fortigate_policy.db`, `.env.swp`; fix `.gitignore`/sample naming; move `pytest` out of prod requirements.
- Set Gunicorn `workers`/`threads`/`timeout`; add a short DoS response cache.
- Fail closed on `APP_ENV`; default `verify_ssl=True`; add basic security headers.
- Fix the migrate/app `DATABASE_URL` divergence.

**Phase 2 — structural (about a week)**

- `create_app()` + route split + typed device/snapshot errors.
- Shared snapshot cache.
- Session versioning.
- Short transaction around sync status updates.

**Phase 3 — operational maturity (2–3 weeks)**

- Background sync + scheduler.
- Metrics/tracing and audit table if needed.
- CI, behavior-based tests, frontend JS extraction/CSP.
- Proxy/TLS deployment and documented production topology.

---

## 6. Decisions worth making before implementation

1. **Scale target:** how many devices, policies per device, and concurrent users? If it's a handful of devices and <50 users, the single-worker issue is still real but the fix can be lightweight (threads + DoS cache + sync job table) rather than a full Celery deployment.
2. **DoS freshness requirement:** does the DoS page need live data every load, or is a 10–30 s cache / snapshot acceptable? This determines whether the second data path stays.
3. **Multi-vendor ambition:** is FortiGate-only permanent for now, or should the collector/evaluator get a vendor interface in this refactor?
4. **Deployment target:** single Linux host with Docker Compose, or later HA/multiple workers? That affects the cache strategy (in-process vs Redis) and DB pooling.
5. **Compliance:** is an append-only audit trail required, or are shipped logs sufficient?
