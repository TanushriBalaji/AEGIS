# Incident, service, and detection APIs

Base prefix: `/api/v1`. These endpoints require an active user JWT. Analysts and
admins can read incidents, services, rules, and worker status. Analysts can
acknowledge, assign, and resolve incidents. Only admins can close incidents,
change severity, edit service criticality, or create/update rules. Administrative
incident changes require a reason and append a record to `incident_history`;
rule edits create a new immutable version attributed to the administrator.

## Pagination and sorting

List endpoints use `page=1` and `page_size=50` by default. `page_size` is capped
at 200. Sort fields are enumerated per endpoint and sort direction is `asc` or
`desc`; arbitrary SQL field names are not accepted. Filters are bound values.
Test incidents and test services are hidden by default; `include_test=true`
includes them where the endpoint supports that filter.

## Incidents

- `GET /incidents`: filters `start`, `end`, `service`, `severity`, `status`,
  `search`, `include_test`; sorts by `last_seen_at`, `first_seen_at`,
  `detected_at`, `severity`, `status`, `service`, or `title`.
- `GET /incidents/statistics`: active counts by severity/service, daily
  resolutions over 30 days, and MTTA/MTTR averages when the audit history has
  enough data. This static route is registered before `GET /incidents/{id}`.
- `GET /incidents/{id}`, `/events`, `/timeline`, and `/related` return bounded,
  paginated data. Event excerpts are re-redacted and truncated; raw stack traces
  and arbitrary telemetry metadata are not returned.
- `POST /incidents/{id}/acknowledge`, `/assign`, and `/resolve` are analyst
  actions (`acknowledge` and `resolve` accept an optional JSON body with
  `reason`). `POST /incidents/{id}/close` and `/severity` are admin actions and
  require a non-blank `reason`. Invalid lifecycle transitions return `409`;
  insufficient role returns `403`; mutation rate-limit bursts return `429` with
  `Retry-After`.
- Validation errors (`422`) never echo submitted input values.
- Service ingestion keys (`aegis_ing_*`) and inactive users are rejected with
  `401` on all REST endpoints and `1008` on WebSockets.

## Services and rules

- `GET /services` lists observed services. `GET /services/dependencies` returns
  only observed dependency edges and is registered before service-name routes.
- `GET /services/{name}/health` uses this precedence: `unknown` if the newest
  telemetry is stale (more than three heartbeat intervals, with a one-minute
  minimum; five minutes for services without heartbeat expectations),
  `unhealthy` for a fresh active SEV-1/SEV-2 incident, `degraded` for another
  fresh active incident, otherwise `healthy`.
- `PATCH /services/{name}/tier` is admin-only.
- `GET /detection/rules` and `GET /detection/status` require analyst access.
  Admin-only `POST /detection/rules` and `PATCH /detection/rules/{rule_id}`
  validate detector parameters and severity policy fields; arbitrary rule
  expressions and secret fields are not accepted.

## Incident live stream

`/api/v1/incidents/stream` accepts a user JWT in the `Authorization: Bearer`
header or as the first JSON message (`{"type":"auth","token":"..."}`)
within the configured auth timeout. Query-string tokens are rejected. Origin,
connection, per-user connection, message-size, idle, heartbeat, and bounded
queue controls follow the telemetry stream policy. Optional initial query
filters are `service` and `min_severity`. Slow consumers are disconnected.
Frames contain sanitized incident summaries only; the stream is best-effort
because its RabbitMQ fanout exchange is non-durable. Connection limits are
enforced in process memory per backend instance (single-instance limit).
