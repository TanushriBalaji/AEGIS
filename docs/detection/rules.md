# Built-in detection rules

The pure detector registry ships eight stable built-in rule IDs. Later worker
startup code should insert only missing IDs; it must preserve existing rows so
administrator tuning is not overwritten. Rule changes are data, not executable
expressions.

| Detector | Default window | Trigger | Guards / recovery |
| --- | ---: | --- | --- |
| `error_rate_spike` | 5 min | error rate ≥ 5% | ≥ 20 requests; 2 consecutive windows; recovery ≤ 2.5% for 2 windows spanning 60 seconds |
| `http_5xx_spike` | 5 min | HTTP 5xx rate ≥ 3% | ≥ 20 requests; recovery ≤ 1.5% |
| `latency_degradation` | 5 min | P95 ≥ 3× baseline and ≥ 500 ms | ≥ 20 requests; 2 consecutive windows; recovery ≤ 1.5× baseline and ≤ 250 ms for 2 windows spanning 60 seconds |
| `exception_frequency` | 5 min | one fingerprint ≥ 10 occurrences | scoped to the fingerprint; recovery ≤ 5 |
| `service_unavailable` | 1 min | heartbeat absent ≥ 3× interval | requires `expects_heartbeat`, 10 history windows, and a prior heartbeat; no data is ineligible |
| `database_failure_pattern` | 5 min | ≥ 3 database failure events | recovery ≤ 1 |
| `dependency_degradation` | 5 min | ≥ 3 failures/timeouts for one peer | scoped to the observed peer; recovery ≤ 1 |
| `repeated_critical_events` | 5 min | ≥ 3 CRITICAL events | recovery ≤ 1 |

All detector evaluations consume an injected `Clock`. No detector infers health
from absent telemetry, and rule threshold checks do not inspect log message text.
The registry and default rules are pure Python; persistence and startup seeding
belong to the later worker milestone.

## Known limitations

- Telemetry-pipeline outages can raise `service_unavailable` incidents for healthy services. The detector uses missing expected heartbeats as indirect evidence; a RabbitMQ, backend, or collector outage can interrupt that evidence even while the monitored service is healthy. The built-in rule therefore reports `INFORMATIONAL` severity by design unless numeric impact evidence independently supports a higher severity.
- After a detection-worker outage, the evaluator catches up only the most recent 15 minutes of closed windows. Longer outages can leave older incident windows unevaluated.
- The `builtin.http_5xx_spike.v1` default (3% 5xx rate over 5 minutes with a 20-request minimum) can open an incident from only a couple of errors at low traffic volume (for example, 2 HTTP 5xx responses out of 58 requests). Administrators can tune this threshold or minimum request count via `PATCH /api/v1/detection/rules/builtin.http_5xx_spike.v1`.
- **Historical dev database note**: Incident `16` (`builtin.http_5xx_spike.v1` on `demo-app`) was produced prior to the evaluator fix that enforced active-incident sustained duration (`>= 300 s` since `first_seen_at`) and excluded healthy `INFO` traffic from cross-service correlation; it should not be treated as valid SEV-1 evidence.
