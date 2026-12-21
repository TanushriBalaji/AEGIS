"""Periodic & on-demand sandbox cleanup reconciler (D10).

SAFETY INVARIANT:
The reconciler ONLY lists and removes containers and volumes carrying the
``aegis.sandbox=1`` label whose execution is terminal, missing, or expired
(``aegis.expires_at < now``). It NEVER touches unlabelled resources or active,
unexpired sandboxes. It also marks expired active ``validation_runs`` whose
worker died as ``FAILED`` with ``outcome = ENVIRONMENT_FAILURE``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import logging

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.models.validation import (
    ACTIVE_VALIDATION_STATUSES,
    ValidationLifecycleStatus,
    ValidationOutcome,
    ValidationRun,
)
from app.sandbox.container_runtime import (
    SANDBOX_DB_SCOPE_LABEL,
    SANDBOX_EXECUTION_ID_LABEL,
    SANDBOX_EXPIRES_AT_LABEL,
    SandboxContainerRuntime,
)
from app.sandbox.decision_engine import Clock
from app.sandbox.lifecycle import TERMINAL_VALIDATION_STATUSES
from app.sandbox.persistence import transition_validation_status

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ReconcileSummary:
    containers_removed: int
    volumes_removed: int
    expired_runs_marked: int
    errors: tuple[str, ...] = ()


def _parse_expires_at(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _extract_run_id_from_exec_label(exec_id: str | None) -> int | None:
    """Parse validation_run_id from execution_id labels formatted as ``run-<id>-...``."""
    if not exec_id or not exec_id.startswith("run-"):
        return None
    parts = exec_id.split("-")
    if len(parts) < 2:
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def reconcile_sandboxes(
    session_factory: sessionmaker[Session],
    runtime: SandboxContainerRuntime,
    *,
    clock: Clock | None = None,
) -> ReconcileSummary:
    """Sweep ONLY AEGIS-labelled terminal/missing/expired sandbox resources and dead-worker runs."""
    now = (clock or (lambda: datetime.now(timezone.utc)))()
    now_utc = now.astimezone(timezone.utc) if now.tzinfo else now.replace(tzinfo=timezone.utc)

    containers_removed = 0
    volumes_removed = 0
    expired_runs_marked = 0
    errors: list[str] = []

    # 1. Mark expired active runs (dead worker) as FAILED / ENVIRONMENT_FAILURE
    with session_factory() as db:
        active_runs = list(
            db.scalars(
                select(ValidationRun).where(ValidationRun.status.in_(ACTIVE_VALIDATION_STATUSES))
            )
        )
        run_status_map: dict[int, ValidationLifecycleStatus] = {r.id: r.status for r in active_runs}

        for run in active_runs:
            exp = run.expires_at
            if exp is not None:
                exp_utc = exp.astimezone(timezone.utc) if exp.tzinfo else exp.replace(tzinfo=timezone.utc)
                if exp_utc < now_utc:
                    transition_validation_status(
                        db,
                        run,
                        ValidationLifecycleStatus.FAILED,
                        actor_type="SYSTEM",
                        trigger="reconciler_expired",
                        reason="Execution exceeded maximum lifetime (possible worker crash); marked ENVIRONMENT_FAILURE.",
                    )
                    if run.outcome is None:
                        run.outcome = ValidationOutcome.ENVIRONMENT_FAILURE
                    run.error_class = "WorkerCrashOrExpiredError"
                    run.error_message = "Validation run expired before completion; cleaned up by reconciler."
                    run.finished_at = now_utc
                    run_status_map[run.id] = ValidationLifecycleStatus.FAILED
                    expired_runs_marked += 1
        db.commit()

        bind = db.get_bind()
        bind_url = str(getattr(bind, "url", ""))
        current_db_scope = "sqlite" if bind_url.startswith("sqlite") else (
            (getattr(getattr(bind, "url", None), "database", None) or "default")
        )

        # Also check status for any non-active run IDs referenced by labelled Docker resources
        def _is_resource_reclaimable(labels: dict[str, str]) -> bool:
            exp = _parse_expires_at(labels.get(SANDBOX_EXPIRES_AT_LABEL))
            if exp is not None and exp < now_utc:
                return True
            res_scope = labels.get(SANDBOX_DB_SCOPE_LABEL)
            if res_scope and res_scope != current_db_scope:
                return False
            run_id = _extract_run_id_from_exec_label(labels.get(SANDBOX_EXECUTION_ID_LABEL))
            if run_id is None:
                return False
            st = run_status_map.get(run_id)
            if st is None:
                row = db.get(ValidationRun, run_id)
                if row is None:
                    return True  # Missing run
                st = row.status
                run_status_map[run_id] = st
            return st in TERMINAL_VALIDATION_STATUSES

        try:
            ctrs, vols = runtime.list_aegis_sandbox_resources()
        except Exception as exc:
            errors.append(f"list_resources_failed: {type(exc).__name__}")
            return ReconcileSummary(
                containers_removed=0,
                volumes_removed=0,
                expired_runs_marked=expired_runs_marked,
                errors=tuple(errors),
            )

        for ctr in ctrs:
            if _is_resource_reclaimable(ctr.get("labels") or {}):
                try:
                    runtime.force_remove_labelled_resource(container_id=ctr["id"])
                    containers_removed += 1
                except Exception as exc:
                    errors.append(f"remove_container:{ctr.get('name')}:{type(exc).__name__}")

        for vol in vols:
            if _is_resource_reclaimable(vol.get("labels") or {}):
                try:
                    runtime.force_remove_labelled_resource(volume_name=vol["name"])
                    volumes_removed += 1
                except Exception as exc:
                    errors.append(f"remove_volume:{vol.get('name')}:{type(exc).__name__}")

    logger.info(
        "sandbox_reconciler_sweep_completed",
        extra={
            "containers_removed": containers_removed,
            "volumes_removed": volumes_removed,
            "expired_runs_marked": expired_runs_marked,
            "error_count": len(errors),
        },
    )
    return ReconcileSummary(
        containers_removed=containers_removed,
        volumes_removed=volumes_removed,
        expired_runs_marked=expired_runs_marked,
        errors=tuple(errors),
    )
