from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import Actor, get_current_actor, require_roles, resolve_settings
from app.db.session import get_db
from app.workers.celery_app import BEAT_SCHEDULE, SCHEDULE_DESCRIPTIONS
from app.workers.tasks import (
    TASK_REGISTRY,
    dispatch_scheduled_task,
    execute_audit_chain_integrity_check,
    execute_mfa_compliance_sweep,
    execute_orphaned_license_detection,
    execute_stale_account_access_audit,
)

router = APIRouter(prefix="/workers", tags=["workers"])


class ScheduledAuditItemOut(BaseModel):
    schedule_name: str
    task_name: str
    task_key: str
    schedule: str
    description: str


class ScheduledTaskRunOut(BaseModel):
    task_key: str
    execution_mode: str
    task_id: str | None = None
    result: dict[str, Any] | None = None


_TASK_NAME_TO_KEY = {
    "app.workers.tasks.run_stale_account_access_audit": "stale_account_access_audit",
    "app.workers.tasks.run_mfa_compliance_sweep": "mfa_compliance_sweep",
    "app.workers.tasks.run_orphaned_license_detection": "orphaned_license_detection",
    "app.workers.tasks.run_audit_chain_integrity_check": "audit_chain_integrity_check",
}


@router.get("/schedules", response_model=list[ScheduledAuditItemOut])
async def list_worker_schedules(
    _: Actor = Depends(get_current_actor),
) -> list[ScheduledAuditItemOut]:
    """List configured Celery Beat periodic IT audit schedules."""
    items: list[ScheduledAuditItemOut] = []
    for name, entry in BEAT_SCHEDULE.items():
        task_name = str(entry["task"])
        items.append(
            ScheduledAuditItemOut(
                schedule_name=name,
                task_name=task_name,
                task_key=_TASK_NAME_TO_KEY.get(task_name, name),
                schedule=str(entry["schedule"]),
                description=SCHEDULE_DESCRIPTIONS.get(name, ""),
            )
        )
    return items


@router.post("/tasks/{task_key}/run", response_model=ScheduledTaskRunOut)
async def post_run_scheduled_task(
    task_key: str,
    request: Request,
    _: Actor = Depends(require_roles("operator", "it_approver", "admin")),
    db: AsyncSession = Depends(get_db),
) -> ScheduledTaskRunOut:
    """Trigger a scheduled audit task via Celery or inline synchronous fallback."""
    if task_key not in TASK_REGISTRY:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scheduled task '{task_key}' not found. "
            f"Valid keys: {', '.join(sorted(TASK_REGISTRY))}.",
        )

    cfg = resolve_settings(request)
    use_inline = (
        cfg.task_execution_mode == "inline"
        or cfg.celery_task_always_eager
        or not (cfg.celery_broker_url or cfg.redis_url).strip()
    )
    if use_inline:
        if task_key == "stale_account_access_audit":
            res = await execute_stale_account_access_audit(db, cfg)
        elif task_key == "mfa_compliance_sweep":
            res = await execute_mfa_compliance_sweep(db, cfg)
        elif task_key == "orphaned_license_detection":
            res = await execute_orphaned_license_detection(db, cfg)
        else:
            res = await execute_audit_chain_integrity_check(db, cfg)
        return ScheduledTaskRunOut(
            task_key=task_key,
            execution_mode="inline",
            task_id=None,
            result=res,
        )

    dispatched = dispatch_scheduled_task(
        task_key,
        database_url=cfg.database_url,
        settings_override=cfg,
    )
    return ScheduledTaskRunOut(
        task_key=task_key,
        execution_mode=str(dispatched["execution_mode"]),
        task_id=dispatched["task_id"],
        result=dispatched["result"],
    )
