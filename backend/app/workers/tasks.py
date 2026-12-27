import asyncio
from collections.abc import Callable, Coroutine
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.access_audit.service import run_access_audit_scan
from app.core.auth import Actor
from app.core.config import Settings, get_settings
from app.db.models import AccessAuditRun, AccessFinding, DirectoryUser, SaaSEntitlement
from app.db.session import build_engine, build_session_factory, init_db
from app.governance.service import record_audit_event, verify_audit_chain
from app.llm.router import LLMRouter
from app.workers.celery_app import celery_app

SCHEDULER_ACTOR = Actor(
    email="celery-scheduler@acme-it.local",
    role="admin",
    auth_method="celery_beat",
)


def _run_coro[T](coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async coroutine safely whether or not an event loop is already active."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(asyncio.run, coro)
        return future.result()


async def _run_with_session(
    database_url: str | None,
    fn: Callable[[AsyncSession, Settings], Coroutine[Any, Any, dict[str, Any]]],
    *,
    session: AsyncSession | None = None,
    settings_override: Settings | None = None,
) -> dict[str, Any]:
    cfg = settings_override or get_settings()
    if session is not None:
        return await fn(session, cfg)

    effective_url = (database_url or cfg.database_url).strip()
    engine = build_engine(effective_url)
    try:
        if cfg.auto_create_tables:
            await init_db(engine)
        session_factory = build_session_factory(engine)
        async with session_factory() as db_session:
            return await fn(db_session, cfg)
    finally:
        await engine.dispose()


async def execute_stale_account_access_audit(
    db: AsyncSession,
    settings: Settings,
    *,
    scope: str = "scheduled_stale_accounts",
) -> dict[str, Any]:
    """Run a full scheduled access audit focusing on stale accounts and tokens."""
    llm_router = LLMRouter(settings)
    audit_run = await run_access_audit_scan(
        db,
        llm_router=llm_router,
        settings=settings,
        scope=scope,
        actor=SCHEDULER_ACTOR,
    )
    return {
        "task": "run_stale_account_access_audit",
        "status": "completed",
        "audit_run_id": audit_run.id,
        "scope": audit_run.scope,
        "total_entitlements_scanned": audit_run.total_entitlements_scanned,
        "findings_count": audit_run.findings_count,
        "critical_count": audit_run.critical_count,
        "high_count": audit_run.high_count,
        "stale_tokens_count": audit_run.stale_tokens_count,
        "orphaned_accounts_count": audit_run.orphaned_accounts_count,
        "privilege_drift_count": audit_run.privilege_drift_count,
    }


async def execute_mfa_compliance_sweep(
    db: AsyncSession,
    settings: Settings,
) -> dict[str, Any]:
    """Sweep active directory users and SaaS entitlements for missing MFA enforcement."""
    users = list(
        (
            await db.execute(
                select(DirectoryUser).where(DirectoryUser.employment_status == "active")
            )
        )
        .scalars()
        .all()
    )
    entitlements = list(
        (
            await db.execute(
                select(SaaSEntitlement).where(SaaSEntitlement.account_status == "active")
            )
        )
        .scalars()
        .all()
    )

    users_missing_mfa = [u for u in users if not u.mfa_enrolled]
    ents_missing_mfa = [e for e in entitlements if not e.mfa_enabled]

    existing_open_mfa = {
        str(eid)
        for (eid,) in (
            await db.execute(
                select(AccessFinding.entitlement_id).where(
                    AccessFinding.finding_type == "missing_mfa",
                    AccessFinding.status.in_(["open", "pending_approval"]),
                )
            )
        ).all()
    }

    newly_created_findings = 0
    audit_run_id: str | None = None
    if ents_missing_mfa:
        missing_new = [e for e in ents_missing_mfa if e.id not in existing_open_mfa]
        if missing_new:
            audit_run = AccessAuditRun(
                scope="scheduled_mfa_sweep",
                total_entitlements_scanned=len(entitlements),
                findings_count=len(ents_missing_mfa),
                critical_count=0,
                high_count=sum(1 for e in ents_missing_mfa if e.is_privileged),
                medium_count=sum(1 for e in ents_missing_mfa if not e.is_privileged),
                stale_tokens_count=0,
                orphaned_accounts_count=0,
                privilege_drift_count=0,
                llm_summary=(
                    f"Scheduled MFA sweep scanned {len(entitlements)} active entitlements "
                    f"and flagged {len(ents_missing_mfa)} without MFA."
                ),
                llm_provider=settings.llm_default_provider,
                run_by=SCHEDULER_ACTOR.email,
            )
            db.add(audit_run)
            await db.flush()
            audit_run_id = audit_run.id

            for ent in missing_new:
                db.add(
                    AccessFinding(
                        audit_run_id=audit_run.id,
                        entitlement_id=ent.id,
                        finding_type="missing_mfa",
                        severity="high" if ent.is_privileged else "medium",
                        app_name=ent.app_name,
                        user_email=ent.user_email,
                        detail=f"Scheduled MFA sweep: MFA disabled on {ent.app_name} "
                        f"for {ent.user_email}.",
                        recommended_action=f"Enforce hardware/TOTP MFA policy on {ent.app_name}.",
                        status="open",
                    )
                )
                newly_created_findings += 1

    total_checked = len(users) + len(entitlements)
    total_missing = len(users_missing_mfa) + len(ents_missing_mfa)
    compliance_pct = (
        round(((total_checked - total_missing) / total_checked) * 100.0, 2)
        if total_checked > 0
        else 100.0
    )
    non_compliant_emails = sorted(
        {u.email for u in users_missing_mfa} | {e.user_email for e in ents_missing_mfa}
    )

    await record_audit_event(
        db,
        event_type="worker.mfa_compliance_sweep_completed",
        actor=SCHEDULER_ACTOR,
        entity_type="scheduled_audit",
        entity_id=audit_run_id or "mfa-sweep",
        action="scanned",
        details={
            "users_scanned": len(users),
            "users_missing_mfa": len(users_missing_mfa),
            "entitlements_scanned": len(entitlements),
            "entitlements_missing_mfa": len(ents_missing_mfa),
            "newly_created_findings": newly_created_findings,
            "compliance_pct": compliance_pct,
        },
    )
    await db.commit()

    return {
        "task": "run_mfa_compliance_sweep",
        "status": "completed",
        "audit_run_id": audit_run_id,
        "users_scanned": len(users),
        "users_missing_mfa": len(users_missing_mfa),
        "entitlements_scanned": len(entitlements),
        "entitlements_missing_mfa": len(ents_missing_mfa),
        "newly_created_findings": newly_created_findings,
        "compliance_pct": compliance_pct,
        "non_compliant_emails": non_compliant_emails,
    }


async def execute_orphaned_license_detection(
    db: AsyncSession,
    settings: Settings,
) -> dict[str, Any]:
    """Identify active/orphaned SaaS licenses held by terminated or unknown identities."""
    entitlements = list((await db.execute(select(SaaSEntitlement))).scalars().all())
    users_by_email = {
        u.email.lower(): u for u in (await db.execute(select(DirectoryUser))).scalars().all()
    }
    existing_open_orphans = {
        str(eid)
        for (eid,) in (
            await db.execute(
                select(AccessFinding.entitlement_id).where(
                    AccessFinding.finding_type == "orphaned_account",
                    AccessFinding.status.in_(["open", "pending_approval"]),
                )
            )
        ).all()
    }

    orphaned_entitlements: list[tuple[SaaSEntitlement, str]] = []
    for ent in entitlements:
        if ent.account_status == "suspended":
            continue
        user = users_by_email.get(ent.user_email.lower())
        if ent.account_status == "orphaned":
            orphaned_entitlements.append((ent, "account marked orphaned"))
        elif user is None:
            orphaned_entitlements.append((ent, "no matching directory identity"))
        elif user.employment_status == "terminated":
            orphaned_entitlements.append((ent, "directory user status is terminated"))

    new_orphans = [
        (ent, reason)
        for ent, reason in orphaned_entitlements
        if ent.id not in existing_open_orphans
    ]
    audit_run_id: str | None = None
    newly_created_findings = 0
    if new_orphans:
        audit_run = AccessAuditRun(
            scope="scheduled_orphaned_licenses",
            total_entitlements_scanned=len(entitlements),
            findings_count=len(orphaned_entitlements),
            critical_count=len(orphaned_entitlements),
            high_count=0,
            medium_count=0,
            stale_tokens_count=0,
            orphaned_accounts_count=len(orphaned_entitlements),
            privilege_drift_count=0,
            llm_summary=(
                f"Scheduled orphaned-license sweep detected {len(orphaned_entitlements)} "
                f"reclaimable SaaS license(s) across {len(entitlements)} entitlements."
            ),
            llm_provider=settings.llm_default_provider,
            run_by=SCHEDULER_ACTOR.email,
        )
        db.add(audit_run)
        await db.flush()
        audit_run_id = audit_run.id

        for ent, reason in new_orphans:
            db.add(
                AccessFinding(
                    audit_run_id=audit_run.id,
                    entitlement_id=ent.id,
                    finding_type="orphaned_account",
                    severity="critical",
                    app_name=ent.app_name,
                    user_email=ent.user_email,
                    detail=(
                        f"Scheduled license sweep: {ent.app_name} license ({ent.assigned_role}) "
                        f"for {ent.user_email} is orphaned ({reason})."
                    ),
                    recommended_action=f"Suspend {ent.app_name} account and reclaim license.",
                    status="open",
                )
            )
            newly_created_findings += 1

    orphaned_accounts = [
        {
            "entitlement_id": ent.id,
            "app_name": ent.app_name,
            "user_email": ent.user_email,
            "assigned_role": ent.assigned_role,
            "is_privileged": ent.is_privileged,
            "reason": reason,
        }
        for ent, reason in orphaned_entitlements
    ]

    await record_audit_event(
        db,
        event_type="worker.orphaned_license_detection_completed",
        actor=SCHEDULER_ACTOR,
        entity_type="scheduled_audit",
        entity_id=audit_run_id or "orphaned-licenses",
        action="scanned",
        details={
            "entitlements_scanned": len(entitlements),
            "orphaned_licenses_found": len(orphaned_entitlements),
            "privileged_orphans_count": sum(
                1 for ent, _ in orphaned_entitlements if ent.is_privileged
            ),
            "newly_created_findings": newly_created_findings,
        },
    )
    await db.commit()

    return {
        "task": "run_orphaned_license_detection",
        "status": "completed",
        "audit_run_id": audit_run_id,
        "entitlements_scanned": len(entitlements),
        "orphaned_licenses_found": len(orphaned_entitlements),
        "privileged_orphans_count": sum(
            1 for ent, _ in orphaned_entitlements if ent.is_privileged
        ),
        "newly_created_findings": newly_created_findings,
        "orphaned_accounts": orphaned_accounts,
    }


async def execute_audit_chain_integrity_check(
    db: AsyncSession,
    _settings: Settings,
) -> dict[str, Any]:
    """Verify every SHA-256 link in the operational audit log without mutating history."""
    result = await verify_audit_chain(db)
    return {
        "task": "run_audit_chain_integrity_check",
        "status": "completed" if result.valid else "integrity_alert",
        "valid": result.valid,
        "total_events": result.total_events,
        "head_hash": result.head_hash,
        "broken_sequence_no": result.broken_sequence_no,
        "message": result.message,
    }


@celery_app.task(name="app.workers.tasks.run_stale_account_access_audit")
def run_stale_account_access_audit(
    database_url: str | None = None,
    scope: str = "scheduled_stale_accounts",
) -> dict[str, Any]:
    """Celery task: run periodic stale-account and stale-token SaaS access audit."""

    async def _runner(db: AsyncSession, cfg: Settings) -> dict[str, Any]:
        return await execute_stale_account_access_audit(db, cfg, scope=scope)

    return _run_coro(_run_with_session(database_url, _runner))


@celery_app.task(name="app.workers.tasks.run_mfa_compliance_sweep")
def run_mfa_compliance_sweep(database_url: str | None = None) -> dict[str, Any]:
    """Celery task: sweep directory users and SaaS entitlements for missing MFA."""

    async def _runner(db: AsyncSession, cfg: Settings) -> dict[str, Any]:
        return await execute_mfa_compliance_sweep(db, cfg)

    return _run_coro(_run_with_session(database_url, _runner))


@celery_app.task(name="app.workers.tasks.run_orphaned_license_detection")
def run_orphaned_license_detection(database_url: str | None = None) -> dict[str, Any]:
    """Celery task: detect orphaned SaaS licenses for terminated or missing users."""

    async def _runner(db: AsyncSession, cfg: Settings) -> dict[str, Any]:
        return await execute_orphaned_license_detection(db, cfg)

    return _run_coro(_run_with_session(database_url, _runner))


@celery_app.task(name="app.workers.tasks.run_audit_chain_integrity_check")
def run_audit_chain_integrity_check(database_url: str | None = None) -> dict[str, Any]:
    """Celery task: verify the tamper-evident SHA-256 operational audit chain."""

    async def _runner(db: AsyncSession, cfg: Settings) -> dict[str, Any]:
        return await execute_audit_chain_integrity_check(db, cfg)

    return _run_coro(_run_with_session(database_url, _runner))


TASK_REGISTRY: dict[str, Any] = {
    "stale_account_access_audit": run_stale_account_access_audit,
    "mfa_compliance_sweep": run_mfa_compliance_sweep,
    "orphaned_license_detection": run_orphaned_license_detection,
    "audit_chain_integrity_check": run_audit_chain_integrity_check,
}


def dispatch_scheduled_task(
    task_key: str,
    *,
    database_url: str | None = None,
    settings_override: Settings | None = None,
) -> dict[str, Any]:
    """Dispatch a scheduled task via Celery with synchronous eager fallback."""
    if task_key not in TASK_REGISTRY:
        raise KeyError(f"Unknown scheduled audit task '{task_key}'.")

    cfg = settings_override or get_settings()
    task_obj = TASK_REGISTRY[task_key]
    kwargs: dict[str, Any] = {}
    if database_url is not None:
        kwargs["database_url"] = database_url

    use_eager = (
        cfg.task_execution_mode == "inline"
        or cfg.celery_task_always_eager
        or not (cfg.celery_broker_url or cfg.redis_url).strip()
    )
    if use_eager:
        eager_result = task_obj.apply(kwargs=kwargs)
        result_payload: dict[str, Any] = eager_result.get()
        return {
            "execution_mode": "eager",
            "task_id": str(eager_result.id),
            "result": result_payload,
        }

    async_result = task_obj.delay(**kwargs)
    return {
        "execution_mode": "queued",
        "task_id": str(async_result.id),
        "result": None,
    }
