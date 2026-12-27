from typing import Any

from celery import Celery
from celery.schedules import crontab

from app.core.config import Settings, get_settings

BEAT_SCHEDULE: dict[str, dict[str, Any]] = {
    "periodic-stale-account-access-audit": {
        "task": "app.workers.tasks.run_stale_account_access_audit",
        "schedule": crontab(hour=2, minute=0),
        "kwargs": {"scope": "scheduled_stale_accounts"},
    },
    "periodic-mfa-compliance-sweep": {
        "task": "app.workers.tasks.run_mfa_compliance_sweep",
        "schedule": crontab(minute=0, hour="*/6"),
    },
    "periodic-orphaned-license-detection": {
        "task": "app.workers.tasks.run_orphaned_license_detection",
        "schedule": crontab(hour=3, minute=30),
    },
    "periodic-audit-chain-integrity-check": {
        "task": "app.workers.tasks.run_audit_chain_integrity_check",
        "schedule": crontab(minute=15),
    },
}

SCHEDULE_DESCRIPTIONS: dict[str, str] = {
    "periodic-stale-account-access-audit": (
        "Daily 02:00 UTC stale-account, dormant-login, and stale-token SaaS access audit."
    ),
    "periodic-mfa-compliance-sweep": (
        "Every 6 hours MFA enrollment sweep across directory users and active SaaS entitlements."
    ),
    "periodic-orphaned-license-detection": (
        "Daily 03:30 UTC orphaned license and terminated-user SaaS entitlement sweep."
    ),
    "periodic-audit-chain-integrity-check": (
        "Hourly cryptographic SHA-256 audit-chain tamper-evidence verification."
    ),
}


def _should_run_eager(cfg: Settings) -> bool:
    broker = (cfg.celery_broker_url or cfg.redis_url).strip()
    if cfg.task_execution_mode == "inline":
        return True
    if not broker:
        return True
    return cfg.celery_task_always_eager


def create_celery_app(settings_override: Settings | None = None) -> Celery:
    """Create and configure a Celery instance with Beat schedules and eager fallback."""
    cfg = settings_override or get_settings()
    eager = _should_run_eager(cfg)
    broker_url = (cfg.celery_broker_url or cfg.redis_url).strip() or "memory://"
    result_backend = cfg.celery_result_backend.strip() or (
        "cache+memory://" if eager else broker_url
    )

    app = Celery(
        "ai_it_admin",
        broker=broker_url if not eager else "memory://",
        backend=result_backend if not eager else "cache+memory://",
        include=["app.workers.tasks"],
    )
    app.conf.update(
        timezone="UTC",
        enable_utc=True,
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        task_always_eager=eager,
        task_eager_propagates=True,
        task_store_eager_result=True,
        task_track_started=True,
        worker_prefetch_multiplier=1,
        task_acks_late=True,
        broker_connection_retry_on_startup=True,
        beat_schedule=BEAT_SCHEDULE,
    )
    return app


celery_app: Celery = create_celery_app()
