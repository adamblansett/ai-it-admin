from datetime import timedelta
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.core.config import Settings
from app.db.base import utcnow
from app.db.models import AuditEvent, DirectoryUser, SaaSEntitlement
from app.workers.celery_app import BEAT_SCHEDULE, create_celery_app
from app.workers.tasks import (
    dispatch_scheduled_task,
    run_audit_chain_integrity_check,
    run_orphaned_license_detection,
    run_stale_account_access_audit,
)
from tests.conftest import APPROVER_HEADERS, OPERATOR_HEADERS, VIEWER_HEADERS, make_test_app


def test_celery_app_beat_schedule_and_eager_mode_configuration() -> None:
    inline_app = create_celery_app(
        Settings(
            task_execution_mode="inline",
            celery_broker_url="",
            redis_url="",
        )
    )
    assert inline_app.conf.task_always_eager is True
    assert inline_app.conf.timezone == "UTC"
    assert set(inline_app.conf.beat_schedule.keys()) == set(BEAT_SCHEDULE.keys())
    assert "periodic-stale-account-access-audit" in inline_app.conf.beat_schedule
    assert "periodic-mfa-compliance-sweep" in inline_app.conf.beat_schedule
    assert "periodic-orphaned-license-detection" in inline_app.conf.beat_schedule
    assert "periodic-audit-chain-integrity-check" in inline_app.conf.beat_schedule

    redis_app = create_celery_app(
        Settings(
            task_execution_mode="celery",
            celery_task_always_eager=False,
            celery_broker_url="redis://redis:6379/0",
            celery_result_backend="redis://redis:6379/1",
        )
    )
    assert redis_app.conf.task_always_eager is False
    assert redis_app.conf.broker_url == "redis://redis:6379/0"
    assert redis_app.conf.result_backend == "redis://redis:6379/1"


@pytest.mark.asyncio
async def test_celery_eager_scheduled_audit_tasks_offline(tmp_path: Path) -> None:
    app = make_test_app(tmp_path)
    db_url = app.state.settings.database_url

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        seed_res = await client.post("/api/v1/seed/demo", headers=APPROVER_HEADERS)
        assert seed_res.status_code == 200

    # Add an extra active user without MFA and a terminated user's active license
    now = utcnow()
    async with app.state.session_factory() as session:
        session.add(
            DirectoryUser(
                employee_id="EMP-MFA-01",
                email="nomfa.contractor@acme-it.local",
                full_name="NoMFA Contractor",
                department="Operations",
                title="Contractor",
                role_template_code=None,
                employment_status="active",
                manager_email="it-approver@acme-it.local",
                last_login_at=now - timedelta(days=5),
                mfa_enrolled=False,
            )
        )
        session.add(
            SaaSEntitlement(
                app_name="Datadog",
                user_email="ghost.former@acme-it.local",
                account_status="active",
                assigned_role="admin",
                is_privileged=True,
                mfa_enabled=False,
                token_created_at=now - timedelta(days=200),
                token_last_used_at=now - timedelta(days=150),
                last_login_at=now - timedelta(days=120),
                expected_by_role=False,
            )
        )
        await session.commit()

    # 1. Stale account access audit via eager Celery apply()
    stale_res = run_stale_account_access_audit.apply(
        kwargs={"database_url": db_url, "scope": "scheduled_stale_accounts"}
    ).get()
    assert stale_res["status"] == "completed"
    assert stale_res["total_entitlements_scanned"] >= 1
    assert stale_res["findings_count"] >= 1
    assert stale_res["stale_tokens_count"] >= 1

    # 2. MFA compliance sweep via dispatch_scheduled_task eager fallback
    mfa_dispatch = dispatch_scheduled_task("mfa_compliance_sweep", database_url=db_url)
    assert mfa_dispatch["execution_mode"] == "eager"
    mfa_res = mfa_dispatch["result"]
    assert mfa_res["status"] == "completed"
    assert mfa_res["users_missing_mfa"] >= 1
    assert mfa_res["entitlements_missing_mfa"] >= 1
    assert "nomfa.contractor@acme-it.local" in mfa_res["non_compliant_emails"]
    assert 0.0 <= mfa_res["compliance_pct"] < 100.0

    # 3. Orphaned license detection via eager Celery apply()
    orphan_res = run_orphaned_license_detection.apply(kwargs={"database_url": db_url}).get()
    assert orphan_res["status"] == "completed"
    assert orphan_res["orphaned_licenses_found"] >= 1
    assert orphan_res["privileged_orphans_count"] >= 1
    orphan_emails = {item["user_email"] for item in orphan_res["orphaned_accounts"]}
    assert "ghost.former@acme-it.local" in orphan_emails

    # 4. SHA-256 audit-chain integrity check (intact)
    chain_ok = run_audit_chain_integrity_check.apply(kwargs={"database_url": db_url}).get()
    assert chain_ok["status"] == "completed"
    assert chain_ok["valid"] is True
    assert chain_ok["total_events"] >= 3

    # 5. Tamper with an audit event and confirm integrity task detects it
    async with app.state.session_factory() as session:
        stmt = select(AuditEvent).order_by(AuditEvent.sequence_no.asc()).limit(1)
        first_event = (await session.execute(stmt)).scalar_one()
        first_event.details_json = {"tampered": True}
        await session.commit()

    chain_broken = run_audit_chain_integrity_check.apply(kwargs={"database_url": db_url}).get()
    assert chain_broken["status"] == "integrity_alert"
    assert chain_broken["valid"] is False
    assert chain_broken["broken_sequence_no"] == 1


@pytest.mark.asyncio
async def test_workers_api_schedules_and_manual_trigger(tmp_path: Path) -> None:
    app = make_test_app(tmp_path)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/api/v1/seed/demo", headers=APPROVER_HEADERS)

        sched_res = await client.get("/api/v1/workers/schedules", headers=VIEWER_HEADERS)
        assert sched_res.status_code == 200
        schedules = sched_res.json()
        assert len(schedules) == 4
        task_keys = {item["task_key"] for item in schedules}
        assert task_keys == {
            "stale_account_access_audit",
            "mfa_compliance_sweep",
            "orphaned_license_detection",
            "audit_chain_integrity_check",
        }

        # Viewer cannot trigger scheduled tasks
        forbidden = await client.post(
            "/api/v1/workers/tasks/mfa_compliance_sweep/run",
            headers=VIEWER_HEADERS,
        )
        assert forbidden.status_code == 403

        # Unknown task returns 404
        missing = await client.post(
            "/api/v1/workers/tasks/unknown_task/run",
            headers=OPERATOR_HEADERS,
        )
        assert missing.status_code == 404

        # Operator triggers inline audit chain check
        run_res = await client.post(
            "/api/v1/workers/tasks/audit_chain_integrity_check/run",
            headers=OPERATOR_HEADERS,
        )
        assert run_res.status_code == 200
        payload = run_res.json()
        assert payload["execution_mode"] == "inline"
        assert payload["result"]["valid"] is True
