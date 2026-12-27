from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.scim_idp import (
    ENTRA_ALLOWED_HOST_PATTERNS,
    OKTA_ALLOWED_HOST_PATTERNS,
    DeprovisionMode,
    SCIMDeprovisionResult,
    SCIMProvider,
    SCIMSyncPreviewResult,
    build_scim_connector,
)
from app.core.auth import Actor, get_current_actor, require_roles, resolve_settings
from app.db.models import ApprovalRequest, DirectoryUser
from app.db.session import get_db
from app.governance.service import create_approval_request, record_audit_event

router = APIRouter(prefix="/connectors/scim", tags=["scim-connectors"])


class SCIMProviderInfoOut(BaseModel):
    provider: SCIMProvider
    display_name: str
    default_allowed_hosts: list[str]
    auth_schemes: list[str]
    hitl_deprovision_gating: bool = True


class SCIMSyncPreviewIn(BaseModel):
    provider: SCIMProvider
    base_url: str = Field(min_length=10, max_length=1024)
    auth_token: str = Field(min_length=4, max_length=2048)
    auth_scheme: Literal["Bearer", "SSWS"] = "Bearer"
    filter_expr: str | None = Field(default=None, max_length=512)
    page_size: int = Field(default=100, ge=1, le=500)


class SCIMDeprovisionIn(BaseModel):
    provider: SCIMProvider
    base_url: str = Field(min_length=10, max_length=1024)
    auth_token: str = Field(min_length=4, max_length=2048)
    auth_scheme: Literal["Bearer", "SSWS"] = "Bearer"
    scim_user_id: str = Field(min_length=1, max_length=255)
    user_email: str = Field(min_length=3, max_length=255)
    mode: DeprovisionMode = "deactivate"
    dry_run: bool = False
    approval_id: str | None = None


def _get_transport(request: Request) -> httpx.AsyncBaseTransport | None:
    transport: Any = getattr(request.app.state, "scim_http_transport", None)
    if isinstance(transport, httpx.AsyncBaseTransport):
        return transport
    return None


@router.get("/providers", response_model=list[SCIMProviderInfoOut])
async def list_scim_providers(
    _: Actor = Depends(get_current_actor),
) -> list[SCIMProviderInfoOut]:
    """List supported live SCIM 2.0 IdP connectors and their pinned host allowlists."""
    return [
        SCIMProviderInfoOut(
            provider="okta",
            display_name="Okta SCIM 2.0",
            default_allowed_hosts=list(OKTA_ALLOWED_HOST_PATTERNS),
            auth_schemes=["Bearer", "SSWS"],
        ),
        SCIMProviderInfoOut(
            provider="entra_id",
            display_name="Microsoft Entra ID SCIM 2.0",
            default_allowed_hosts=list(ENTRA_ALLOWED_HOST_PATTERNS),
            auth_schemes=["Bearer"],
        ),
    ]


@router.post("/sync/preview", response_model=SCIMSyncPreviewResult)
async def post_scim_sync_preview(
    payload: SCIMSyncPreviewIn,
    request: Request,
    actor: Actor = Depends(require_roles("operator", "it_approver", "admin")),
    db: AsyncSession = Depends(get_db),
) -> SCIMSyncPreviewResult:
    """Run an SSRF-validated paginated dry-run /Users and /Groups sync against Okta or Entra ID."""
    cfg = resolve_settings(request)
    connector = build_scim_connector(
        provider=payload.provider,
        base_url=payload.base_url,
        auth_token=payload.auth_token,
        auth_scheme=payload.auth_scheme,
        allowed_hosts=cfg.scim_allowed_idp_host_list or None,
        transport=_get_transport(request),
        page_size=payload.page_size,
    )

    local_users = list((await db.execute(select(DirectoryUser))).scalars().all())
    result = await connector.preview_sync_diff(local_users, filter_expr=payload.filter_expr)

    await record_audit_event(
        db,
        event_type="connector.scim_sync_previewed",
        actor=actor,
        entity_type="scim_connector",
        entity_id=payload.provider,
        action="preview_sync",
        details={
            "provider": payload.provider,
            "base_url": result.base_url,
            "users_fetched": result.users_fetched,
            "groups_fetched": result.groups_fetched,
            "pages_fetched": result.pages_fetched,
            "diff_count": len(result.diff),
            "deprovision_candidates": result.deprovision_candidates,
        },
    )
    await db.commit()
    return result


@router.post("/deprovision", response_model=SCIMDeprovisionResult)
async def post_scim_deprovision(
    payload: SCIMDeprovisionIn,
    request: Request,
    actor: Actor = Depends(require_roles("operator", "it_approver", "admin")),
    db: AsyncSession = Depends(get_db),
) -> SCIMDeprovisionResult:
    """Preview or execute HITL-gated SCIM user deprovisioning (HTTP 409 until approved)."""
    cfg = resolve_settings(request)
    connector = build_scim_connector(
        provider=payload.provider,
        base_url=payload.base_url,
        auth_token=payload.auth_token,
        auth_scheme=payload.auth_scheme,
        allowed_hosts=cfg.scim_allowed_idp_host_list or None,
        transport=_get_transport(request),
    )

    if payload.dry_run:
        return await connector.deprovision_user(
            scim_user_id=payload.scim_user_id,
            user_email=payload.user_email.strip().lower(),
            mode=payload.mode,
            dry_run=True,
            approval_id=payload.approval_id,
        )

    approval_status: str | None = None
    approval_id = payload.approval_id

    if not approval_id:
        approval = await create_approval_request(
            db,
            entity_type="scim_deprovision",
            entity_id=payload.scim_user_id[:36],
            action_requested=f"scim_{payload.provider}_{payload.mode}_user",
            summary=(
                f"SCIM {payload.provider} {payload.mode} for {payload.user_email} "
                f"(ID: {payload.scim_user_id})"
            ),
            diff_preview={
                "provider": payload.provider,
                "base_url": connector.base_url,
                "scim_user_id": payload.scim_user_id,
                "user_email": payload.user_email.strip().lower(),
                "mode": payload.mode,
            },
            risk_level="critical",
            requested_by=actor.email,
        )
        await record_audit_event(
            db,
            event_type="connector.scim_deprovision_blocked_pending_hitl",
            actor=actor,
            entity_type="scim_deprovision",
            entity_id=approval.id,
            action="blocked_hitl",
            details={
                "provider": payload.provider,
                "scim_user_id": payload.scim_user_id,
                "user_email": payload.user_email.strip().lower(),
                "mode": payload.mode,
                "approval_id": approval.id,
            },
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "message": (
                    f"SCIM {payload.provider} deprovisioning for {payload.user_email} requires "
                    f"IT Approver sign-off. Approval request '{approval.id}' has been queued."
                ),
                "requires_hitl_approval": True,
                "approval_id": approval.id,
                "approval_status": approval.status,
            },
        )

    approval_row = await db.get(ApprovalRequest, approval_id)
    if approval_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request '{approval_id}' not found.",
        )
    if approval_row.entity_type != "scim_deprovision":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Approval request '{approval_id}' is scoped to '{approval_row.entity_type}', "
                "not 'scim_deprovision'."
            ),
        )
    if isinstance(approval_row.diff_preview_json, dict):
        approved_target = approval_row.diff_preview_json
        if (
            approved_target.get("provider") != payload.provider
            or approved_target.get("scim_user_id") != payload.scim_user_id
            or approved_target.get("user_email") != payload.user_email.strip().lower()
            or approved_target.get("mode") != payload.mode
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Approval request '{approval_id}' does not match requested SCIM "
                    "deprovisioning target or mode."
                ),
            )
    approval_status = approval_row.status

    result = await connector.deprovision_user(
        scim_user_id=payload.scim_user_id,
        user_email=payload.user_email.strip().lower(),
        mode=payload.mode,
        dry_run=False,
        approval_id=approval_row.id,
        approval_status=approval_status,
    )

    await record_audit_event(
        db,
        event_type="connector.scim_user_deprovisioned",
        actor=actor,
        entity_type="scim_deprovision",
        entity_id=approval_row.id,
        action=payload.mode,
        details={
            "provider": payload.provider,
            "scim_user_id": payload.scim_user_id,
            "user_email": payload.user_email.strip().lower(),
            "method": result.method,
            "status_code": result.status_code,
            "approval_id": approval_row.id,
        },
    )
    await db.commit()
    return result
