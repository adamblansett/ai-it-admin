import ipaddress
from collections.abc import Sequence
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException, status
from pydantic import BaseModel, Field

from app.db.models import DirectoryUser

SCIMProvider = Literal["okta", "entra_id"]
DeprovisionMode = Literal["deactivate", "delete"]

OKTA_ALLOWED_HOST_PATTERNS: tuple[str, ...] = (
    ".okta.com",
    ".oktapreview.com",
    ".okta-emea.com",
    ".okta-gov.com",
)
ENTRA_ALLOWED_HOST_PATTERNS: tuple[str, ...] = (
    "graph.microsoft.com",
    "graph.microsoft.us",
    "dod-graph.microsoft.us",
    "scim.microsoft.com",
    ".entra.microsoft.com",
)

_PROVIDER_DEFAULT_PATTERNS: dict[SCIMProvider, tuple[str, ...]] = {
    "okta": OKTA_ALLOWED_HOST_PATTERNS,
    "entra_id": ENTRA_ALLOWED_HOST_PATTERNS,
}

_BLOCKED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "0.0.0.0",
    }
)
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost")
_ENTERPRISE_USER_SCHEMA = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
_SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


class SCIMUserRecord(BaseModel):
    """Normalized SCIM 2.0 user resource fetched from Okta or Microsoft Entra ID."""

    scim_id: str
    user_name: str
    email: str
    display_name: str
    active: bool = True
    department: str | None = None
    title: str | None = None
    groups: list[str] = Field(default_factory=list)
    provider: SCIMProvider


class SCIMGroupRecord(BaseModel):
    """Normalized SCIM 2.0 group resource fetched from Okta or Microsoft Entra ID."""

    scim_id: str
    display_name: str
    members: list[str] = Field(default_factory=list)
    provider: SCIMProvider


class SCIMSyncDiffItem(BaseModel):
    """Single dry-run drift item comparing remote IdP state against local directory."""

    action: str
    resource_type: Literal["User", "Group"]
    target: str
    details: dict[str, Any] = Field(default_factory=dict)
    requires_hitl: bool = False


class SCIMSyncPreviewResult(BaseModel):
    """Paginated read-only SCIM sync dry-run diff preview."""

    provider: SCIMProvider
    base_url: str
    dry_run: bool = True
    users_fetched: int
    groups_fetched: int
    pages_fetched: int
    users: list[SCIMUserRecord] = Field(default_factory=list)
    groups: list[SCIMGroupRecord] = Field(default_factory=list)
    diff: list[SCIMSyncDiffItem] = Field(default_factory=list)
    deprovision_candidates: list[str] = Field(default_factory=list)


class SCIMDeprovisionResult(BaseModel):
    """Outcome of a dry-run or HITL-approved live SCIM user deprovisioning call."""

    provider: SCIMProvider
    scim_user_id: str
    user_email: str
    method: Literal["PATCH", "DELETE"]
    endpoint: str
    status_code: int
    approval_id: str | None = None
    dry_run: bool
    executed: bool
    payload: dict[str, Any] | None = None


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _host_matches_allowlist(host: str, patterns: Sequence[str]) -> bool:
    for raw_pattern in patterns:
        pattern = raw_pattern.strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern.startswith("."):
            suffix = pattern
            bare = pattern[1:]
            if host == bare or host.endswith(suffix):
                return True
        elif host == pattern:
            return True
    return False


def validate_scim_idp_url(
    url: str,
    *,
    provider: SCIMProvider,
    allowed_hosts: Sequence[str] | None = None,
) -> str:
    """Strictly validate a SCIM IdP endpoint URL (HTTPS-only, SSRF & allowlist)."""
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() != "https":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="SCIM IdP base URL must use HTTPS (TLS required).",
        )
    if parsed.username or parsed.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="SCIM IdP base URL must not contain embedded credentials.",
        )

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="SCIM IdP base URL must contain a valid hostname.",
        )

    if host in _BLOCKED_EXACT_HOSTS or any(host.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"SCIM IdP host '{host}' is blocked by SSRF protection.",
        )

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_forbidden_ip(ip_obj):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"SCIM IdP IP '{host}' is in a restricted private/loopback/metadata range."
                ),
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="SCIM IdP base URL must use an allowlisted DNS hostname, not a raw IP literal.",
        )

    effective_patterns: tuple[str, ...] = (
        tuple(allowed_hosts)
        if allowed_hosts is not None and len(allowed_hosts) > 0
        else _PROVIDER_DEFAULT_PATTERNS[provider]
    )
    if not _host_matches_allowlist(host, effective_patterns):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"SCIM IdP host '{host}' is not in the pinned allowlist for provider "
                f"'{provider}'."
            ),
        )

    return cleaned


def _extract_primary_email(raw: dict[str, Any]) -> str:
    emails = raw.get("emails")
    if isinstance(emails, list):
        for item in emails:
            if isinstance(item, dict) and item.get("primary") and item.get("value"):
                return str(item["value"]).strip().lower()
        for item in emails:
            if isinstance(item, dict) and item.get("value"):
                return str(item["value"]).strip().lower()
    return str(raw.get("userName") or "").strip().lower()


def _extract_display_name(raw: dict[str, Any], fallback_email: str) -> str:
    display = str(raw.get("displayName") or "").strip()
    if display:
        return display
    name_obj = raw.get("name")
    if isinstance(name_obj, dict):
        formatted = str(name_obj.get("formatted") or "").strip()
        if formatted:
            return formatted
        given = str(name_obj.get("givenName") or "").strip()
        family = str(name_obj.get("familyName") or "").strip()
        combined = f"{given} {family}".strip()
        if combined:
            return combined
    return fallback_email


def _normalize_scim_user(raw: dict[str, Any], provider: SCIMProvider) -> SCIMUserRecord:
    email = _extract_primary_email(raw)
    enterprise_ext = raw.get(_ENTERPRISE_USER_SCHEMA)
    department: str | None = None
    if isinstance(enterprise_ext, dict) and enterprise_ext.get("department"):
        department = str(enterprise_ext["department"]).strip()
    elif raw.get("department"):
        department = str(raw["department"]).strip()

    groups_raw = raw.get("groups")
    groups: list[str] = []
    if isinstance(groups_raw, list):
        for grp in groups_raw:
            if isinstance(grp, dict):
                label = str(grp.get("display") or grp.get("value") or "").strip()
                if label:
                    groups.append(label)
            elif isinstance(grp, str) and grp.strip():
                groups.append(grp.strip())

    title_val = raw.get("title")
    title = str(title_val).strip() if title_val else None

    return SCIMUserRecord(
        scim_id=str(raw.get("id") or email),
        user_name=str(raw.get("userName") or email).strip(),
        email=email,
        display_name=_extract_display_name(raw, email),
        active=bool(raw.get("active", True)),
        department=department,
        title=title,
        groups=groups,
        provider=provider,
    )


def _normalize_scim_group(raw: dict[str, Any], provider: SCIMProvider) -> SCIMGroupRecord:
    members_raw = raw.get("members")
    members: list[str] = []
    if isinstance(members_raw, list):
        for member in members_raw:
            if isinstance(member, dict):
                val = str(member.get("display") or member.get("value") or "").strip()
                if val:
                    members.append(val)
            elif isinstance(member, str) and member.strip():
                members.append(member.strip())

    return SCIMGroupRecord(
        scim_id=str(raw.get("id") or ""),
        display_name=str(raw.get("displayName") or "").strip(),
        members=members,
        provider=provider,
    )


class BaseSCIMConnector:
    """Base production async SCIM 2.0 connector with SSRF protection & HITL deprovision gating."""

    provider: SCIMProvider

    def __init__(
        self,
        *,
        base_url: str,
        auth_token: str,
        allowed_hosts: Sequence[str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 15.0,
        page_size: int = 100,
        max_pages: int = 50,
    ) -> None:
        if not auth_token.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"SCIM auth_token is required for {self.provider} connector.",
            )
        self._allowed_hosts = tuple(allowed_hosts) if allowed_hosts else None
        self.base_url = validate_scim_idp_url(
            base_url,
            provider=self.provider,
            allowed_hosts=self._allowed_hosts,
        )
        self._auth_token = auth_token.strip()
        self._transport = transport
        self._timeout = timeout_seconds
        self._page_size = max(1, min(page_size, 500))
        self._max_pages = max(1, max_pages)

    def build_headers(self) -> dict[str, str]:
        """Return provider-specific authentication and SCIM 2.0 media headers."""
        return {
            "Authorization": f"Bearer {self._auth_token}",
            "Accept": "application/scim+json",
            "Content-Type": "application/scim+json",
            "User-Agent": "ai-it-admin-scim/2.0",
        }

    def _create_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            headers=self.build_headers(),
            timeout=self._timeout,
            transport=self._transport,
            follow_redirects=False,
        )

    async def _fetch_paginated_resources(
        self,
        resource_path: str,
        *,
        filter_expr: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Fetch all SCIM pages using RFC 7644 startIndex/count and optional @odata.nextLink."""
        all_resources: list[dict[str, Any]] = []
        pages_fetched = 0
        start_index = 1
        next_url: str | None = f"{self.base_url}{resource_path}"
        using_odata_next = False

        async with self._create_client() as client:
            while next_url is not None and pages_fetched < self._max_pages:
                validate_scim_idp_url(
                    next_url,
                    provider=self.provider,
                    allowed_hosts=self._allowed_hosts,
                )
                params: dict[str, Any] | None = None
                if not using_odata_next:
                    params = {"startIndex": start_index, "count": self._page_size}
                    if filter_expr:
                        params["filter"] = filter_expr

                resp = await client.get(next_url, params=params)
                if resp.status_code >= 400:
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=(
                            f"SCIM {self.provider} GET {resource_path} failed with "
                            f"HTTP {resp.status_code}."
                        ),
                    )
                payload = resp.json()
                pages_fetched += 1

                raw_items = payload.get("Resources")
                if not isinstance(raw_items, list):
                    raw_items = payload.get("value", [])
                if not isinstance(raw_items, list):
                    raw_items = []

                batch = [item for item in raw_items if isinstance(item, dict)]
                all_resources.extend(batch)

                odata_next = payload.get("@odata.nextLink")
                if isinstance(odata_next, str) and odata_next.strip():
                    next_url = odata_next.strip()
                    using_odata_next = True
                    continue

                total_results = payload.get("totalResults")
                items_per_page = payload.get("itemsPerPage")
                if not batch:
                    break
                if isinstance(total_results, int) and len(all_resources) >= total_results:
                    break
                if (
                    isinstance(items_per_page, int)
                    and items_per_page > 0
                    and len(batch) < items_per_page
                ):
                    break
                if total_results is None and len(batch) < self._page_size:
                    break

                start_index += len(batch)
                next_url = f"{self.base_url}{resource_path}"
                using_odata_next = False

        return all_resources, pages_fetched

    async def list_users(
        self,
        *,
        filter_expr: str | None = None,
    ) -> tuple[list[SCIMUserRecord], int]:
        """Paginate through remote SCIM /Users and return normalized user records."""
        raw_users, pages = await self._fetch_paginated_resources(
            "/Users", filter_expr=filter_expr
        )
        return [_normalize_scim_user(item, self.provider) for item in raw_users], pages

    async def list_groups(self) -> tuple[list[SCIMGroupRecord], int]:
        """Paginate through remote SCIM /Groups and return normalized group records."""
        raw_groups, pages = await self._fetch_paginated_resources("/Groups")
        return [_normalize_scim_group(item, self.provider) for item in raw_groups], pages

    async def preview_sync_diff(
        self,
        local_users: Sequence[DirectoryUser],
        *,
        filter_expr: str | None = None,
    ) -> SCIMSyncPreviewResult:
        """Read-only paginated sync preview comparing remote IdP users/groups to local state."""
        remote_users, user_pages = await self.list_users(filter_expr=filter_expr)
        remote_groups, group_pages = await self.list_groups()

        local_by_email = {u.email.lower(): u for u in local_users}
        diff: list[SCIMSyncDiffItem] = []
        deprovision_candidates: list[str] = []

        for r_user in remote_users:
            local = local_by_email.get(r_user.email.lower())
            if local is None:
                if r_user.active:
                    diff.append(
                        SCIMSyncDiffItem(
                            action="create_local",
                            resource_type="User",
                            target=r_user.email,
                            details={
                                "scim_id": r_user.scim_id,
                                "display_name": r_user.display_name,
                                "department": r_user.department or "General",
                                "groups": r_user.groups,
                            },
                            requires_hitl=False,
                        )
                    )
                continue

            if local.employment_status == "terminated" and r_user.active:
                deprovision_candidates.append(r_user.email)
                diff.append(
                    SCIMSyncDiffItem(
                        action="deprovision_remote_required",
                        resource_type="User",
                        target=r_user.email,
                        details={
                            "scim_id": r_user.scim_id,
                            "local_status": local.employment_status,
                            "remote_active": True,
                            "recommended_operation": "PATCH /Users/{id} active=false",
                        },
                        requires_hitl=True,
                    )
                )
            elif local.employment_status == "active" and not r_user.active:
                diff.append(
                    SCIMSyncDiffItem(
                        action="drift_suspended_remote",
                        resource_type="User",
                        target=r_user.email,
                        details={
                            "scim_id": r_user.scim_id,
                            "local_status": local.employment_status,
                            "remote_active": False,
                        },
                        requires_hitl=True,
                    )
                )
            elif r_user.department and r_user.department != local.department:
                diff.append(
                    SCIMSyncDiffItem(
                        action="update_local",
                        resource_type="User",
                        target=r_user.email,
                        details={
                            "scim_id": r_user.scim_id,
                            "local_department": local.department,
                            "remote_department": r_user.department,
                        },
                        requires_hitl=False,
                    )
                )

        for grp in remote_groups:
            diff.append(
                SCIMSyncDiffItem(
                    action="sync_group_membership",
                    resource_type="Group",
                    target=grp.display_name or grp.scim_id,
                    details={
                        "scim_id": grp.scim_id,
                        "member_count": len(grp.members),
                    },
                    requires_hitl=False,
                )
            )

        return SCIMSyncPreviewResult(
            provider=self.provider,
            base_url=self.base_url,
            dry_run=True,
            users_fetched=len(remote_users),
            groups_fetched=len(remote_groups),
            pages_fetched=user_pages + group_pages,
            users=remote_users,
            groups=remote_groups,
            diff=diff,
            deprovision_candidates=deprovision_candidates,
        )

    async def deprovision_user(
        self,
        *,
        scim_user_id: str,
        user_email: str,
        mode: DeprovisionMode = "deactivate",
        dry_run: bool = False,
        approval_id: str | None = None,
        approval_status: str | None = None,
    ) -> SCIMDeprovisionResult:
        """Deactivate (PATCH active=false) or DELETE a remote SCIM user behind a 409 HITL gate."""
        clean_id = scim_user_id.strip()
        if not clean_id or "/" in clean_id or ".." in clean_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid SCIM user identifier.",
            )

        endpoint = f"{self.base_url}/Users/{clean_id}"
        validate_scim_idp_url(
            endpoint,
            provider=self.provider,
            allowed_hosts=self._allowed_hosts,
        )

        method: Literal["PATCH", "DELETE"] = "DELETE" if mode == "delete" else "PATCH"
        patch_payload: dict[str, Any] | None = (
            None
            if mode == "delete"
            else {
                "schemas": [_SCIM_PATCH_SCHEMA],
                "Operations": [
                    {
                        "op": "replace",
                        "path": "active",
                        "value": False,
                    }
                ],
            }
        )

        if dry_run:
            return SCIMDeprovisionResult(
                provider=self.provider,
                scim_user_id=clean_id,
                user_email=user_email,
                method=method,
                endpoint=endpoint,
                status_code=0,
                approval_id=approval_id,
                dry_run=True,
                executed=False,
                payload=patch_payload,
            )

        if not approval_id or approval_status != "approved":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "message": (
                        "HITL approval is required before executing live SCIM deprovisioning "
                        f"({method} /Users/{clean_id} for {user_email})."
                    ),
                    "requires_hitl_approval": True,
                    "approval_id": approval_id,
                    "approval_status": approval_status or "missing",
                },
            )

        async with self._create_client() as client:
            if method == "DELETE":
                resp = await client.delete(endpoint)
            else:
                resp = await client.patch(endpoint, json=patch_payload)

        if resp.status_code >= 400:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=(
                    f"SCIM {self.provider} {method} /Users/{clean_id} failed with "
                    f"HTTP {resp.status_code}."
                ),
            )

        return SCIMDeprovisionResult(
            provider=self.provider,
            scim_user_id=clean_id,
            user_email=user_email,
            method=method,
            endpoint=endpoint,
            status_code=resp.status_code,
            approval_id=approval_id,
            dry_run=False,
            executed=True,
            payload=patch_payload,
        )


class OktaSCIMConnector(BaseSCIMConnector):
    """Production Okta SCIM 2.0 connector supporting Bearer OAuth and SSWS tokens."""

    provider: SCIMProvider = "okta"

    def __init__(
        self,
        *,
        base_url: str,
        auth_token: str,
        auth_scheme: Literal["Bearer", "SSWS"] = "Bearer",
        allowed_hosts: Sequence[str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 15.0,
        page_size: int = 100,
        max_pages: int = 50,
    ) -> None:
        self._auth_scheme = auth_scheme
        super().__init__(
            base_url=base_url,
            auth_token=auth_token,
            allowed_hosts=allowed_hosts,
            transport=transport,
            timeout_seconds=timeout_seconds,
            page_size=page_size,
            max_pages=max_pages,
        )

    def build_headers(self) -> dict[str, str]:
        headers = super().build_headers()
        headers["Authorization"] = f"{self._auth_scheme} {self._auth_token}"
        return headers


class EntraIDSCIMConnector(BaseSCIMConnector):
    """Production Microsoft Entra ID SCIM 2.0 connector with OAuth2 Bearer headers."""

    provider: SCIMProvider = "entra_id"

    def build_headers(self) -> dict[str, str]:
        headers = super().build_headers()
        headers["ConsistencyLevel"] = "eventual"
        return headers


def build_scim_connector(
    *,
    provider: SCIMProvider,
    base_url: str,
    auth_token: str,
    auth_scheme: Literal["Bearer", "SSWS"] = "Bearer",
    allowed_hosts: Sequence[str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    page_size: int = 100,
) -> BaseSCIMConnector:
    """Factory returning an SSRF-validated Okta or Microsoft Entra ID SCIM 2.0 connector."""
    if provider == "okta":
        return OktaSCIMConnector(
            base_url=base_url,
            auth_token=auth_token,
            auth_scheme=auth_scheme,
            allowed_hosts=allowed_hosts,
            transport=transport,
            page_size=page_size,
        )
    return EntraIDSCIMConnector(
        base_url=base_url,
        auth_token=auth_token,
        allowed_hosts=allowed_hosts,
        transport=transport,
        page_size=page_size,
    )
