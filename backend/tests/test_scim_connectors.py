import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient

from app.connectors.scim_idp import (
    EntraIDSCIMConnector,
    OktaSCIMConnector,
    validate_scim_idp_url,
)
from app.db.models import DirectoryUser
from tests.conftest import APPROVER_HEADERS, OPERATOR_HEADERS, make_test_app


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://acme.okta.com/api/v1/scim/v2",
        "https://user:secret@acme.okta.com/api/v1/scim/v2",
        "https://127.0.0.1/scim/v2",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.20.0.5/scim/v2",
        "https://172.16.0.10/scim/v2",
        "https://192.168.1.50/scim/v2",
        "https://[::1]/scim/v2",
        "https://localhost/scim/v2",
        "https://metadata.google.internal/computeMetadata/v1",
        "https://scim.internal/v2",
        "https://evil-okta.com/api/v1/scim/v2",
        "https://attacker.example.com/scim/v2",
        "https://8.8.8.8/scim/v2",
    ],
)
def test_scim_ssrf_and_allowlist_rejects_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(HTTPException) as exc_info:
        validate_scim_idp_url(bad_url, provider="okta")
    assert exc_info.value.status_code == 400


def test_scim_allowlist_permits_pinned_and_explicit_hosts() -> None:
    assert (
        validate_scim_idp_url("https://acme.okta.com/api/v1/scim/v2/", provider="okta")
        == "https://acme.okta.com/api/v1/scim/v2"
    )
    assert (
        validate_scim_idp_url("https://graph.microsoft.com/v1.0/scim", provider="entra_id")
        == "https://graph.microsoft.com/v1.0/scim"
    )
    assert (
        validate_scim_idp_url(
            "https://scim.corp-gateway.example/v2",
            provider="okta",
            allowed_hosts=("scim.corp-gateway.example",),
        )
        == "https://scim.corp-gateway.example/v2"
    )


@pytest.mark.asyncio
async def test_okta_scim_connector_pagination_auth_headers_and_diff() -> None:
    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        assert request.headers["Authorization"] == "SSWS okta-test-token-123"
        assert request.headers["Accept"] == "application/scim+json"

        path = request.url.path
        start_index = int(request.url.params.get("startIndex", "1"))
        if path.endswith("/Users") and start_index == 1:
            return httpx.Response(
                200,
                json={
                    "totalResults": 3,
                    "itemsPerPage": 2,
                    "startIndex": 1,
                    "Resources": [
                        {
                            "id": "00u-alice",
                            "userName": "alice@acme-it.local",
                            "displayName": "Alice Chen",
                            "active": True,
                            "emails": [{"value": "alice@acme-it.local", "primary": True}],
                            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
                                "department": "Security"
                            },
                            "groups": [{"display": "okta-security"}],
                        },
                        {
                            "id": "00u-exemp",
                            "userName": "former@acme-it.local",
                            "displayName": "Former Employee",
                            "active": True,
                            "emails": [{"value": "former@acme-it.local", "primary": True}],
                        },
                    ],
                },
            )
        if path.endswith("/Users") and start_index == 3:
            return httpx.Response(
                200,
                json={
                    "totalResults": 3,
                    "itemsPerPage": 2,
                    "startIndex": 3,
                    "Resources": [
                        {
                            "id": "00u-new",
                            "userName": "new.hire@acme-it.local",
                            "displayName": "New Hire",
                            "active": True,
                            "emails": [{"value": "new.hire@acme-it.local", "primary": True}],
                            "department": "Engineering",
                        }
                    ],
                },
            )
        if path.endswith("/Groups"):
            return httpx.Response(
                200,
                json={
                    "totalResults": 1,
                    "itemsPerPage": 2,
                    "startIndex": 1,
                    "Resources": [
                        {
                            "id": "00g-eng",
                            "displayName": "okta-engineering",
                            "members": [{"value": "00u-new", "display": "New Hire"}],
                        }
                    ],
                },
            )
        return httpx.Response(404, json={"detail": "not found"})

    connector = OktaSCIMConnector(
        base_url="https://acme.okta.com/api/v1/scim/v2",
        auth_token="okta-test-token-123",
        auth_scheme="SSWS",
        transport=httpx.MockTransport(handler),
        page_size=2,
    )

    local_users = [
        DirectoryUser(
            employee_id="EMP-1",
            email="alice@acme-it.local",
            full_name="Alice Chen",
            department="Platform",
            title="Engineer",
            employment_status="active",
            manager_email="mgr@acme-it.local",
            mfa_enrolled=True,
        ),
        DirectoryUser(
            employee_id="EMP-2",
            email="former@acme-it.local",
            full_name="Former Employee",
            department="Sales",
            title="AE",
            employment_status="terminated",
            manager_email="mgr@acme-it.local",
            mfa_enrolled=True,
        ),
    ]

    preview = await connector.preview_sync_diff(local_users)
    assert preview.provider == "okta"
    assert preview.dry_run is True
    assert preview.users_fetched == 3
    assert preview.groups_fetched == 1
    assert preview.pages_fetched == 3
    assert preview.deprovision_candidates == ["former@acme-it.local"]

    diff_actions = {(d.action, d.target): d for d in preview.diff}
    assert ("create_local", "new.hire@acme-it.local") in diff_actions
    assert ("update_local", "alice@acme-it.local") in diff_actions
    assert ("deprovision_remote_required", "former@acme-it.local") in diff_actions
    assert diff_actions[("deprovision_remote_required", "former@acme-it.local")].requires_hitl
    assert ("sync_group_membership", "okta-engineering") in diff_actions
    assert len(seen_requests) == 3


@pytest.mark.asyncio
async def test_entra_id_scim_connector_odata_nextlink_and_ssrf_guard() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer entra-oauth2-token"
        assert request.headers["ConsistencyLevel"] == "eventual"
        if request.url.path.endswith("/Users") and "skiptoken=page2" not in str(request.url):
            return httpx.Response(
                200,
                json={
                    "Resources": [
                        {
                            "id": "entra-u1",
                            "userName": "sam@acme-it.local",
                            "displayName": "Sam Rivera",
                            "active": True,
                        }
                    ],
                    "@odata.nextLink": "https://graph.microsoft.com/scim/v2/Users?$skiptoken=page2",
                },
            )
        if "skiptoken=page2" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "Resources": [
                        {
                            "id": "entra-u2",
                            "userName": "priya@acme-it.local",
                            "displayName": "Priya Nair",
                            "active": False,
                        }
                    ]
                },
            )
        if request.url.path.endswith("/Groups"):
            return httpx.Response(200, json={"totalResults": 0, "Resources": []})
        return httpx.Response(404)

    connector = EntraIDSCIMConnector(
        base_url="https://graph.microsoft.com/scim/v2",
        auth_token="entra-oauth2-token",
        transport=httpx.MockTransport(handler),
    )
    users, pages = await connector.list_users()
    assert pages == 2
    assert [u.email for u in users] == ["sam@acme-it.local", "priya@acme-it.local"]

    # Malicious @odata.nextLink attempting SSRF pivot to cloud metadata is blocked
    def malicious_nextlink_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "Resources": [{"id": "entra-u1", "userName": "sam@acme-it.local", "active": True}],
                "@odata.nextLink": "https://169.254.169.254/latest/meta-data/",
            },
        )

    malicious_connector = EntraIDSCIMConnector(
        base_url="https://graph.microsoft.com/scim/v2",
        auth_token="entra-oauth2-token",
        transport=httpx.MockTransport(malicious_nextlink_handler),
    )
    with pytest.raises(HTTPException) as exc_info:
        await malicious_connector.list_users()
    assert exc_info.value.status_code == 400


@pytest.mark.asyncio
async def test_scim_connector_api_dry_run_and_http_409_hitl_deprovision_flow(
    tmp_path: Path,
) -> None:
    mutating_calls: list[dict[str, Any]] = []

    def mock_idp_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path.endswith("/Users"):
            return httpx.Response(
                200,
                json={
                    "totalResults": 1,
                    "itemsPerPage": 100,
                    "startIndex": 1,
                    "Resources": [
                        {
                            "id": "00u-terminated-99",
                            "userName": "alex.leaver@acme-it.local",
                            "displayName": "Alex Leaver",
                            "active": True,
                            "emails": [{"value": "alex.leaver@acme-it.local", "primary": True}],
                        }
                    ],
                },
            )
        if request.method == "GET" and request.url.path.endswith("/Groups"):
            return httpx.Response(
                200,
                json={
                    "totalResults": 1,
                    "itemsPerPage": 100,
                    "startIndex": 1,
                    "Resources": [
                        {
                            "id": "00g-all",
                            "displayName": "okta-all-staff",
                            "members": [{"value": "00u-terminated-99"}],
                        }
                    ],
                },
            )
        if request.method in ("PATCH", "DELETE"):
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            mutating_calls.append(
                {
                    "method": request.method,
                    "url": str(request.url),
                    "auth": request.headers.get("Authorization"),
                    "body": body,
                }
            )
            status_code = 204 if request.method == "DELETE" else 200
            return httpx.Response(status_code, json={"id": "00u-terminated-99", "active": False})
        return httpx.Response(404)

    app = make_test_app(tmp_path)
    app.state.scim_http_transport = httpx.MockTransport(mock_idp_handler)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Ensure DB initialized and seed terminated local user
        await client.get("/api/v1/health/ready")
        async with app.state.session_factory() as session:
            session.add(
                DirectoryUser(
                    employee_id="EMP-TERM-99",
                    email="alex.leaver@acme-it.local",
                    full_name="Alex Leaver",
                    department="Engineering",
                    title="Engineer",
                    employment_status="terminated",
                    manager_email="it-approver@acme-it.local",
                    mfa_enrolled=True,
                )
            )
            await session.commit()

        # 1. List providers
        providers_res = await client.get(
            "/api/v1/connectors/scim/providers", headers=OPERATOR_HEADERS
        )
        assert providers_res.status_code == 200
        assert {p["provider"] for p in providers_res.json()} == {"okta", "entra_id"}

        # 2. SSRF rejection via API
        ssrf_res = await client.post(
            "/api/v1/connectors/scim/sync/preview",
            json={
                "provider": "okta",
                "base_url": "https://169.254.169.254/latest/meta-data",
                "auth_token": "tok-12345",
            },
            headers=OPERATOR_HEADERS,
        )
        assert ssrf_res.status_code == 400

        # 3. Valid dry-run sync preview finds deprovision candidate
        preview_res = await client.post(
            "/api/v1/connectors/scim/sync/preview",
            json={
                "provider": "okta",
                "base_url": "https://acme.okta.com/api/v1/scim/v2",
                "auth_token": "okta-live-token",
            },
            headers=OPERATOR_HEADERS,
        )
        assert preview_res.status_code == 200
        preview_data = preview_res.json()
        assert preview_data["users_fetched"] == 1
        assert preview_data["deprovision_candidates"] == ["alex.leaver@acme-it.local"]
        assert len(mutating_calls) == 0

        # 4. Dry-run deprovision returns PATCH payload without calling remote IdP
        dry_deprov = await client.post(
            "/api/v1/connectors/scim/deprovision",
            json={
                "provider": "okta",
                "base_url": "https://acme.okta.com/api/v1/scim/v2",
                "auth_token": "okta-live-token",
                "scim_user_id": "00u-terminated-99",
                "user_email": "alex.leaver@acme-it.local",
                "mode": "deactivate",
                "dry_run": True,
            },
            headers=OPERATOR_HEADERS,
        )
        assert dry_deprov.status_code == 200
        assert dry_deprov.json()["executed"] is False
        assert dry_deprov.json()["payload"]["Operations"][0]["value"] is False
        assert len(mutating_calls) == 0

        # 5. Live deprovision without approval returns HTTP 409 and queues HITL approval
        blocked_res = await client.post(
            "/api/v1/connectors/scim/deprovision",
            json={
                "provider": "okta",
                "base_url": "https://acme.okta.com/api/v1/scim/v2",
                "auth_token": "okta-live-token",
                "scim_user_id": "00u-terminated-99",
                "user_email": "alex.leaver@acme-it.local",
                "mode": "deactivate",
                "dry_run": False,
            },
            headers=OPERATOR_HEADERS,
        )
        assert blocked_res.status_code == 409
        detail = blocked_res.json()["detail"]
        assert detail["requires_hitl_approval"] is True
        approval_id = detail["approval_id"]
        assert approval_id
        assert len(mutating_calls) == 0

        # 6. Calling with pending approval_id is still blocked with HTTP 409
        still_blocked = await client.post(
            "/api/v1/connectors/scim/deprovision",
            json={
                "provider": "okta",
                "base_url": "https://acme.okta.com/api/v1/scim/v2",
                "auth_token": "okta-live-token",
                "scim_user_id": "00u-terminated-99",
                "user_email": "alex.leaver@acme-it.local",
                "mode": "deactivate",
                "dry_run": False,
                "approval_id": approval_id,
            },
            headers=OPERATOR_HEADERS,
        )
        assert still_blocked.status_code == 409
        assert len(mutating_calls) == 0

        # 7. IT Approver approves the HITL gate
        decide_res = await client.post(
            f"/api/v1/governance/approvals/{approval_id}/decide",
            json={"decision": "approved", "notes": "Verified HR termination ticket #991"},
            headers=APPROVER_HEADERS,
        )
        assert decide_res.status_code == 200
        assert decide_res.json()["status"] == "approved"

        # 8. Target mismatch against approved approval_id is rejected with HTTP 409
        mismatch_res = await client.post(
            "/api/v1/connectors/scim/deprovision",
            json={
                "provider": "okta",
                "base_url": "https://acme.okta.com/api/v1/scim/v2",
                "auth_token": "okta-live-token",
                "scim_user_id": "00u-someone-else",
                "user_email": "victim@acme-it.local",
                "mode": "deactivate",
                "dry_run": False,
                "approval_id": approval_id,
            },
            headers=OPERATOR_HEADERS,
        )
        assert mismatch_res.status_code == 409
        assert len(mutating_calls) == 0

        # 9. Matching approved live deprovision executes PATCH active=false on Okta
        exec_res = await client.post(
            "/api/v1/connectors/scim/deprovision",
            json={
                "provider": "okta",
                "base_url": "https://acme.okta.com/api/v1/scim/v2",
                "auth_token": "okta-live-token",
                "scim_user_id": "00u-terminated-99",
                "user_email": "alex.leaver@acme-it.local",
                "mode": "deactivate",
                "dry_run": False,
                "approval_id": approval_id,
            },
            headers=OPERATOR_HEADERS,
        )
        assert exec_res.status_code == 200
        exec_data = exec_res.json()
        assert exec_data["executed"] is True
        assert exec_data["method"] == "PATCH"
        assert exec_data["status_code"] == 200
        assert len(mutating_calls) == 1
        assert mutating_calls[0]["method"] == "PATCH"
        assert mutating_calls[0]["auth"] == "Bearer okta-live-token"
        assert mutating_calls[0]["body"]["Operations"][0]["path"] == "active"
        assert mutating_calls[0]["body"]["Operations"][0]["value"] is False

        # 10. Audit chain remains cryptographically valid
        verify_res = await client.get(
            "/api/v1/governance/audit/events/verify", headers=OPERATOR_HEADERS
        )
        assert verify_res.status_code == 200
        assert verify_res.json()["valid"] is True


@pytest.mark.asyncio
async def test_entra_id_delete_deprovision_hitl_gate() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(204)

    connector = EntraIDSCIMConnector(
        base_url="https://graph.microsoft.com/scim/v2",
        auth_token="entra-token",
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(HTTPException) as exc_info:
        await connector.deprovision_user(
            scim_user_id="entra-99",
            user_email="leaver@acme-it.local",
            mode="delete",
            dry_run=False,
            approval_id=None,
            approval_status=None,
        )
    assert exc_info.value.status_code == 409
    assert len(calls) == 0

    result = await connector.deprovision_user(
        scim_user_id="entra-99",
        user_email="leaver@acme-it.local",
        mode="delete",
        dry_run=False,
        approval_id="app-approved-99",
        approval_status="approved",
    )
    assert result.executed is True
    assert result.method == "DELETE"
    assert result.status_code == 204
    assert len(calls) == 1
    assert calls[0].method == "DELETE"
    assert calls[0].headers["Authorization"] == "Bearer entra-token"

