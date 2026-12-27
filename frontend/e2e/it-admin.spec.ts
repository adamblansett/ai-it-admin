import { expect, test, type Page } from '@playwright/test';

interface MockApproval {
  id: string;
  entity_type: string;
  entity_id: string;
  action_requested: string;
  summary: string;
  diff_preview_json: unknown;
  risk_level: string;
  status: string;
  requested_by: string;
  decided_by: string | null;
  decision_notes: string | null;
  created_at: string;
  decided_at: string | null;
}

interface MockFinding {
  id: string;
  audit_run_id: string;
  entitlement_id: string;
  finding_type: string;
  severity: string;
  app_name: string;
  user_email: string;
  detail: string;
  recommended_action: string;
  status: string;
  approval_id: string | null;
  created_at: string;
}

async function installMockItAdminApi(page: Page) {
  const approvals: MockApproval[] = [
    {
      id: 'app-scim-1',
      entity_type: 'provisioning_plan',
      entity_id: 'plan-1',
      action_requested: 'scim_joiner_provisioning',
      summary: 'Joiner SCIM plan for jordan.rivera@acme-it.local (4 operations via okta)',
      diff_preview_json: [],
      risk_level: 'high',
      status: 'pending',
      requested_by: 'operator@acme-it.local',
      decided_by: null,
      decision_notes: null,
      created_at: '2026-12-27T01:00:00Z',
      decided_at: null,
    },
  ];

  const findings: MockFinding[] = [
    {
      id: 'find-orphan-1',
      audit_run_id: 'scan-0',
      entitlement_id: 'ent-1',
      finding_type: 'orphaned_account',
      severity: 'critical',
      app_name: 'GitHub',
      user_email: 'alex.leaver@acme-it.local',
      detail: 'Active GitHub entitlement (admin) for alex.leaver@acme-it.local is orphaned.',
      recommended_action: 'Suspend GitHub account and revoke API tokens.',
      status: 'open',
      approval_id: null,
      created_at: '2026-12-27T01:00:00Z',
    },
    {
      id: 'find-mfa-2',
      audit_run_id: 'scan-0',
      entitlement_id: 'ent-2',
      finding_type: 'missing_mfa',
      severity: 'high',
      app_name: 'Datadog',
      user_email: 'maya.patel@acme-it.local',
      detail: 'MFA is disabled on Datadog account for maya.patel@acme-it.local.',
      recommended_action: 'Enforce hardware/TOTP MFA policy on Datadog.',
      status: 'open',
      approval_id: null,
      created_at: '2026-12-27T01:00:00Z',
    },
  ];

  const scans = [
    {
      id: 'scan-0',
      scope: 'all_saas',
      total_entitlements_scanned: 12,
      findings_count: 2,
      critical_count: 1,
      high_count: 1,
      medium_count: 0,
      stale_tokens_count: 0,
      orphaned_accounts_count: 1,
      privilege_drift_count: 0,
      llm_summary: 'Initial SaaS access audit flagged 1 orphaned admin account and 1 MFA gap.',
      llm_provider: 'mock',
      run_by: 'celery-scheduler@acme-it.local',
      created_at: '2026-12-27T01:00:00Z',
    },
  ];

  const plans = [
    {
      id: 'plan-1',
      plan_type: 'joiner',
      target_email: 'jordan.rivera@acme-it.local',
      target_name: 'Jordan Rivera',
      department: 'Engineering',
      from_role_code: null,
      to_role_code: 'eng-backend',
      scim_provider: 'okta',
      scim_diff_json: [
        {
          action: 'create_user',
          resource_type: 'User',
          target: 'jordan.rivera@acme-it.local',
          details: { full_name: 'Jordan Rivera' },
          privileged: false,
        },
        {
          action: 'grant_app',
          resource_type: 'Application',
          target: 'GitHub',
          details: { role: 'maintainer' },
          privileged: false,
        },
      ],
      least_privilege_warnings_json: [],
      risk_level: 'high',
      llm_rationale: 'Least-privilege joiner SCIM diff verified.',
      llm_provider: 'mock',
      status: 'pending_approval',
      approval_id: 'app-scim-1',
      requested_by: 'operator@acme-it.local',
      created_at: '2026-12-27T01:00:00Z',
      applied_at: null,
    },
  ];

  const auditEvents = [
    {
      id: 'ev-1',
      sequence_no: 1,
      event_type: 'access_audit.scan_completed',
      actor_email: 'celery-scheduler@acme-it.local',
      actor_role: 'admin',
      entity_type: 'access_audit_run',
      entity_id: 'scan-0',
      action: 'scanned',
      details_json: { scope: 'all_saas' },
      prev_hash: 'GENESIS',
      event_hash: 'a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef',
      created_at: '2026-12-27T01:00:00Z',
    },
  ];

  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();

    if (path === '/api/v1/health') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          status: 'ok',
          service: 'ai-it-admin',
          app_name: 'AI IT Administrator',
          version: '0.2.0',
          environment: 'test',
          llm_provider: 'mock',
          db_ready: true,
        }),
      });
    }

    if (path === '/api/v1/overview') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          active_users: 14,
          pending_provisioning_plans: plans.filter((p) => p.status === 'pending_approval').length,
          services_total: 4,
          services_unhealthy: 1,
          expiring_certs_count: 1,
          quota_warnings_count: 0,
          firing_alerts_count: 1,
          open_incidents_count: 1,
          open_access_findings: findings.filter((f) => f.status === 'open').length,
          critical_findings_count: findings.filter(
            (f) => f.severity === 'critical' && f.status !== 'remediated',
          ).length,
          stale_tokens_count: 1,
          orphaned_accounts_count: 1,
          privilege_drift_count: 0,
          runbooks_count: 5,
          pending_approvals_count: approvals.filter((a) => a.status === 'pending').length,
          audit_events_count: auditEvents.length,
          audit_chain_valid: true,
          llm_provider: 'mock',
        }),
      });
    }

    if (path === '/api/v1/identity/templates') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 't-1',
            code: 'eng-backend',
            name: 'Backend Software Engineer',
            department: 'Engineering',
            description: 'Least-privilege engineering role',
            allowed_groups_json: ['okta-engineering'],
            allowed_apps_json: [{ app: 'GitHub', role: 'maintainer', privileged: false }],
            requires_mfa: true,
            created_at: '2026-12-27T01:00:00Z',
          },
        ]),
      });
    }

    if (path === '/api/v1/identity/users') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'u-1',
            employee_id: 'EMP-1001',
            email: 'maya.patel@acme-it.local',
            full_name: 'Maya Patel',
            department: 'Platform',
            title: 'Staff SRE',
            role_template_code: 'eng-backend',
            employment_status: 'active',
            manager_email: 'vp-infra@acme-it.local',
            last_login_at: '2026-12-27T00:00:00Z',
            mfa_enrolled: true,
            created_at: '2026-12-27T00:00:00Z',
            updated_at: '2026-12-27T00:00:00Z',
            active_entitlements_count: 2,
          },
        ]),
      });
    }

    if (path === '/api/v1/identity/plans') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(plans),
      });
    }

    if (path === '/api/v1/identity/plans/plan-1/scim-payload') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          schemas: ['urn:ietf:params:scim:api:messages:2.0:BulkRequest'],
          failOnErrors: 1,
          plan_id: 'plan-1',
          plan_type: 'joiner',
          scim_provider: 'okta',
          Operations: [
            {
              method: 'POST',
              path: '/Users',
              bulkId: 'op-1',
              data: { userName: 'jordan.rivera@acme-it.local', active: true },
            },
          ],
        }),
      });
    }

    if (path === '/api/v1/connectors/scim/sync/preview' && method === 'POST') {
      const body = req.postDataJSON() as { provider: 'okta' | 'entra_id'; base_url: string };
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          provider: body.provider,
          base_url: body.base_url,
          dry_run: true,
          users_fetched: 3,
          groups_fetched: 2,
          pages_fetched: 2,
          users: [],
          groups: [],
          diff: [
            {
              action: 'create_local',
              resource_type: 'User',
              target: 'new.hire@acme-it.local',
              details: { scim_id: '00u-new-1', department: 'Engineering' },
              requires_hitl: false,
            },
            {
              action: 'deprovision_remote_required',
              resource_type: 'User',
              target: 'alex.leaver@acme-it.local',
              details: { scim_id: '00u-leaver-99', remote_active: true },
              requires_hitl: true,
            },
          ],
          deprovision_candidates: ['alex.leaver@acme-it.local'],
        }),
      });
    }

    if (path === '/api/v1/connectors/scim/deprovision' && method === 'POST') {
      const body = req.postDataJSON() as {
        provider: string;
        scim_user_id: string;
        user_email: string;
        mode: string;
      };
      const newApprovalId = `app-deprov-${approvals.length + 1}`;
      approvals.unshift({
        id: newApprovalId,
        entity_type: 'scim_deprovision',
        entity_id: body.scim_user_id,
        action_requested: `scim_${body.provider}_${body.mode}_user`,
        summary: `SCIM ${body.provider} ${body.mode} for ${body.user_email} (ID: ${body.scim_user_id})`,
        diff_preview_json: body,
        risk_level: 'critical',
        status: 'pending',
        requested_by: 'it-approver@acme-it.local',
        decided_by: null,
        decision_notes: null,
        created_at: '2026-12-27T01:15:00Z',
        decided_at: null,
      });
      return route.fulfill({
        status: 409,
        contentType: 'application/json',
        body: JSON.stringify({
          detail: {
            message: `SCIM ${body.provider} deprovisioning for ${body.user_email} requires IT Approver sign-off. Approval request '${newApprovalId}' has been queued.`,
            requires_hitl_approval: true,
            approval_id: newApprovalId,
            approval_status: 'pending',
          },
        }),
      });
    }

    if (path === '/api/v1/access-audit/entitlements') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'ent-1',
            app_name: 'GitHub',
            user_email: 'alex.leaver@acme-it.local',
            account_status: 'orphaned',
            assigned_role: 'admin',
            is_privileged: true,
            mfa_enabled: true,
            token_created_at: '2026-06-01T00:00:00Z',
            token_last_used_at: '2026-07-01T00:00:00Z',
            last_login_at: '2026-07-01T00:00:00Z',
            expected_by_role: false,
            created_at: '2026-06-01T00:00:00Z',
          },
        ]),
      });
    }

    if (path === '/api/v1/access-audit/scans' && method === 'POST') {
      const nextScan = {
        id: `scan-${scans.length}`,
        scope: 'all_saas',
        total_entitlements_scanned: 14,
        findings_count: findings.length,
        critical_count: 1,
        high_count: 1,
        medium_count: 0,
        stale_tokens_count: 0,
        orphaned_accounts_count: 1,
        privilege_drift_count: 0,
        llm_summary: 'On-demand scan confirmed 1 orphaned GitHub admin and 1 Datadog MFA finding.',
        llm_provider: 'mock',
        run_by: 'it-approver@acme-it.local',
        created_at: '2026-12-27T01:10:00Z',
      };
      scans.unshift(nextScan);
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(nextScan),
      });
    }

    if (path === '/api/v1/access-audit/scans') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(scans),
      });
    }

    if (path === '/api/v1/access-audit/findings') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(findings),
      });
    }

    const remMatch = path.match(/^\/api\/v1\/access-audit\/findings\/([^/]+)\/request-remediation$/);
    if (remMatch && method === 'POST') {
      const finding = findings.find((f) => f.id === remMatch[1]);
      if (finding) {
        const approvalId = `app-finding-${approvals.length + 1}`;
        finding.status = 'pending_approval';
        finding.approval_id = approvalId;
        approvals.unshift({
          id: approvalId,
          entity_type: 'access_finding',
          entity_id: finding.id,
          action_requested: 'suspend_orphaned_account',
          summary: `[${finding.app_name}] ${finding.recommended_action} (${finding.user_email})`,
          diff_preview_json: { finding_type: finding.finding_type },
          risk_level: finding.severity,
          status: 'pending',
          requested_by: 'it-approver@acme-it.local',
          decided_by: null,
          decision_notes: null,
          created_at: '2026-12-27T01:12:00Z',
          decided_at: null,
        });
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(finding),
        });
      }
    }

    if (path === '/api/v1/governance/approvals') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(approvals),
      });
    }

    const decideMatch = path.match(/^\/api\/v1\/governance\/approvals\/([^/]+)\/decide$/);
    if (decideMatch && method === 'POST') {
      const body = req.postDataJSON() as { decision: 'approved' | 'rejected'; notes: string };
      const target = approvals.find((a) => a.id === decideMatch[1]);
      if (target) {
        target.status = body.decision;
        target.decided_by = 'it-approver@acme-it.local';
        target.decision_notes = body.notes || `${body.decision} in E2E`;
        target.decided_at = '2026-12-27T01:20:00Z';
        auditEvents.unshift({
          id: `ev-${auditEvents.length + 1}`,
          sequence_no: auditEvents.length + 1,
          event_type: 'approval.decided',
          actor_email: 'it-approver@acme-it.local',
          actor_role: 'it_approver',
          entity_type: target.entity_type,
          entity_id: target.entity_id,
          action: body.decision,
          details_json: { approval_id: target.id, decision: body.decision },
          prev_hash: auditEvents[0]?.event_hash ?? 'GENESIS',
          event_hash: 'deadbeef0123456789abcdef0123456789abcdef01234567',
          created_at: '2026-12-27T01:20:00Z',
        });
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(target),
        });
      }
    }

    if (path === '/api/v1/governance/audit/events') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(auditEvents),
      });
    }

    if (path === '/api/v1/governance/audit/events/verify') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          valid: true,
          total_events: auditEvents.length,
          head_hash: auditEvents[0]?.event_hash ?? 'GENESIS',
          broken_sequence_no: null,
          message: `All ${auditEvents.length} audit events verified intact.`,
        }),
      });
    }

    if (
      path === '/api/v1/telemetry/services' ||
      path === '/api/v1/telemetry/alerts' ||
      path === '/api/v1/telemetry/incidents' ||
      path === '/api/v1/runbooks' ||
      path === '/api/v1/runbooks/drafts' ||
      path === '/api/v1/integrations/webhooks'
    ) {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([]),
      });
    }

    return route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ detail: `Unhandled mock route: ${method} ${path}` }),
    });
  });
}

test.describe('AI IT Administrator E2E Workflows', () => {
  test('renders IT Admin dashboard overview and supports RBAC role switching', async ({ page }) => {
    await installMockItAdminApi(page);
    await page.goto('/');

    await expect(page.getByRole('heading', { name: 'AI IT Administrator' })).toBeVisible();
    await expect(page.getByText('API Healthy (mock)')).toBeVisible();

    const roleSelect = page.getByLabel('Actor Role');
    await roleSelect.selectOption('operator');
    await expect(page.getByRole('status')).toContainText('operator@acme-it.local');

    await roleSelect.selectOption('it_approver');
    await expect(page.getByRole('status')).toContainText('it-approver@acme-it.local');
  });

  test('executes access audit scan, filters findings, and queues HITL remediation', async ({
    page,
  }) => {
    await installMockItAdminApi(page);
    await page.goto('/');

    await page.getByRole('button', { name: /Access Audits/i }).click();
    await expect(page.getByText('SaaS Access Control & Entitlement Audit')).toBeVisible();

    await page.getByRole('button', { name: /Run Access Audit Scan/i }).click();
    await expect(page.getByRole('status')).toContainText('14 entitlements scanned');

    // Filter to orphaned accounts and request HITL remediation approval
    await page.getByRole('button', { name: 'Orphaned', exact: true }).click();
    await expect(page.getByText(/GitHub · alex\.leaver@acme-it\.local/)).toBeVisible();
    await expect(page.getByText(/Datadog · maya\.patel@acme-it\.local/)).not.toBeVisible();

    await page.getByRole('button', { name: 'Request Approval' }).click();
    await expect(page.getByRole('status')).toContainText(
      'Queued remediation request for IT Approver sign-off.',
    );
  });

  test('runs Okta & Entra ID SCIM connector dry-run preview and enforces HTTP 409 HITL gate', async ({
    page,
  }) => {
    await installMockItAdminApi(page);
    await page.goto('/');

    await page.getByRole('button', { name: /Identity & SCIM/i }).click();
    await expect(
      page.getByText('Live Okta & Entra ID SCIM 2.0 Connector (Dry-Run Sync)'),
    ).toBeVisible();

    // Switch connector to Microsoft Entra ID and run paginated dry-run sync preview
    await page.getByLabel('IdP Connector').selectOption('entra_id');
    await expect(page.getByLabel('SCIM Base URL')).toHaveValue(
      'https://graph.microsoft.com/scim/v2',
    );

    await page.getByRole('button', { name: 'Run SCIM Connector Dry-Run Sync' }).click();
    await expect(
      page.getByText(/Dry-Run Sync Preview \(entra_id\) · 3 user\(s\), 2 group\(s\)/),
    ).toBeVisible();
    await expect(page.getByText('deprovision_remote_required')).toBeVisible();
    await expect(page.getByText('HITL Required')).toBeVisible();

    // Attempt live deprovision -> blocked with HTTP 409 and queued in Approvals
    await page.getByRole('button', { name: 'Request Deprovision (HITL)' }).click();
    await expect(page.getByRole('status')).toContainText('requires IT Approver sign-off');

    // Export RFC 7644 SCIM 2.0 BulkRequest JSON for existing plan
    await page.getByRole('button', { name: 'Export SCIM 2.0 JSON' }).click();
    await expect(page.getByText('RFC 7644 SCIM 2.0 BulkRequest Payload')).toBeVisible();
  });

  test('completes HITL approval workflow and verifies SHA-256 audit chain integrity', async ({
    page,
  }) => {
    await installMockItAdminApi(page);
    await page.goto('/');

    // Queue a SCIM deprovision approval first
    await page.getByRole('button', { name: /Identity & SCIM/i }).click();
    await page.getByRole('button', { name: 'Run SCIM Connector Dry-Run Sync' }).click();
    await page.getByRole('button', { name: 'Request Deprovision (HITL)' }).click();

    // Navigate to Approvals & Audit and approve the queued SCIM deprovisioning gate
    await page.getByRole('button', { name: /Approvals & Audit/i }).click();
    await expect(
      page.getByText(/SCIM okta deactivate for alex\.leaver@acme-it\.local/),
    ).toBeVisible();

    const firstNotes = page.getByPlaceholder('Decision rationale...').first();
    await firstNotes.fill('Verified HR termination ticket #991');
    await page.getByRole('button', { name: 'Approve', exact: true }).first().click();

    await expect(page.getByRole('status')).toContainText('Approval request approved.');
    await expect(page.getByText(/Verified HR termination ticket #991/)).toBeVisible();

    // Verify tamper-evident SHA-256 audit chain
    await page.getByRole('button', { name: 'Verify Integrity' }).click();
    await expect(page.getByRole('status')).toContainText('audit events verified intact.');
  });
});
