import { useState } from 'react';
import { Check, Cloud, FileCode2, ShieldAlert, UserPlus, X } from 'lucide-react';
import {
  decideApproval,
  deprovisionScimConnectorUser,
  fetchPlanScimPayload,
  previewProvisioningPlan,
  previewScimConnectorSync,
} from '../api/client';
import type {
  ActorContext,
  DirectoryUser,
  ProvisioningPlan,
  RoleTemplate,
  ScimBulkPayload,
  ScimConnectorSyncPreviewResult,
} from '../types/itAdmin';
import { StatusBadge } from './StatusBadge';

interface IdentityViewProps {
  actor: ActorContext;
  templates: RoleTemplate[];
  users: DirectoryUser[];
  plans: ProvisioningPlan[];
  onRefresh: () => Promise<void>;
  onNotify: (text: string, isError?: boolean) => void;
}

export function IdentityView({
  actor,
  templates,
  users,
  plans,
  onRefresh,
  onNotify,
}: IdentityViewProps) {
  const [planType, setPlanType] = useState<'joiner' | 'mover' | 'leaver'>('joiner');
  const [targetEmail, setTargetEmail] = useState('taylor.brooks@acme-it.local');
  const [targetName, setTargetName] = useState('Taylor Brooks');
  const [toRoleCode, setToRoleCode] = useState('eng-backend');
  const [scimProvider, setScimProvider] = useState<'okta' | 'entra_id' | 'google_workspace'>(
    'okta',
  );
  const [extraApp, setExtraApp] = useState('');
  const [extraRole, setExtraRole] = useState('admin');
  const [extraPrivileged, setExtraPrivileged] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [scimPayloads, setScimPayloads] = useState<Record<string, ScimBulkPayload>>({});
  const [expandedScimId, setExpandedScimId] = useState<string | null>(null);

  // Live Okta / Microsoft Entra ID SCIM 2.0 Connector Dry-Run Sync state
  const [connectorProvider, setConnectorProvider] = useState<'okta' | 'entra_id'>('okta');
  const [connectorBaseUrl, setConnectorBaseUrl] = useState('https://acme.okta.com/api/v1/scim/v2');
  const [connectorToken, setConnectorToken] = useState('demo-scim-readonly-token');
  const [connectorPreview, setConnectorPreview] = useState<ScimConnectorSyncPreviewResult | null>(
    null,
  );

  const canApprove = actor.role === 'it_approver' || actor.role === 'admin';

  function handleConnectorProviderChange(nextProvider: 'okta' | 'entra_id') {
    setConnectorProvider(nextProvider);
    setConnectorBaseUrl(
      nextProvider === 'okta'
        ? 'https://acme.okta.com/api/v1/scim/v2'
        : 'https://graph.microsoft.com/scim/v2',
    );
  }

  async function handleConnectorSyncPreview(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const res = await previewScimConnectorSync(actor, {
        provider: connectorProvider,
        base_url: connectorBaseUrl.trim(),
        auth_token: connectorToken.trim(),
      });
      setConnectorPreview(res);
      onNotify(
        `SCIM ${res.provider} dry-run sync fetched ${res.users_fetched} user(s) and ${res.groups_fetched} group(s) across ${res.pages_fetched} page(s).`,
      );
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'SCIM connector sync preview failed', true);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRequestDeprovision(scimUserId: string, userEmail: string) {
    setSubmitting(true);
    try {
      await deprovisionScimConnectorUser(actor, {
        provider: connectorProvider,
        base_url: connectorBaseUrl.trim(),
        auth_token: connectorToken.trim(),
        scim_user_id: scimUserId,
        user_email: userEmail,
        mode: 'deactivate',
        dry_run: false,
      });
      onNotify(`Deprovisioned ${userEmail} on ${connectorProvider}.`);
      await onRefresh();
    } catch (err) {
      onNotify(
        err instanceof Error ? err.message : 'SCIM deprovisioning requires HITL approval.',
        true,
      );
      await onRefresh();
    } finally {
      setSubmitting(false);
    }
  }

  async function handleExportScim(planId: string) {
    if (expandedScimId === planId) {
      setExpandedScimId(null);
      return;
    }
    if (scimPayloads[planId]) {
      setExpandedScimId(planId);
      return;
    }
    setSubmitting(true);
    try {
      const payload = await fetchPlanScimPayload(actor, planId);
      setScimPayloads((prev) => ({ ...prev, [planId]: payload }));
      setExpandedScimId(planId);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to export SCIM payload', true);
    } finally {
      setSubmitting(false);
    }
  }

  async function handlePreview(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      const requestedExtraApps = extraApp.trim()
        ? [
            {
              app: extraApp.trim(),
              role: extraRole.trim() || 'admin',
              privileged: extraPrivileged,
            },
          ]
        : [];
      const plan = await previewProvisioningPlan(actor, {
        plan_type: planType,
        target_email: targetEmail.trim(),
        target_name: targetName.trim(),
        to_role_code: planType === 'leaver' ? null : toRoleCode || templates[0]?.code || null,
        scim_provider: scimProvider,
        requested_extra_apps: requestedExtraApps,
      });
      onNotify(
        `Created ${plan.plan_type} SCIM dry-run plan for ${plan.target_email} (${plan.risk_level} risk).`,
      );
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to generate SCIM plan', true);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDecision(approvalId: string, decision: 'approved' | 'rejected') {
    setSubmitting(true);
    try {
      await decideApproval(
        actor,
        approvalId,
        decision,
        `${decision} from Identity SCIM view`,
      );
      onNotify(`SCIM provisioning plan ${decision}.`);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Approval action failed', true);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2">
          <UserPlus className="h-4 w-4 text-indigo-600" />
          <h2 className="text-sm font-semibold text-slate-900">
            Joiner / Mover / Leaver SCIM Dry-Run Planner
          </h2>
        </div>
        <p className="mt-1 text-xs text-slate-600">
          Preview exact SCIM operations and least-privilege deviations before any directory
          mutation. Changes apply only after IT Approver sign-off.
        </p>

        <form onSubmit={handlePreview} className="mt-4 grid gap-3 sm:grid-cols-3">
          <div>
            <label className="block text-[11px] font-semibold text-slate-700">
              Lifecycle Type
            </label>
            <select
              aria-label="Lifecycle Type"
              value={planType}
              onChange={(e) => setPlanType(e.target.value as 'joiner' | 'mover' | 'leaver')}
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
            >
              <option value="joiner">Joiner (Onboard)</option>
              <option value="mover">Mover (Role Transfer)</option>
              <option value="leaver">Leaver (Offboard)</option>
            </select>
          </div>

          <div>
            <label className="block text-[11px] font-semibold text-slate-700">Target Email</label>
            <input
              aria-label="Target Email"
              type="email"
              required
              value={targetEmail}
              onChange={(e) => setTargetEmail(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </div>

          <div>
            <label className="block text-[11px] font-semibold text-slate-700">Full Name</label>
            <input
              aria-label="Full Name"
              type="text"
              value={targetName}
              onChange={(e) => setTargetName(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </div>

          {planType !== 'leaver' && (
            <div>
              <label className="block text-[11px] font-semibold text-slate-700">
                Target Role Template
              </label>
              <select
                aria-label="Target Role Template"
                value={toRoleCode}
                onChange={(e) => setToRoleCode(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
              >
                {templates.length === 0 ? (
                  <option value="eng-backend">eng-backend</option>
                ) : (
                  templates.map((t) => (
                    <option key={t.id} value={t.code}>
                      {t.code} — {t.name}
                    </option>
                  ))
                )}
              </select>
            </div>
          )}

          <div>
            <label className="block text-[11px] font-semibold text-slate-700">
              SCIM Provider
            </label>
            <select
              aria-label="SCIM Provider"
              value={scimProvider}
              onChange={(e) =>
                setScimProvider(e.target.value as 'okta' | 'entra_id' | 'google_workspace')
              }
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
            >
              <option value="okta">Okta</option>
              <option value="entra_id">Microsoft Entra ID</option>
              <option value="google_workspace">Google Workspace</option>
            </select>
          </div>

          {planType !== 'leaver' && (
            <div>
              <label className="block text-[11px] font-semibold text-slate-700">
                Extra App Override (Optional)
              </label>
              <div className="mt-1 flex gap-1.5">
                <input
                  aria-label="Extra App"
                  placeholder="e.g. AWS"
                  value={extraApp}
                  onChange={(e) => setExtraApp(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                />
                <input
                  aria-label="Extra Role"
                  placeholder="admin"
                  value={extraRole}
                  onChange={(e) => setExtraRole(e.target.value)}
                  className="w-24 rounded-lg border border-slate-300 px-2 py-1.5 text-xs"
                />
              </div>
              <label className="mt-1 inline-flex items-center gap-1 text-[11px] text-slate-600">
                <input
                  type="checkbox"
                  checked={extraPrivileged}
                  onChange={(e) => setExtraPrivileged(e.target.checked)}
                />
                Privileged override
              </label>
            </div>
          )}

          <div className="flex items-end sm:col-span-3">
            <button
              type="submit"
              disabled={submitting || actor.role === 'viewer'}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              {submitting ? 'Generating...' : 'Preview SCIM Dry-Run Plan'}
            </button>
          </div>
        </form>
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2">
          <Cloud className="h-4 w-4 text-indigo-600" />
          <h2 className="text-sm font-semibold text-slate-900">
            Live Okta &amp; Entra ID SCIM 2.0 Connector (Dry-Run Sync)
          </h2>
        </div>
        <p className="mt-1 text-xs text-slate-600">
          SSRF-guarded, HTTPS-only paginated /Users and /Groups diff preview. Mutating SCIM
          deprovisioning is blocked with HTTP 409 until IT Approver sign-off.
        </p>

        <form onSubmit={handleConnectorSyncPreview} className="mt-4 grid gap-3 sm:grid-cols-4">
          <div>
            <label className="block text-[11px] font-semibold text-slate-700">IdP Connector</label>
            <select
              aria-label="IdP Connector"
              value={connectorProvider}
              onChange={(e) =>
                handleConnectorProviderChange(e.target.value as 'okta' | 'entra_id')
              }
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
            >
              <option value="okta">Okta SCIM 2.0</option>
              <option value="entra_id">Microsoft Entra ID SCIM 2.0</option>
            </select>
          </div>

          <div className="sm:col-span-2">
            <label className="block text-[11px] font-semibold text-slate-700">
              SCIM 2.0 Base URL
            </label>
            <input
              aria-label="SCIM Base URL"
              type="url"
              required
              value={connectorBaseUrl}
              onChange={(e) => setConnectorBaseUrl(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
            />
          </div>

          <div>
            <label className="block text-[11px] font-semibold text-slate-700">
              Bearer / SSWS Token
            </label>
            <input
              aria-label="SCIM Auth Token"
              type="password"
              required
              value={connectorToken}
              onChange={(e) => setConnectorToken(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </div>

          <div className="sm:col-span-4">
            <button
              type="submit"
              disabled={submitting || actor.role === 'viewer'}
              className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {submitting ? 'Syncing...' : 'Run SCIM Connector Dry-Run Sync'}
            </button>
          </div>
        </form>

        {connectorPreview && (
          <div className="mt-4 space-y-2.5 rounded-lg border border-indigo-200 bg-indigo-50/50 p-3.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="font-semibold text-indigo-950">
                Dry-Run Sync Preview ({connectorPreview.provider}) ·{' '}
                {connectorPreview.users_fetched} user(s), {connectorPreview.groups_fetched} group(s)
                across {connectorPreview.pages_fetched} page(s)
              </p>
              <StatusBadge value={connectorPreview.dry_run ? 'dry_run' : 'live'} />
            </div>

            <div className="space-y-1.5">
              {connectorPreview.diff.map((item, idx) => (
                <div
                  key={`${item.action}-${item.target}-${idx}`}
                  className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-[11px] ${
                    item.requires_hitl
                      ? 'border-rose-200 bg-rose-50 text-rose-900'
                      : 'border-slate-200 bg-white text-slate-800'
                  }`}
                >
                  <div>
                    <span className="font-mono font-semibold">{item.action}</span> ·{' '}
                    <span>{item.target}</span>
                    {item.requires_hitl && (
                      <span className="ml-2 rounded bg-rose-200 px-1.5 py-0.5 text-[10px] font-bold text-rose-900">
                        HITL Required
                      </span>
                    )}
                  </div>
                  {item.action === 'deprovision_remote_required' &&
                    typeof item.details.scim_id === 'string' && (
                      <button
                        type="button"
                        disabled={submitting || actor.role === 'viewer'}
                        onClick={() =>
                          handleRequestDeprovision(String(item.details.scim_id), item.target)
                        }
                        className="rounded-md bg-rose-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-rose-800 disabled:opacity-50"
                      >
                        Request Deprovision (HITL)
                      </button>
                    )}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-slate-900">
          SCIM Provisioning Plans ({plans.length})
        </h3>
        {plans.length === 0 ? (
          <div className="rounded-xl border border-slate-200 bg-white p-5 text-xs text-slate-500">
            No provisioning plans generated yet.
          </div>
        ) : (
          plans.map((plan) => (
            <article
              key={plan.id}
              className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-bold uppercase text-indigo-700">
                      {plan.plan_type}
                    </span>
                    <span className="text-sm font-semibold text-slate-900">
                      {plan.target_name} ({plan.target_email})
                    </span>
                    <StatusBadge value={plan.status} />
                    <StatusBadge value={plan.risk_level} />
                  </div>
                  <p className="mt-1 text-xs text-slate-600">
                    Provider: {plan.scim_provider} · Role: {plan.from_role_code ?? 'none'} →{' '}
                    {plan.to_role_code ?? 'terminated'}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => handleExportScim(plan.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100"
                  >
                    <FileCode2 className="h-3.5 w-3.5" />
                    {expandedScimId === plan.id ? 'Hide SCIM JSON' : 'Export SCIM 2.0 JSON'}
                  </button>
                  {plan.status === 'pending_approval' && plan.approval_id && (
                    <>
                      <button
                        type="button"
                        disabled={!canApprove || submitting}
                        onClick={() => handleDecision(plan.approval_id!, 'approved')}
                        className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-40"
                      >
                        <Check className="h-3.5 w-3.5" />
                        Approve &amp; Apply
                      </button>
                      <button
                        type="button"
                        disabled={!canApprove || submitting}
                        onClick={() => handleDecision(plan.approval_id!, 'rejected')}
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-100 disabled:opacity-40"
                      >
                        <X className="h-3.5 w-3.5" />
                        Reject
                      </button>
                    </>
                  )}
                </div>
              </div>

              {plan.least_privilege_warnings_json.length > 0 && (
                <div className="mt-3 rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-xs text-amber-900">
                  <div className="flex items-center gap-1.5 font-semibold">
                    <ShieldAlert className="h-3.5 w-3.5" />
                    Least-Privilege Warnings
                  </div>
                  <ul className="mt-1 list-disc pl-4">
                    {plan.least_privilege_warnings_json.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="mt-3 grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                {plan.scim_diff_json.map((op, idx) => (
                  <div
                    key={idx}
                    className={`rounded-lg border px-2.5 py-2 text-[11px] ${
                      op.action.startsWith('revoke') || op.action === 'suspend_user'
                        ? 'border-rose-200 bg-rose-50/70 text-rose-900'
                        : 'border-slate-200 bg-slate-50 text-slate-800'
                    }`}
                  >
                    <span className="font-mono font-semibold">{op.action}</span>{' '}
                    <span>→ {op.target}</span>
                    {op.privileged && (
                      <span className="ml-1.5 rounded bg-amber-200 px-1 text-[10px] font-bold text-amber-900">
                        PRIV
                      </span>
                    )}
                  </div>
                ))}
              </div>
              <p className="mt-2.5 text-[11px] text-slate-500">{plan.llm_rationale}</p>

              {expandedScimId === plan.id && scimPayloads[plan.id] && (
                <div className="mt-3 rounded-lg border border-slate-800 bg-slate-900 p-3 text-[11px] text-emerald-300">
                  <div className="mb-1.5 font-semibold text-slate-200">
                    RFC 7644 SCIM 2.0 BulkRequest Payload
                  </div>
                  <pre className="max-h-60 overflow-auto font-mono">
                    {JSON.stringify(scimPayloads[plan.id], null, 2)}
                  </pre>
                </div>
              )}
            </article>
          ))
        )}
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h3 className="text-sm font-semibold text-slate-900">
          Directory Users ({users.length})
        </h3>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-[11px] uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Employee</th>
                <th className="py-2 pr-3">Department</th>
                <th className="py-2 pr-3">Role Template</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Active Apps</th>
                <th className="py-2">MFA</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2 pr-3">
                    <div className="font-semibold text-slate-900">{u.full_name}</div>
                    <div className="text-[11px] text-slate-500">{u.email}</div>
                  </td>
                  <td className="py-2 pr-3 text-slate-700">{u.department}</td>
                  <td className="py-2 pr-3 font-mono text-[11px] text-slate-700">
                    {u.role_template_code ?? '—'}
                  </td>
                  <td className="py-2 pr-3">
                    <StatusBadge value={u.employment_status} />
                  </td>
                  <td className="py-2 pr-3 font-semibold text-slate-900">
                    {u.active_entitlements_count}
                  </td>
                  <td className="py-2">{u.mfa_enrolled ? 'Enrolled' : 'Missing'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
