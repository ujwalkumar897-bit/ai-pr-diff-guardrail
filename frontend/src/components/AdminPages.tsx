import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { apiFetch } from '../api';
import { Card, EmptyState, StatusPill } from './ui';

export function RepositoriesPage({
  demoMode,
  onToast,
}: {
  demoMode: boolean;
  onToast: (msg: string) => void;
}) {
  const qc = useQueryClient();
  const [search, setSearch] = useState('');
  const [newName, setNewName] = useState('');

  const { data: realRepos, isLoading: reposLoading, error: reposError } = useQuery({
    queryKey: ['repositories', search],
    enabled: !demoMode,
    queryFn: () => apiFetch(`/api/v1/repositories${search ? `?search=${encodeURIComponent(search)}` : ''}`),
  });
  const { data: demoWs, isLoading: demoLoading, error: demoError } = useQuery({
    queryKey: ['demo-workspace'],
    queryFn: () => apiFetch('/api/v1/demo/workspace'),
    enabled: demoMode,
  });

  const isLoading = demoMode ? demoLoading : reposLoading;
  const error = demoMode ? demoError : reposError;
  const rawItems = demoMode ? demoWs?.repositories || [] : realRepos?.items || [];
  const items = demoMode && search
    ? rawItems.filter((r: any) => String(r.name || '').toLowerCase().includes(search.toLowerCase()))
    : rawItems;

  async function connectRepo() {
    if (!newName.trim()) return onToast('Enter owner/repo');
    try {
      await apiFetch('/api/v1/repositories', {
        method: 'POST',
        body: JSON.stringify({ name: newName.trim() }),
      });
      setNewName('');
      qc.invalidateQueries({ queryKey: ['repositories'] });
      onToast(`Connected ${newName}`);
    } catch (e) {
      onToast((e as Error).message);
    }
  }

  return (
    <Card
      title={demoMode ? 'Sample Repositories (Demo Workspace)' : 'Connected Repositories'}
      action={
        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter repositories..."
            className="px-2.5 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
          />
          {!demoMode && (
            <>
              <input
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="owner/repo"
                className="px-2.5 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
              />
              <button
                onClick={connectRepo}
                className="px-3 py-1 rounded bg-indigo-600 text-white text-xs font-medium"
              >
                Connect
              </button>
            </>
          )}
        </div>
      }
    >
      {isLoading ? (
        <EmptyState message="Loading repositories..." />
      ) : error ? (
        <div className="text-xs text-rose-500 py-6">Failed to load repositories: {(error as Error).message}</div>
      ) : items.length === 0 ? (
        <EmptyState message="No repositories connected yet. Connect a repository or run a PR scan." />
      ) : (
        <div className="overflow-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
              <th className="text-left py-2">Repository</th>
              <th className="text-left py-2">Branch</th>
              <th className="text-left py-2">Risk / Files</th>
              <th className="text-left py-2">Status</th>
            </tr>
          </thead>
          <tbody>
            {items.map((r: any) => (
              <tr key={r.name} className="border-b border-zinc-200/40 dark:border-zinc-800/40">
                <td className="py-2 font-semibold">{r.name}</td>
                <td className="py-2 font-mono">{r.default_branch}</td>
                <td className="py-2">
                  {r.risk_score ? <StatusPill value={r.risk_score} /> : (r.files || []).join(', ')}
                </td>
                <td className="py-2"><StatusPill value={r.status} /></td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
    </Card>
  );
}

export function AIReviewsPage({ demoMode = false }: { demoMode?: boolean }) {
  const { data: realData, isLoading: realLoading, error: realError } = useQuery({
    queryKey: ['ai-reviews'],
    enabled: !demoMode,
    queryFn: () => apiFetch('/api/v1/analyses?limit=25'),
  });
  const { data: demoStats, isLoading: demoLoading, error: demoError } = useQuery({
    queryKey: ['dashboard-stats', true, ''],
    enabled: demoMode,
    queryFn: () => apiFetch('/api/v1/demo/stats'),
  });
  const items = demoMode ? demoStats?.recent_reviews || [] : realData?.items || [];
  const isLoading = demoMode ? demoLoading : realLoading;
  const error = demoMode ? demoError : realError;

  return (
    <Card
      title={demoMode ? 'AI Code Review Telemetry (Demo)' : 'AI Code Review & Validation Telemetry'}
      subtitle={demoMode ? 'Live telemetry from deterministic analysis of the 8 bundled sample PRs.' : undefined}
    >
      {isLoading ? (
        <EmptyState message="Loading review telemetry..." />
      ) : error ? (
        <div className="text-xs text-rose-500 py-6">Failed to load reviews: {(error as Error).message}</div>
      ) : items.length === 0 ? (
        <EmptyState message="No PR reviews recorded yet." />
      ) : (
        <div className="overflow-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
              <th className="text-left py-2">PR</th>
              <th className="text-left py-2">Model &amp; Prompt</th>
              <th className="text-left py-2">AI Status</th>
              <th className="text-left py-2">Duration / Tokens / Cost</th>
              <th className="text-left py-2">Findings (Det / AI)</th>
              <th className="text-left py-2">Diff</th>
            </tr>
          </thead>
          <tbody>
            {items.map((a: any) => {
              const m = a.metadata || {};
              const det = (a.findings || []).filter((f: any) => f.source === 'deterministic').length;
              const ai = (a.findings || []).filter((f: any) => f.source === 'ai').length;
              return (
                <tr key={a.pr_id || a.id} className="border-b border-zinc-200/40 dark:border-zinc-800/40">
                  <td className="py-2">
                    <div className="font-medium">{a.title}</div>
                    <div className="text-[11px] text-zinc-500">{a.repo_name}</div>
                  </td>
                  <td className="py-2 font-mono">{m.model_used || 'deterministic-only'} ({m.prompt_version || 'none'})</td>
                  <td className="py-2"><StatusPill value={m.ai_status || 'not_requested'} /></td>
                  <td className="py-2">{m.duration_ms || 0} ms · {m.tokens_used || 0} tok · ${Number(m.estimated_cost_usd || 0).toFixed(4)}</td>
                  <td className="py-2">{det} / {ai}</td>
                  <td className="py-2">{m.diff_truncated ? 'Truncated' : 'Full'}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
      )}
    </Card>
  );
}

export function PolicyPage({ onToast }: { onToast: (msg: string) => void }) {
  const [form, setForm] = useState({
    policy_version: '1.1.0',
    fail_on_risk: 'high',
    max_critical: 0,
    max_high: 0,
    max_medium: 5,
    min_confidence: 0.3,
    require_evidence: true,
    fail_on_ai_error: true,
    blocked_cwes: '',
  });
  const [preview, setPreview] = useState<Record<string, any> | null>(null);

  const { data } = useQuery({
    queryKey: ['policy-config'],
    queryFn: () => apiFetch('/api/v1/policies'),
  });

  useEffect(() => {
    if (data?.config) {
      const c = data.config;
      setForm({
        policy_version: data.version || '1.1.0',
        fail_on_risk: c.fail_on_risk || 'high',
        max_critical: c.max_critical ?? 0,
        max_high: c.max_high ?? 0,
        max_medium: c.max_medium ?? 5,
        min_confidence: c.min_confidence ?? 0.3,
        require_evidence: c.require_evidence ?? true,
        fail_on_ai_error: c.fail_on_ai_error ?? true,
        blocked_cwes: (c.blocked_cwes || []).join(','),
      });
    }
  }, [data]);

  function payload() {
    return {
      ...form,
      blocked_cwes: form.blocked_cwes.split(',').map((s) => s.trim()).filter(Boolean),
    };
  }

  async function save() {
    try {
      await apiFetch('/api/v1/policies', { method: 'PUT', body: JSON.stringify(payload()) });
      onToast('Policy saved');
    } catch (e) {
      onToast((e as Error).message);
    }
  }

  async function runPreview() {
    try {
      const res = await apiFetch('/api/v1/policies/preview', { method: 'POST', body: JSON.stringify(payload()) });
      setPreview(res.previews || {});
    } catch (e) {
      onToast((e as Error).message);
    }
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <Card title="Enterprise Policy Gate Configuration">
        <div className="grid grid-cols-2 gap-3 text-xs">
          <label>
            Version
            <input
              type="text"
              value={form.policy_version}
              onChange={(e) => setForm({ ...form, policy_version: e.target.value })}
              className="w-full mt-1 px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
            />
          </label>
          <label>
            Fail on Risk
            <select
              value={form.fail_on_risk}
              onChange={(e) => setForm({ ...form, fail_on_risk: e.target.value })}
              className="w-full mt-1 px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
            >
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="critical">Critical</option>
              <option value="never">Never</option>
            </select>
          </label>
          <label>
            Max Critical
            <input
              type="number"
              value={form.max_critical}
              onChange={(e) => setForm({ ...form, max_critical: Number(e.target.value) })}
              className="w-full mt-1 px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
            />
          </label>
          <label>
            Max High
            <input
              type="number"
              value={form.max_high}
              onChange={(e) => setForm({ ...form, max_high: Number(e.target.value) })}
              className="w-full mt-1 px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
            />
          </label>
          <label>
            Min Confidence
            <input
              type="number"
              step="0.05"
              value={form.min_confidence}
              onChange={(e) => setForm({ ...form, min_confidence: Number(e.target.value) })}
              className="w-full mt-1 px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
            />
          </label>
          <label>
            Blocked CWEs
            <input
              type="text"
              value={form.blocked_cwes}
              onChange={(e) => setForm({ ...form, blocked_cwes: e.target.value })}
              placeholder="CWE-78,CWE-89"
              className="w-full mt-1 px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
            />
          </label>
        </div>
        <div className="flex flex-wrap gap-4 my-3 text-xs">
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={form.require_evidence}
              onChange={(e) => setForm({ ...form, require_evidence: e.target.checked })}
            />
            Require Evidence
          </label>
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={form.fail_on_ai_error}
              onChange={(e) => setForm({ ...form, fail_on_ai_error: e.target.checked })}
            />
            Fail Closed on AI Error
          </label>
        </div>
        <div className="flex gap-2">
          <button onClick={save} className="px-3 py-1.5 rounded bg-indigo-600 text-white text-xs font-medium">
            Save Policy
          </button>
          <button
            onClick={runPreview}
            className="px-3 py-1.5 rounded border border-zinc-300 dark:border-zinc-700 text-xs"
          >
            Preview Impact
          </button>
        </div>
      </Card>

      <Card title="Live Policy Decision Preview">
        {!preview ? (
          <EmptyState message="Click Preview Impact to evaluate how this policy handles sample severity scenarios." />
        ) : (
          <div className="space-y-2 text-xs">
            {Object.entries(preview).map(([k, v]: [string, any]) => (
              <div key={k} className="flex items-center justify-between py-2 border-b border-zinc-200/50 dark:border-zinc-800/50">
                <code>{k}</code>
                <StatusPill value={v.status} />
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

export function AuditLogsPage() {
  const [search, setSearch] = useState('');
  const { data, isLoading, error } = useQuery({
    queryKey: ['audit-logs', search],
    queryFn: () => apiFetch(`/api/v1/audit-logs${search ? `?search=${encodeURIComponent(search)}` : ''}`),
  });
  const items = data?.items || [];

  return (
    <Card
      title="Security & Compliance Audit Logs"
      action={
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search actor, action..."
          className="px-2.5 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
        />
      }
    >
      {isLoading ? (
        <EmptyState message="Loading audit logs..." />
      ) : error ? (
        <div className="text-xs text-rose-500 py-6">Failed to load audit logs: {(error as Error).message}</div>
      ) : items.length === 0 ? (
        <EmptyState message="No audit events recorded yet." />
      ) : (
        <div className="overflow-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
              <th className="text-left py-2">ID</th>
              <th className="text-left py-2">Actor</th>
              <th className="text-left py-2">Action</th>
              <th className="text-left py-2">Resource</th>
              <th className="text-left py-2">Detail</th>
              <th className="text-left py-2">Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {items.map((l: any) => (
              <tr key={l.id} className="border-b border-zinc-200/40 dark:border-zinc-800/40">
                <td className="py-2">#{l.id}</td>
                <td className="py-2 font-mono">{l.actor}</td>
                <td className="py-2 font-mono">{l.action}</td>
                <td className="py-2 font-mono">{l.resource}</td>
                <td className="py-2 text-zinc-500">{l.detail || '-'}</td>
                <td className="py-2 text-zinc-500">{String(l.created_at).slice(0, 19).replace('T', ' ')}</td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
    </Card>
  );
}

export function IntegrationsPage({ onToast }: { onToast: (msg: string) => void }) {
  const [repo, setRepo] = useState('');
  const [prNum, setPrNum] = useState('');
  const [publish, setPublish] = useState(false);
  const [prs, setPrs] = useState<any[]>([]);
  const [output, setOutput] = useState<any>(null);

  async function fetchPrs() {
    if (!repo.trim()) return onToast('Enter owner/repo');
    try {
      const res = await apiFetch(`/api/v1/github/pulls?repo=${encodeURIComponent(repo.trim())}`);
      setPrs(res.items || []);
    } catch (e) {
      onToast((e as Error).message);
    }
  }

  async function reviewPr() {
    if (!repo.trim() || !prNum) return onToast('Enter repo and PR #');
    try {
      const res = await apiFetch('/api/v1/github/review', {
        method: 'POST',
        body: JSON.stringify({ repo: repo.trim(), pr_number: Number(prNum), publish }),
      });
      setOutput(res);
    } catch (e) {
      onToast((e as Error).message);
    }
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <Card title="GitHub Pull Request Integration">
        <div className="flex flex-wrap gap-2 mb-3 text-xs">
          <input
            type="text"
            value={repo}
            onChange={(e) => setRepo(e.target.value)}
            placeholder="owner/repository"
            className="flex-1 px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
          />
          <input
            type="number"
            value={prNum}
            onChange={(e) => setPrNum(e.target.value)}
            placeholder="PR #"
            className="w-24 px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs mb-3">
          <button onClick={fetchPrs} className="px-2.5 py-1.5 rounded border border-zinc-300 dark:border-zinc-700">
            List Open PRs
          </button>
          <label className="flex items-center gap-1.5">
            <input type="checkbox" checked={publish} onChange={(e) => setPublish(e.target.checked)} />
            Publish Comment
          </label>
          <button onClick={reviewPr} className="px-3 py-1.5 rounded bg-indigo-600 text-white font-medium">
            Review GitHub PR
          </button>
        </div>
        {prs.length > 0 && (
          <div className="space-y-1 text-xs mb-3">
            {prs.map((p) => (
              <button
                key={p.number}
                onClick={() => setPrNum(String(p.number))}
                className="block w-full text-left px-2 py-1 rounded hover:bg-zinc-100 dark:hover:bg-zinc-800"
              >
                #{p.number} {p.title} ({p.author})
              </button>
            ))}
          </div>
        )}
        {output && (
          <pre className="p-2.5 rounded bg-zinc-100 dark:bg-zinc-950 text-[11px] overflow-auto max-h-60">
            {JSON.stringify(output, null, 2)}
          </pre>
        )}
      </Card>

      <Card title="GitHub Actions & Webhook Integration">
        <p className="text-xs text-zinc-500 mb-2">
          Webhook receiver endpoint: <code>POST /api/v1/github/webhook</code> (verifies <code>X-Hub-Signature-256</code> when <code>GITHUB_WEBHOOK_SECRET</code> is set).
        </p>
        <pre className="p-3 rounded bg-zinc-100 dark:bg-zinc-950 text-[11px] overflow-auto font-mono">
{`- name: Run Guardrail PR Gate
  run: |
    pip install -r requirements.txt
    git diff origin/\${{ github.base_ref }}...HEAD > pr.diff
    python -m guardrail analyze --diff pr.diff --format markdown --enforce-policy > report.md`}
        </pre>
      </Card>
    </div>
  );
}

export function DocumentationPage() {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <Card title="CLI & Pipeline Quick Reference">
        <pre className="p-3 rounded bg-zinc-100 dark:bg-zinc-950 text-xs font-mono overflow-auto">
{`# Analyze any unified diff
python -m guardrail analyze --diff samples/diffs/sql_injection.diff --format markdown --enforce-policy

# Run evaluation benchmarks
python -m guardrail eval --dataset evals/datasets/v1.json
python -m guardrail eval --dataset samples/datasets/security_regression.json

# Inspect deterministic rules & system diagnostics
python -m guardrail rules list
python -m guardrail doctor`}
        </pre>
      </Card>
      <Card title="Architecture & Security Guarantees">
        <ul className="text-xs space-y-2 text-zinc-600 dark:text-zinc-300 list-disc pl-4">
          <li>Unified 10-step <code>ReviewService</code> powers API, CLI, GitHub PR reviews, and Demo Mode.</li>
          <li>Context-aware engine separates <code>production_code</code> from <code>test_fixture</code> and <code>eval_dataset</code> entries.</li>
          <li><code>FindingValidator</code> enforces schema, file/line grounding, evidence verification, and deduplication.</li>
          <li>Fail-closed policy gate returns <code>ERROR</code> on AI failures when <code>fail_on_ai_error</code> is enabled.</li>
        </ul>
      </Card>
    </div>
  );
}

export function SettingsPage({ onToast }: { onToast: (msg: string) => void }) {
  const qc = useQueryClient();
  const [keyName, setKeyName] = useState('');
  const [keyRole, setKeyRole] = useState('reviewer');
  const [createdSecret, setCreatedSecret] = useState('');

  const { data: prov } = useQuery({ queryKey: ['prov-status'], queryFn: () => apiFetch('/api/v1/providers/status') });
  const { data: rules } = useQuery({ queryKey: ['rules-list'], queryFn: () => apiFetch('/api/v1/rules') });
  const { data: keys, error: keysErr } = useQuery({
    queryKey: ['api-keys'],
    queryFn: () => apiFetch('/api/v1/auth/keys'),
    retry: false,
  });

  async function createKey() {
    if (!keyName.trim()) return onToast('Enter key name');
    try {
      const res = await apiFetch('/api/v1/auth/keys', {
        method: 'POST',
        body: JSON.stringify({ name: keyName.trim(), role: keyRole }),
      });
      setCreatedSecret(res.api_key);
      setKeyName('');
      qc.invalidateQueries({ queryKey: ['api-keys'] });
    } catch (e) {
      onToast((e as Error).message);
    }
  }

  async function revoke(id: number) {
    if (!window.confirm('Revoke this API key? Any client using it will immediately lose access.')) {
      return;
    }
    try {
      await apiFetch(`/api/v1/auth/keys/${id}`, { method: 'DELETE' });
      qc.invalidateQueries({ queryKey: ['api-keys'] });
      onToast('API key revoked');
    } catch (e) {
      onToast((e as Error).message);
    }
  }

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card title="Provider & Runtime Configuration">
          <pre className="p-3 rounded bg-zinc-100 dark:bg-zinc-950 text-xs font-mono overflow-auto">
            {JSON.stringify(prov || {}, null, 2)}
          </pre>
        </Card>

        <Card
          title="API Keys & RBAC"
          action={
            <div className="flex gap-1.5 text-xs">
              <input
                type="text"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                placeholder="Key name"
                className="w-28 px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
              />
              <select
                value={keyRole}
                onChange={(e) => setKeyRole(e.target.value)}
                className="px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
              >
                <option value="reviewer">reviewer</option>
                <option value="viewer">viewer</option>
                <option value="admin">admin</option>
              </select>
              <button onClick={createKey} className="px-2.5 py-1 rounded bg-indigo-600 text-white">Create</button>
            </div>
          }
        >
          {createdSecret && (
            <div className="mb-2 p-2 rounded bg-emerald-500/10 border border-emerald-500/30 text-xs">
              <strong>Copy once:</strong> <code>{createdSecret}</code>
            </div>
          )}
          {keysErr ? (
            <EmptyState message="Admin role required to manage API keys." />
          ) : (
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                  <th className="text-left py-1.5">Name</th>
                  <th className="text-left py-1.5">Prefix</th>
                  <th className="text-left py-1.5">Role</th>
                  <th className="text-left py-1.5">Status</th>
                  <th className="text-left py-1.5"></th>
                </tr>
              </thead>
              <tbody>
                {(keys?.items || []).map((k: any) => (
                  <tr key={k.id} className="border-b border-zinc-200/40 dark:border-zinc-800/40">
                    <td className="py-1.5">{k.name}</td>
                    <td className="py-1.5 font-mono">{k.key_prefix}...</td>
                    <td className="py-1.5">{k.role}</td>
                    <td className="py-1.5"><StatusPill value={k.revoked_at ? 'rejected' : 'active'} /></td>
                    <td className="py-1.5">
                      {!k.revoked_at && (
                        <button onClick={() => revoke(k.id)} className="text-rose-500 hover:underline">Revoke</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      <Card title="Deterministic Security Rules Catalog">
        <div className="overflow-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
              <th className="text-left py-1.5">Rule ID</th>
              <th className="text-left py-1.5">Severity</th>
              <th className="text-left py-1.5">CWE</th>
              <th className="text-left py-1.5">Description</th>
            </tr>
          </thead>
          <tbody>
            {(rules?.rules || []).map((r: any) => (
              <tr key={r.id} className="border-b border-zinc-200/40 dark:border-zinc-800/40">
                <td className="py-1.5 font-mono">{r.id}</td>
                <td className="py-1.5"><StatusPill value={r.severity} /></td>
                <td className="py-1.5">{r.cwe || '-'}</td>
                <td className="py-1.5">{r.message}</td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      </Card>
    </div>
  );
}
