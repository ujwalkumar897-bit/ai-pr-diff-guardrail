import { useQuery } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { useState } from 'react';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { apiFetch } from '../api';
import { NavSection } from '../types';
import { Card, EmptyState, KpiCard, StatusPill } from './ui';

export function OverviewPage({
  demoMode,
  onNavigate,
  onOpenScan,
  onOpenDemoPr,
  onStartDemo,
}: {
  demoMode: boolean;
  onNavigate: (view: NavSection) => void;
  onOpenScan: (id: number) => void;
  onOpenDemoPr: (prId: string) => void;
  onStartDemo: () => void;
}) {
  const [days, setDays] = useState<string>('');

  const { data, isLoading, isFetching, error, refetch } = useQuery({
    queryKey: ['dashboard-stats', demoMode, days],
    queryFn: () =>
      demoMode
        ? apiFetch('/api/v1/demo/stats')
        : apiFetch(`/api/v1/dashboard/stats${days ? `?days=${days}` : ''}`),
  });

  if (isLoading) {
    return (
      <div className="space-y-4 animate-pulse">
        <div className="h-16 rounded-lg bg-zinc-200 dark:bg-zinc-900" />
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="h-24 rounded-lg bg-zinc-200 dark:bg-zinc-900" />
          ))}
        </div>
      </div>
    );
  }
  if (error) {
    return <div className="text-xs text-rose-500 py-8">Failed to load stats: {(error as Error).message}</div>;
  }

  const sevData = Object.entries(data?.severity_distribution || {}).map(([name, count]) => ({
    name: name.toUpperCase(),
    count: Number(count),
    color:
      name === 'critical' ? '#ef4444' : name === 'high' ? '#f97316' : name === 'medium' ? '#f59e0b' : '#10b981',
  }));

  const polData = Object.entries(data?.policy_distribution || {}).map(([name, count]) => ({
    name,
    count: Number(count),
    color: name === 'PASS' ? '#10b981' : name === 'WARN' ? '#f59e0b' : '#ef4444',
  }));

  return (
    <div className="space-y-4">
      <div className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold">Guardrail Enterprise — AI PR Security &amp; Evaluation Gate</h2>
            {demoMode && <StatusPill value="DEMO" />}
          </div>
          <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-0.5">
            {demoMode
              ? 'Showing live-computed metrics from the 6 sample repositories & 8 sample PRs (isolated from customer DB).'
              : data?.pull_requests_reviewed === 0
              ? 'No customer PRs scanned yet. Run a PR analysis or enable Demo Mode to inspect the 6 bundled sample repositories.'
              : 'Live operational telemetry from your persisted workspace.'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!demoMode && (
            <select
              value={days}
              onChange={(e) => setDays(e.target.value)}
              className="px-2.5 py-1.5 rounded-md border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-xs"
              aria-label="Date range filter"
            >
              <option value="">All Time</option>
              <option value="1">Last 24h</option>
              <option value="7">Last 7 days</option>
              <option value="30">Last 30 days</option>
            </select>
          )}
          <button
            onClick={() => refetch()}
            className="px-2.5 py-1.5 rounded-md border border-zinc-300 dark:border-zinc-700 text-xs flex items-center gap-1 hover:bg-zinc-100 dark:hover:bg-zinc-800"
            title="Refresh metrics"
          >
            <RefreshCw size={12} className={isFetching ? 'animate-spin' : ''} />
            Refresh
          </button>
          {!demoMode && (
            <button
              onClick={onStartDemo}
              className="px-3 py-1.5 rounded-md bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium"
            >
              Launch Interactive Demo
            </button>
          )}
          <button
            onClick={() => onNavigate('prs')}
            className="px-3 py-1.5 rounded-md border border-zinc-300 dark:border-zinc-700 text-xs font-medium hover:bg-zinc-100 dark:hover:bg-zinc-800"
          >
            Analyze PR Diff
          </button>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        <KpiCard label="Repositories" value={data?.total_repositories ?? 0} sub={demoMode ? 'Demo sample repos' : undefined} />
        <KpiCard label="PRs Reviewed" value={data?.pull_requests_reviewed ?? 0} />
        <KpiCard
          label="Findings"
          value={data?.total_findings ?? 0}
          sub={`${data?.critical_findings ?? 0} crit · ${data?.high_findings ?? 0} high`}
        />
        <KpiCard label="Blocked PRs" value={data?.blocked_pull_requests ?? 0} />
        <KpiCard label="AI Success" value={`${Math.round((data?.ai_success_rate ?? 1) * 100)}%`} />
        <KpiCard
          label="Avg Latency"
          value={`${data?.avg_review_latency_ms ?? 0} ms`}
          sub={`$${Number(data?.estimated_ai_cost_usd ?? 0).toFixed(4)} cost`}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card title="Finding Severity Distribution">
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={sevData}>
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {sevData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card title="Policy Gate Decisions">
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={polData}>
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {polData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card title="Repository Risk Ranking">
          {(data?.repositories || []).length === 0 ? (
            <EmptyState message="No repositories scanned yet. Run a PR analysis or enable Demo Mode." />
          ) : (
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                  <th className="text-left py-2">Repository</th>
                  <th className="text-left py-2">Risk</th>
                  <th className="text-left py-2">Reviews</th>
                </tr>
              </thead>
              <tbody>
                {data.repositories.map((r: any) => (
                  <tr key={r.name} className="border-b border-zinc-200/50 dark:border-zinc-800/50">
                    <td className="py-2 font-medium">{r.name}</td>
                    <td className="py-2"><StatusPill value={r.risk_score} /></td>
                    <td className="py-2">{r.review_count || 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card title={demoMode ? 'Sample Pull Request Reviews (Demo)' : 'Recent Pull Request Reviews'}>
          {(data?.recent_reviews || []).length === 0 ? (
            <EmptyState message="No pull request scans recorded yet." />
          ) : (
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                  <th className="text-left py-2">PR</th>
                  <th className="text-left py-2">Risk</th>
                  <th className="text-left py-2">Policy</th>
                  <th className="text-left py-2">Findings</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_reviews.map((r: any) => (
                  <tr
                    key={r.pr_id || r.id}
                    onClick={() => (demoMode && r.pr_id ? onOpenDemoPr(r.pr_id) : onOpenScan(r.id))}
                    className="border-b border-zinc-200/50 dark:border-zinc-800/50 cursor-pointer hover:bg-zinc-100 dark:hover:bg-zinc-800/60"
                  >
                    <td className="py-2">
                      <div className="font-medium">{r.title}</div>
                      <div className="text-[11px] text-zinc-500">{r.repo_name}</div>
                    </td>
                    <td className="py-2"><StatusPill value={r.risk} /></td>
                    <td className="py-2"><StatusPill value={r.policy_status} /></td>
                    <td className="py-2">{r.findings.length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </div>
  );
}
