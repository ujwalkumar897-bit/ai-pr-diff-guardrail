import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { apiFetch } from '../api';
import { Finding } from '../types';
import { Card, EmptyState, StatusPill } from './ui';

export function FindingsPage({
  demoMode = false,
  initialSearch = '',
  onToast,
}: {
  demoMode?: boolean;
  initialSearch?: string;
  onToast: (msg: string) => void;
}) {
  const qc = useQueryClient();
  const [search, setSearch] = useState(initialSearch);
  const [severity, setSeverity] = useState('');
  const [triage, setTriage] = useState('');
  const [selected, setSelected] = useState<Finding | null>(null);

  const { data: realData, isLoading: realLoading, error: realError } = useQuery({
    queryKey: ['findings', search, severity, triage],
    enabled: !demoMode,
    queryFn: () => {
      const p = new URLSearchParams();
      if (search) p.set('search', search);
      if (severity) p.set('severity', severity);
      if (triage) p.set('triage_status', triage);
      return apiFetch(`/api/v1/findings?${p.toString()}`);
    },
  });

  const { data: demoStats, isLoading: demoLoading, error: demoError } = useQuery({
    queryKey: ['dashboard-stats', true, ''],
    enabled: demoMode,
    queryFn: () => apiFetch('/api/v1/demo/stats'),
  });

  const demoFindings: Finding[] = demoMode
    ? ((demoStats?.recent_reviews || []) as any[])
        .flatMap((r) => (r.findings || []) as Finding[])
        .filter((f) => {
          const q = search.trim().toLowerCase();
          const matchQ =
            !q ||
            f.rule.toLowerCase().includes(q) ||
            (f.file || '').toLowerCase().includes(q) ||
            (f.message || '').toLowerCase().includes(q) ||
            (f.cwe || '').toLowerCase().includes(q);
          const matchSev = !severity || f.severity === severity;
          const matchTri = !triage || (f.triage_status || 'open') === triage;
          return matchQ && matchSev && matchTri;
        })
    : [];

  const items: Finding[] = demoMode ? demoFindings : realData?.items || [];
  const isLoading = demoMode ? demoLoading : realLoading;
  const error = demoMode ? demoError : realError;

  async function updateTriage(id: string, status: string) {
    if (demoMode) {
      onToast('Demo findings are read-only; exit Demo Mode to triage persisted findings.');
      return;
    }
    try {
      await apiFetch(`/api/v1/findings/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ triage_status: status }),
      });
      qc.invalidateQueries({ queryKey: ['findings'] });
      onToast(`Finding marked as ${status}`);
    } catch (e) {
      onToast((e as Error).message);
    }
  }

  function exportJson() {
    const blob = new Blob([JSON.stringify(items, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'guardrail-findings.json';
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-4">
      <Card
        title={demoMode ? 'Security Findings Explorer (Demo Read-Only)' : 'Security Findings Explorer'}
        subtitle={demoMode ? 'Live findings extracted from the 8 bundled sample pull requests.' : undefined}
        action={
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search rule, file, CWE..."
              className="px-2.5 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            />
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              value={triage}
              onChange={(e) => setTriage(e.target.value)}
              className="px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            >
              <option value="">All Triage</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>
            <button
              onClick={exportJson}
              className="px-2.5 py-1 rounded border border-zinc-300 dark:border-zinc-700 text-xs"
            >
              Export JSON
            </button>
          </div>
        }
      >
        {isLoading ? (
          <EmptyState message="Loading findings..." />
        ) : error ? (
          <div className="text-xs text-rose-500 py-6">Failed to load findings: {(error as Error).message}</div>
        ) : items.length === 0 ? (
          <EmptyState message="No persisted findings match the current filters. Run a PR review first." />
        ) : (
          <div className="overflow-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                  <th className="text-left py-2">Severity</th>
                  <th className="text-left py-2">Rule / CWE</th>
                  <th className="text-left py-2">Location</th>
                  <th className="text-left py-2">Context</th>
                  <th className="text-left py-2">Validation</th>
                  <th className="text-left py-2">Triage</th>
                  <th className="text-left py-2">Detail</th>
                </tr>
              </thead>
              <tbody>
                {items.map((f) => (
                  <tr key={f.id} className="border-b border-zinc-200/50 dark:border-zinc-800/50">
                    <td className="py-2"><StatusPill value={f.severity} /></td>
                    <td className="py-2">
                      <code className="font-semibold">{f.rule}</code>
                      <div className="text-[11px] text-zinc-500">{f.cwe || '-'}</div>
                    </td>
                    <td className="py-2 font-mono">{f.file}:{f.line ?? '-'}</td>
                    <td className="py-2">{f.detection_context || 'production_code'}</td>
                    <td className="py-2"><StatusPill value={f.validation_status} /></td>
                    <td className="py-2">
                      <select
                        value={f.triage_status || 'open'}
                        onChange={(e) => updateTriage(f.id, e.target.value)}
                        className="px-1.5 py-0.5 rounded border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-xs"
                      >
                        <option value="open">open</option>
                        <option value="acknowledged">acknowledged</option>
                        <option value="resolved">resolved</option>
                        <option value="false_positive">false_positive</option>
                      </select>
                    </td>
                    <td className="py-2">
                      <button
                        onClick={() => setSelected(f)}
                        className="px-2 py-0.5 rounded border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {selected && (
        <div
          className="fixed inset-0 bg-black/60 z-50 grid place-items-center p-4"
          onClick={() => setSelected(null)}
        >
          <div
            className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg max-w-lg w-full p-5 space-y-2 text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <StatusPill value={selected.severity} />
                <code className="text-sm font-semibold">{selected.rule}</code>
              </div>
              <button onClick={() => setSelected(null)} className="text-zinc-500">✕</button>
            </div>
            <p><strong>File:</strong> <code>{selected.file}:{selected.line ?? '-'}</code> · <strong>Confidence:</strong> {selected.confidence}</p>
            <p><strong>CWE / OWASP:</strong> {selected.cwe || '-'} · {selected.owasp || '-'}</p>
            <p><strong>Explanation:</strong> {selected.explanation || selected.message}</p>
            <p><strong>Evidence:</strong> <code className="block p-2 mt-1 rounded bg-zinc-100 dark:bg-zinc-950">{selected.evidence || '-'}</code></p>
            <p><strong>Remediation:</strong> {selected.remediation || '-'}</p>
            {selected.rejection_reason && (
              <p className="text-rose-500"><strong>Rejection Reason:</strong> {selected.rejection_reason}</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
