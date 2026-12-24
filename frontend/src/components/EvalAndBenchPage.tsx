import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Bar, BarChart, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { apiFetch } from '../api';
import { Card, EmptyState, KpiCard, StatusPill } from './ui';

export function EvalCenterPage({ onToast }: { onToast: (msg: string) => void }) {
  const qc = useQueryClient();
  const [dataset, setDataset] = useState('evals/datasets/v1.json');
  const [mode, setMode] = useState('deterministic');
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<any>(null);

  const { data: dsList } = useQuery({
    queryKey: ['eval-datasets'],
    queryFn: () => apiFetch('/api/v1/evaluations/datasets'),
  });

  async function runEval() {
    setRunning(true);
    try {
      const res = await apiFetch(
        `/api/v1/evaluate?dataset_path=${encodeURIComponent(dataset)}&mode=${mode}`,
        { method: 'POST' }
      );
      setReport(res);
      qc.invalidateQueries({ queryKey: ['eval-history'] });
      onToast(`Benchmark complete: F1 ${(res.metrics.f1 * 100).toFixed(1)}%`);
    } catch (e) {
      onToast((e as Error).message);
    } finally {
      setRunning(false);
    }
  }

  const m = report?.metrics;

  return (
    <div className="space-y-4">
      <Card
        title="Evaluation Center"
        subtitle="Execute reproducible ground-truth benchmarks across deterministic and AI modes."
        action={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={dataset}
              onChange={(e) => setDataset(e.target.value)}
              className="px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            >
              {(dsList?.items || []).map((d: any) => (
                <option key={d.path} value={d.path}>{d.name}</option>
              ))}
            </select>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value)}
              className="px-2.5 py-1.5 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            >
              <option value="deterministic">Deterministic Rules</option>
              <option value="ai">AI Mode (Mock Provider)</option>
            </select>
            <button
              onClick={runEval}
              disabled={running}
              className="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium"
            >
              {running ? 'Running...' : 'Run Benchmark'}
            </button>
          </div>
        }
      >
        {!m ? (
          <EmptyState message="Select a dataset and click Run Benchmark to compute Precision, Recall, F1, Localization, and Hallucination metrics." />
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
              <KpiCard label="Precision" value={`${(m.precision * 100).toFixed(1)}%`} />
              <KpiCard label="Recall" value={`${(m.recall * 100).toFixed(1)}%`} />
              <KpiCard label="F1 Score" value={`${(m.f1 * 100).toFixed(1)}%`} />
              <KpiCard label="False Positive Rate" value={`${(m.false_positive_rate * 100).toFixed(1)}%`} />
              <KpiCard label="Localization Acc" value={`${(m.localization_accuracy * 100).toFixed(1)}%`} />
              <KpiCard label="Hallucination Rate" value={`${(m.hallucination_rate * 100).toFixed(1)}%`} />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div>
                <h4 className="text-xs font-semibold mb-2">Per-Category Metrics</h4>
                <div className="overflow-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                      <th className="text-left py-1.5">Category</th>
                      <th className="text-left py-1.5">Cases</th>
                      <th className="text-left py-1.5">TP</th>
                      <th className="text-left py-1.5">FP</th>
                      <th className="text-left py-1.5">FN</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(m.per_category || {}).map(([cat, v]: [string, any]) => (
                      <tr key={cat} className="border-b border-zinc-200/40 dark:border-zinc-800/40">
                        <td className="py-1.5">{cat}</td>
                        <td className="py-1.5">{v.cases}</td>
                        <td className="py-1.5">{v.tp}</td>
                        <td className="py-1.5">{v.fp}</td>
                        <td className="py-1.5">{v.fn}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                </div>
              </div>

              <div>
                <h4 className="text-xs font-semibold mb-2">Case-Level Outcomes</h4>
                <div className="max-h-60 overflow-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                        <th className="text-left py-1.5">Case ID</th>
                        <th className="text-left py-1.5">Expected / Actual</th>
                        <th className="text-left py-1.5">Result</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(report.cases || []).map((c: any) => (
                        <tr key={c.case_id} className="border-b border-zinc-200/40 dark:border-zinc-800/40">
                          <td className="py-1.5 font-mono">{c.case_id}</td>
                          <td className="py-1.5">{c.expected_count} / {c.actual_count}</td>
                          <td className="py-1.5"><StatusPill value={c.passed ? 'PASS' : 'FAIL'} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}

export function BenchmarkLabPage() {
  const { data, isLoading, error } = useQuery({
    queryKey: ['eval-history'],
    queryFn: () => apiFetch('/api/v1/evaluations?limit=20'),
  });

  const items = data?.items || [];
  const chartData = [...items].reverse().map((e: any) => ({
    name: `#${e.id} v${e.dataset_version}`,
    Precision: Math.round(e.precision * 100),
    Recall: Math.round(e.recall * 100),
    F1: Math.round(e.f1 * 100),
  }));

  return (
    <div className="space-y-4">
      <Card title="Benchmark Comparison & Regression Trends">
        {chartData.length > 0 ? (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis domain={[0, 100]} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Legend />
                <Bar dataKey="Precision" fill="#6366f1" />
                <Bar dataKey="Recall" fill="#10b981" />
                <Bar dataKey="F1" fill="#38bdf8" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <EmptyState message="Run at least one evaluation in Evaluation Center to compare historical benchmarks." />
        )}
      </Card>

      <Card title="Historical Evaluation Runs">
        {isLoading ? (
          <EmptyState message="Loading benchmark history..." />
        ) : error ? (
          <div className="text-xs text-rose-500 py-6">Failed to load benchmarks: {(error as Error).message}</div>
        ) : items.length === 0 ? (
          <EmptyState message="No evaluations persisted yet." />
        ) : (
          <div className="overflow-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-zinc-200 dark:border-zinc-800 text-zinc-500">
                <th className="text-left py-2">Run</th>
                <th className="text-left py-2">Dataset</th>
                <th className="text-left py-2">Mode / Model</th>
                <th className="text-left py-2">Prompt</th>
                <th className="text-left py-2">Precision</th>
                <th className="text-left py-2">Recall</th>
                <th className="text-left py-2">F1</th>
                <th className="text-left py-2">FPR</th>
              </tr>
            </thead>
            <tbody>
              {items.map((e: any) => (
                <tr key={e.id} className="border-b border-zinc-200/40 dark:border-zinc-800/40">
                  <td className="py-2">#{e.id}</td>
                  <td className="py-2">v{e.dataset_version}</td>
                  <td className="py-2 font-mono">{e.mode} · {e.model_name}</td>
                  <td className="py-2">{e.prompt_version}</td>
                  <td className="py-2">{(e.precision * 100).toFixed(1)}%</td>
                  <td className="py-2">{(e.recall * 100).toFixed(1)}%</td>
                  <td className="py-2 font-bold">{(e.f1 * 100).toFixed(1)}%</td>
                  <td className="py-2">{(e.fpr * 100).toFixed(1)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        )}
      </Card>
    </div>
  );
}
