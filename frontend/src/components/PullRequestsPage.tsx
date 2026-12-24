import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { apiFetch } from '../api';
import { DemoPullRequest, ReviewRecord } from '../types';
import { DiffViewer } from './DiffViewer';
import { Card, StatusPill } from './ui';

export function PullRequestsPage({
  demoMode,
  activeReview,
  setActiveReview,
  onToast,
}: {
  demoMode: boolean;
  activeReview: ReviewRecord | null;
  setActiveReview: (r: ReviewRecord) => void;
  onToast: (msg: string) => void;
}) {
  const qc = useQueryClient();
  const [title, setTitle] = useState('feat: add order search endpoint by customer email');
  const [repoName, setRepoName] = useState('acme/vulnerable-python-api');
  const [diffText, setDiffText] = useState('');
  const [failOnRisk, setFailOnRisk] = useState('high');
  const [useAiMock, setUseAiMock] = useState(false);
  const [running, setRunning] = useState(false);
  const [sevFilter, setSevFilter] = useState('');
  const [srcFilter, setSrcFilter] = useState('');
  const [valFilter, setValFilter] = useState('');
  const [cweFilter, setCweFilter] = useState('');
  const [fileFilter, setFileFilter] = useState('');

  const { data: demoWs } = useQuery({
    queryKey: ['demo-workspace'],
    queryFn: () => apiFetch('/api/v1/demo/workspace'),
  });

  const samplePRs: DemoPullRequest[] = demoWs?.pull_requests || [];

  async function loadSamplePR(pr: DemoPullRequest) {
    setTitle(pr.title);
    setRepoName(pr.repository);
    setDiffText(pr.diff);
    if (demoMode) {
      setRunning(true);
      try {
        const res = await apiFetch<ReviewRecord>('/api/v1/demo/analyze', {
          method: 'POST',
          body: JSON.stringify({ pr_id: pr.id, use_ai_mock: useAiMock }),
        });
        setActiveReview(res);
        onToast(`Demo scan complete: ${res.policy?.status}`);
      } catch (e) {
        onToast((e as Error).message);
      } finally {
        setRunning(false);
      }
    }
  }

  async function runReview() {
    if (!diffText.trim()) return onToast('Select a sample PR or paste a unified git diff first.');
    setRunning(true);
    try {
      const endpoint = demoMode ? '/api/v1/demo/analyze' : '/api/v1/analyze';
      const body = demoMode
        ? { title, repo_name: repoName, diff: diffText, use_ai_mock: useAiMock }
        : { title, repo_name: repoName, diff: diffText, fail_on_risk: failOnRisk, use_ai_mock: useAiMock };
      const res = await apiFetch<ReviewRecord>(endpoint, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      if (!res.diff_text) res.diff_text = diffText;
      setActiveReview(res);
      if (!demoMode) qc.invalidateQueries({ queryKey: ['dashboard-stats'] });
      onToast(`Policy decision: ${res.policy?.status || res.policy_status}`);
    } catch (e) {
      onToast((e as Error).message);
    } finally {
      setRunning(false);
    }
  }

  function exportReport(fmt: 'json' | 'md') {
    if (!activeReview) return;
    if (fmt === 'json') {
      const blob = new Blob([JSON.stringify(activeReview, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'guardrail-pr-review.json';
      a.click();
      URL.revokeObjectURL(url);
    } else {
      const rows = (activeReview.findings || [])
        .map((f) => `| ${f.severity} | ${f.rule} | ${f.file}:${f.line || '-'} | ${f.message} |`)
        .join('\n');
      const md = `## Guardrail Review (${activeReview.risk})\n\n| Severity | Rule | Location | Message |\n|---|---|---|---|\n${rows || '| - | - | - | Clean |'}`;
      if (navigator.clipboard?.writeText) {
        navigator.clipboard
          .writeText(md)
          .then(() => onToast('Markdown report copied'))
          .catch(() => onToast('Clipboard access unavailable'));
      } else {
        onToast('Clipboard API unavailable in this browser context');
      }
    }
  }

  const filteredFindings = (activeReview?.findings || []).filter(
    (f) =>
      (!sevFilter || f.severity === sevFilter) &&
      (!srcFilter || f.source === srcFilter) &&
      (!valFilter || f.validation_status === valFilter) &&
      (!cweFilter || (f.cwe || '').toLowerCase().includes(cweFilter.toLowerCase())) &&
      (!fileFilter || f.file.toLowerCase().includes(fileFilter.toLowerCase()))
  );

  return (
    <div className="space-y-4">
      <Card
        title="Sample Pull Requests (Bundled Demo Fixtures)"
        subtitle={
          demoMode
            ? 'DEMO MODE ACTIVE: Analyses run against bundled diffs without polluting real customer data.'
            : 'Click any sample PR to load its unified diff into the review editor.'
        }
      >
        <div className="flex flex-wrap gap-2">
          {samplePRs.map((pr) => (
            <button
              key={pr.id}
              onClick={() => loadSamplePR(pr)}
              className="px-2.5 py-1.5 rounded-md border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 hover:border-indigo-500 text-xs text-left"
            >
              <span className="font-semibold">#{pr.number}</span> {pr.id.replace(/^pr_\d+_/, '')}
            </button>
          ))}
        </div>
      </Card>

      <Card title="Pull Request Diff Input">
        <div className="flex flex-wrap gap-2 mb-2.5">
          <input
            type="text"
            value={repoName}
            onChange={(e) => setRepoName(e.target.value)}
            placeholder="owner/repo"
            className="w-52 px-2.5 py-1.5 rounded-md border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
          />
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="PR Title"
            className="flex-1 min-w-[200px] px-2.5 py-1.5 rounded-md border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
          />
          {!demoMode && (
            <select
              value={failOnRisk}
              onChange={(e) => setFailOnRisk(e.target.value)}
              className="px-2.5 py-1.5 rounded-md border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            >
              <option value="high">Block: High+</option>
              <option value="medium">Block: Medium+</option>
              <option value="critical">Block: Critical</option>
              <option value="never">Advisory Only</option>
            </select>
          )}
          <label className="flex items-center gap-1.5 text-xs px-2">
            <input type="checkbox" checked={useAiMock} onChange={(e) => setUseAiMock(e.target.checked)} />
            AI Mock Review
          </label>
        </div>

        <textarea
          value={diffText}
          onChange={(e) => setDiffText(e.target.value)}
          placeholder="Select a sample PR above or paste a unified git diff here..."
          className="w-full h-44 p-2.5 rounded-md border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 font-mono text-xs mb-2.5"
        />

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={runReview}
            disabled={running}
            className="px-3.5 py-1.5 rounded-md bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium disabled:opacity-50"
          >
            {running ? 'Analyzing...' : demoMode ? 'Run Demo Analysis' : 'Run Review Pipeline'}
          </button>
          {activeReview && (
            <>
              <button
                onClick={() => exportReport('md')}
                className="px-2.5 py-1.5 rounded-md border border-zinc-300 dark:border-zinc-700 text-xs"
              >
                Copy Markdown
              </button>
              <button
                onClick={() => exportReport('json')}
                className="px-2.5 py-1.5 rounded-md border border-zinc-300 dark:border-zinc-700 text-xs"
              >
                Download JSON
              </button>
            </>
          )}
        </div>
      </Card>

      {activeReview && (
        <Card
          title={activeReview.title}
          subtitle={`${activeReview.repo_name || 'local/manual'} · Files: ${activeReview.files_changed} · +${activeReview.lines_added} / -${activeReview.lines_removed}`}
          action={
            <div className="flex items-center gap-2">
              {activeReview.is_demo && <StatusPill value="DEMO" />}
              <StatusPill value={activeReview.policy?.status || activeReview.policy_status || 'PASS'} />
              <StatusPill value={activeReview.risk} />
            </div>
          }
        >
          {activeReview.ai_available === false && (
            <div className="mb-3 px-3 py-2 rounded bg-amber-500/10 border border-amber-500/30 text-xs text-amber-600 dark:text-amber-400">
              External LLM API key not configured — deterministic security rules executed cleanly; live AI review unavailable.
            </div>
          )}

          <div className="flex flex-wrap gap-2 mb-3">
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              value={srcFilter}
              onChange={(e) => setSrcFilter(e.target.value)}
              className="px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            >
              <option value="">All Sources</option>
              <option value="deterministic">Deterministic</option>
              <option value="ai">AI</option>
            </select>
            <select
              value={valFilter}
              onChange={(e) => setValFilter(e.target.value)}
              className="px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            >
              <option value="">All Validation</option>
              <option value="validated">Validated</option>
              <option value="potential">Potential</option>
            </select>
            <input
              type="text"
              value={cweFilter}
              onChange={(e) => setCweFilter(e.target.value)}
              placeholder="Filter CWE (e.g. CWE-89)"
              className="w-36 px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            />
            <input
              type="text"
              value={fileFilter}
              onChange={(e) => setFileFilter(e.target.value)}
              placeholder="Filter file path"
              className="w-36 px-2 py-1 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            />
          </div>

          <DiffViewer diffText={activeReview.diff_text || diffText} findings={filteredFindings} />
        </Card>
      )}
    </div>
  );
}
