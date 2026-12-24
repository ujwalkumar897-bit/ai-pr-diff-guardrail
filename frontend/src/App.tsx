import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  BarChart3,
  Bell,
  BookOpen,
  FlaskConical,
  FolderGit2,
  GitPullRequest,
  KeyRound,
  LayoutDashboard,
  Link2,
  Menu,
  Moon,
  PanelLeftClose,
  Scale,
  ScrollText,
  Settings,
  ShieldAlert,
  Sparkles,
  Sun,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiFetch, getApiKey, setApiKey } from './api';
import {
  AIReviewsPage,
  AuditLogsPage,
  DocumentationPage,
  IntegrationsPage,
  PolicyPage,
  RepositoriesPage,
  SettingsPage,
} from './components/AdminPages';
import { BenchmarkLabPage, EvalCenterPage } from './components/EvalAndBenchPage';
import { FindingsPage } from './components/FindingsPage';
import { OverviewPage } from './components/OverviewPage';
import { PullRequestsPage } from './components/PullRequestsPage';
import { NavSection, ReviewRecord } from './types';

const NAV_ITEMS: { id: NavSection; label: string; icon: React.ReactNode }[] = [
  { id: 'overview', label: 'Overview', icon: <LayoutDashboard size={15} /> },
  { id: 'repositories', label: 'Repositories', icon: <FolderGit2 size={15} /> },
  { id: 'prs', label: 'Pull Requests', icon: <GitPullRequest size={15} /> },
  { id: 'aireviews', label: 'AI Code Reviews', icon: <Sparkles size={15} /> },
  { id: 'findings', label: 'Security Findings', icon: <ShieldAlert size={15} /> },
  { id: 'evals', label: 'Evaluation Center', icon: <FlaskConical size={15} /> },
  { id: 'benchmarks', label: 'Benchmark Lab', icon: <BarChart3 size={15} /> },
  { id: 'policies', label: 'Policy Management', icon: <Scale size={15} /> },
  { id: 'audit', label: 'Audit Logs', icon: <ScrollText size={15} /> },
  { id: 'integrations', label: 'Integrations', icon: <Link2 size={15} /> },
  { id: 'docs', label: 'Documentation', icon: <BookOpen size={15} /> },
  { id: 'settings', label: 'Settings', icon: <Settings size={15} /> },
];

export default function App() {
  const [section, setSection] = useState<NavSection>('overview');
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [dark, setDark] = useState(() => localStorage.getItem('guardrail_theme') !== 'light');
  const [demoMode, setDemoMode] = useState(false);
  const [globalSearch, setGlobalSearch] = useState('');
  const [activeReview, setActiveReview] = useState<ReviewRecord | null>(null);
  const [authModal, setAuthModal] = useState(false);
  const [keyInput, setKeyInput] = useState(() => getApiKey());
  const [toastMsg, setToastMsg] = useState('');

  const searchRef = React.useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    localStorage.setItem('guardrail_theme', dark ? 'dark' : 'light');
  }, [dark]);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') {
        e.preventDefault();
        searchRef.current?.focus();
      } else if (e.key === 'Escape') {
        setAuthModal(false);
        setMobileOpen(false);
      }
    }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const { data: health } = useQuery({
    queryKey: ['health'],
    queryFn: () => apiFetch('/api/v1/health'),
  });
  const { data: authMe, refetch: refetchAuth } = useQuery({
    queryKey: ['auth-me'],
    queryFn: () => apiFetch('/api/v1/auth/me'),
    retry: false,
  });

  function showToast(msg: string) {
    setToastMsg(msg);
    window.setTimeout(() => setToastMsg(''), 2800);
  }

  async function openScan(id: number) {
    try {
      const rec = await apiFetch<ReviewRecord>(`/api/v1/analyses/${id}`);
      setActiveReview(rec);
      setSection('prs');
    } catch (e) {
      showToast((e as Error).message);
    }
  }

  async function openDemoPr(prId: string) {
    try {
      const rec = await apiFetch<ReviewRecord>('/api/v1/demo/analyze', {
        method: 'POST',
        body: JSON.stringify({ pr_id: prId }),
      });
      setActiveReview(rec);
      setSection('prs');
    } catch (e) {
      showToast((e as Error).message);
    }
  }

  const currentLabel = NAV_ITEMS.find((i) => i.id === section)?.label || 'Overview';

  return (
    <div className="flex min-h-screen bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100">
      {/* Sidebar */}
      <aside
        className={`${collapsed ? 'w-16' : 'w-60'} ${
          mobileOpen ? 'fixed inset-y-0 left-0 z-50 flex' : 'hidden md:flex'
        } flex-col justify-between border-r border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 px-2.5 py-3 shrink-0 transition-all`}
      >
        <div>
          <div className="flex items-center justify-between px-2 pb-3 mb-2 border-b border-zinc-200 dark:border-zinc-800">
            <div className="flex items-center gap-2.5">
              <div className="w-7 h-7 rounded-md bg-indigo-600 text-white grid place-items-center font-bold text-xs">
                G
              </div>
              {!collapsed && (
                <div>
                  <div className="text-sm font-semibold leading-tight">Guardrail</div>
                  <div className="text-[11px] text-zinc-500">v{health?.version || '1.0.0'} Enterprise</div>
                </div>
              )}
            </div>
            {!collapsed && (
              <button
                onClick={() => setCollapsed(true)}
                className="p-1 rounded hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-500"
                aria-label="Collapse sidebar"
              >
                <PanelLeftClose size={14} />
              </button>
            )}
          </div>

          <nav className="space-y-0.5">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                onClick={() => {
                  setSection(item.id);
                  setMobileOpen(false);
                }}
                className={`w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors ${
                  section === item.id
                    ? 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-300'
                    : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800/70'
                }`}
              >
                {item.icon}
                {!collapsed && <span>{item.label}</span>}
              </button>
            ))}
          </nav>
        </div>

        {!collapsed && (
          <div className="p-2.5 rounded-md bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 text-xs">
            <div className="flex items-center gap-1.5 font-semibold">
              <Activity size={12} className="text-emerald-500" />
              <span>Role: {authMe?.role || 'guest'}</span>
            </div>
            <div className="text-[11px] text-zinc-500 mt-0.5">
              {health ? `API v${health.version} online` : 'Connecting...'}
            </div>
          </div>
        )}
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-13 border-b border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 px-4 py-2.5 flex items-center justify-between gap-3 sticky top-0 z-20">
          <div className="flex items-center gap-2 text-xs">
            <button
              onClick={() => (collapsed ? setCollapsed(false) : setMobileOpen(!mobileOpen))}
              className="p-1.5 rounded border border-zinc-200 dark:border-zinc-800"
              aria-label="Toggle navigation"
            >
              <Menu size={14} />
            </button>
            <span className="text-zinc-500">Guardrail</span>
            <span className="text-zinc-400">/</span>
            <span className="font-semibold">{currentLabel}</span>
            {demoMode && (
              <span className="ml-2 px-2 py-0.5 rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30 font-semibold text-[11px]">
                DEMO MODE
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <input
              ref={searchRef}
              type="text"
              value={globalSearch}
              onChange={(e) => setGlobalSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') setSection('findings');
              }}
              placeholder="Search findings... (/)"
              className="hidden sm:block w-48 px-2.5 py-1 rounded-md border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-xs"
            />
            <button
              onClick={() => setDemoMode(!demoMode)}
              className={`px-2.5 py-1 rounded-md text-xs font-medium border ${
                demoMode
                  ? 'bg-amber-500/15 border-amber-500/40 text-amber-600 dark:text-amber-300'
                  : 'border-zinc-200 dark:border-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-800'
              }`}
            >
              {demoMode ? 'Exit Demo' : 'Demo Mode'}
            </button>
            <button
              onClick={() => setDark(!dark)}
              className="p-1.5 rounded-md border border-zinc-200 dark:border-zinc-800"
              aria-label="Toggle theme"
            >
              {dark ? <Sun size={14} /> : <Moon size={14} />}
            </button>
            <button
              onClick={() => setAuthModal(true)}
              className="p-1.5 rounded-md border border-zinc-200 dark:border-zinc-800"
              aria-label="API Key Authentication"
            >
              <KeyRound size={14} />
            </button>
            <button
              onClick={() => setSection('audit')}
              className="p-1.5 rounded-md border border-zinc-200 dark:border-zinc-800"
              aria-label="Audit notifications"
            >
              <Bell size={14} />
            </button>
          </div>
        </header>

        <main className="p-5 max-w-[1400px] w-full mx-auto">
          {section === 'overview' && (
            <OverviewPage
              demoMode={demoMode}
              onNavigate={setSection}
              onOpenScan={openScan}
              onOpenDemoPr={openDemoPr}
              onStartDemo={() => {
                setDemoMode(true);
                showToast('Demo Mode enabled — displaying live bundled sample metrics');
              }}
            />
          )}
          {section === 'repositories' && <RepositoriesPage demoMode={demoMode} onToast={showToast} />}
          {section === 'prs' && (
            <PullRequestsPage
              demoMode={demoMode}
              activeReview={activeReview}
              setActiveReview={setActiveReview}
              onToast={showToast}
            />
          )}
          {section === 'aireviews' && <AIReviewsPage demoMode={demoMode} />}
          {section === 'findings' && <FindingsPage demoMode={demoMode} initialSearch={globalSearch} onToast={showToast} />}
          {section === 'evals' && <EvalCenterPage onToast={showToast} />}
          {section === 'benchmarks' && <BenchmarkLabPage />}
          {section === 'policies' && <PolicyPage onToast={showToast} />}
          {section === 'audit' && <AuditLogsPage />}
          {section === 'integrations' && <IntegrationsPage onToast={showToast} />}
          {section === 'docs' && <DocumentationPage />}
          {section === 'settings' && <SettingsPage onToast={showToast} />}
        </main>
      </div>

      {authModal && (
        <div className="fixed inset-0 bg-black/60 z-50 grid place-items-center p-4" onClick={() => setAuthModal(false)}>
          <div
            className="bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 rounded-lg max-w-md w-full p-5 space-y-3 text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <h3 className="text-sm font-semibold">API Key Authentication</h3>
            <p className="text-zinc-500">Enter your API key (stored in browser sessionStorage).</p>
            <input
              type="password"
              value={keyInput}
              onChange={(e) => setKeyInput(e.target.value)}
              placeholder="grd_..."
              className="w-full px-3 py-2 rounded border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950"
            />
            <div className="flex justify-end gap-2">
              <button
                onClick={() => {
                  setApiKey('');
                  setKeyInput('');
                  setAuthModal(false);
                  refetchAuth();
                }}
                className="px-3 py-1.5 rounded border border-zinc-300 dark:border-zinc-700"
              >
                Clear
              </button>
              <button
                onClick={() => {
                  setApiKey(keyInput);
                  setAuthModal(false);
                  refetchAuth();
                  showToast('API key saved');
                }}
                className="px-3 py-1.5 rounded bg-indigo-600 text-white font-medium"
              >
                Save &amp; Verify
              </button>
            </div>
          </div>
        </div>
      )}

      {toastMsg && (
        <div className="fixed bottom-4 right-4 z-50 px-3.5 py-2 rounded-md bg-zinc-900 dark:bg-zinc-800 text-white text-xs shadow-lg border border-zinc-700">
          {toastMsg}
        </div>
      )}
    </div>
  );
}
