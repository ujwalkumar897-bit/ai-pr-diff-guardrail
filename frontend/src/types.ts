export type NavSection =
  | 'overview'
  | 'repositories'
  | 'prs'
  | 'aireviews'
  | 'findings'
  | 'evals'
  | 'benchmarks'
  | 'policies'
  | 'audit'
  | 'integrations'
  | 'docs'
  | 'settings';

export interface Finding {
  id: string;
  rule: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidence: number;
  cwe?: string | null;
  owasp?: string | null;
  file: string;
  line?: number | null;
  message: string;
  explanation?: string;
  remediation?: string;
  evidence?: string;
  source: string;
  detection_context?: string;
  validation_status: string;
  triage_status?: string;
  rejection_reason?: string;
}

export interface PolicyDecision {
  status: 'PASS' | 'WARN' | 'BLOCK' | 'ERROR';
  exit_code: number;
  policy_version: string;
  reasons: string[];
  exemptions_applied?: string[];
}

export interface ReviewRecord {
  id?: number | null;
  correlation_id?: string;
  title: string;
  repo_name?: string;
  risk: string;
  files_changed: number;
  lines_added: number;
  lines_removed: number;
  summary?: string;
  ai_status?: string;
  ai_error?: string | null;
  findings: Finding[];
  rejected_findings?: Finding[];
  policy?: PolicyDecision;
  policy_status?: string;
  diff_text?: string;
  telemetry?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  created_at?: string;
  is_demo?: boolean;
  ai_available?: boolean;
}

export interface DemoPullRequest {
  id: string;
  number: number;
  repository: string;
  title: string;
  author: string;
  source_branch: string;
  target_branch: string;
  commit_sha: string;
  diff: string;
}

export interface DemoRepository {
  name: string;
  folder: string;
  default_branch: string;
  status: string;
  files: string[];
}
