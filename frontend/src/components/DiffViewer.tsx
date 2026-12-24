import React, { useMemo, useState } from 'react';
import { Finding } from '../types';
import { StatusPill } from './ui';

interface ParsedLine {
  kind: 'add' | 'del' | 'ctx';
  oldNum: number | null;
  newNum: number | null;
  text: string;
}

interface ParsedFile {
  path: string;
  lines: ParsedLine[];
}

function parseDiff(diffText: string): ParsedFile[] {
  const files: ParsedFile[] = [];
  let cur: ParsedFile | null = null;
  let oldLn = 0;
  let newLn = 0;
  for (const line of diffText.split('\n')) {
    if (line.startsWith('diff --git ')) {
      const parts = line.split(' ');
      const path = (parts[3] || parts[2] || '').replace(/^[ab]\//, '');
      cur = { path, lines: [] };
      files.push(cur);
    } else if (line.startsWith('@@ ')) {
      const m = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(line);
      oldLn = m ? Number(m[1]) : 1;
      newLn = m ? Number(m[2]) : 1;
    } else if (cur && !line.startsWith('--- ') && !line.startsWith('+++ ')) {
      if (line.startsWith('+')) {
        cur.lines.push({ kind: 'add', oldNum: null, newNum: newLn++, text: line.slice(1) });
      } else if (line.startsWith('-')) {
        cur.lines.push({ kind: 'del', oldNum: oldLn++, newNum: null, text: line.slice(1) });
      } else if (line.startsWith(' ')) {
        cur.lines.push({ kind: 'ctx', oldNum: oldLn++, newNum: newLn++, text: line.slice(1) });
      }
    }
  }
  return files;
}

export function DiffViewer({
  diffText,
  findings,
}: {
  diffText: string;
  findings: Finding[];
}) {
  const files = useMemo(() => parseDiff(diffText), [diffText]);
  const [activePath, setActivePath] = useState<string>('');
  const [splitView, setSplitView] = useState(false);

  const selectedFile = files.find((f) => f.path === activePath) || files[0];
  const fileFindings = findings.filter((f) => !selectedFile || f.file === selectedFile.path);

  if (!selectedFile) {
    return <div className="text-xs text-zinc-500 py-6 text-center">No diff hunks available to render.</div>;
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-4 gap-3">
      <div className="lg:col-span-1 border border-zinc-200 dark:border-zinc-800 rounded-md p-2 bg-zinc-50 dark:bg-zinc-950">
        <div className="text-[11px] font-semibold uppercase text-zinc-500 px-2 pb-1.5">
          Changed Files ({files.length})
        </div>
        {files.map((f) => {
          const count = findings.filter((x) => x.file === f.path).length;
          const isAct = f.path === selectedFile.path;
          return (
            <button
              key={f.path}
              onClick={() => setActivePath(f.path)}
              className={`w-full text-left px-2 py-1.5 rounded text-xs font-mono flex items-center justify-between gap-2 mb-0.5 ${
                isAct
                  ? 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 font-semibold'
                  : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200/60 dark:hover:bg-zinc-900'
              }`}
            >
              <span className="truncate">{f.path}</span>
              {count > 0 && (
                <span className="px-1.5 py-0.2 rounded bg-rose-500/20 text-rose-500 text-[10px]">
                  {count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      <div className="lg:col-span-3 border border-zinc-200 dark:border-zinc-800 rounded-md overflow-hidden bg-zinc-50 dark:bg-zinc-950">
        <div className="flex items-center justify-between px-3 py-1.5 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-100 dark:bg-zinc-900">
          <span className="font-mono text-xs text-zinc-700 dark:text-zinc-300">{selectedFile.path}</span>
          <div className="flex items-center gap-1 text-xs">
            <button
              onClick={() => setSplitView(false)}
              className={`px-2 py-0.5 rounded ${!splitView ? 'bg-indigo-600 text-white' : 'text-zinc-500'}`}
            >
              Unified
            </button>
            <button
              onClick={() => setSplitView(true)}
              className={`px-2 py-0.5 rounded ${splitView ? 'bg-indigo-600 text-white' : 'text-zinc-500'}`}
            >
              Split
            </button>
          </div>
        </div>

        <div className="max-h-[460px] overflow-auto font-mono text-xs">
          {selectedFile.lines.map((ln, idx) => {
            const lineFindings =
              ln.kind === 'add' ? fileFindings.filter((f) => f.line === ln.newNum) : [];
            const rowBg =
              ln.kind === 'add'
                ? 'bg-emerald-500/10'
                : ln.kind === 'del'
                ? 'bg-rose-500/10'
                : '';

            return (
              <React.Fragment key={idx}>
                {splitView ? (
                  <div className={`grid grid-cols-2 border-b border-zinc-200/40 dark:border-zinc-800/40 ${rowBg}`}>
                    <div className="flex px-2 py-0.5 border-r border-zinc-200 dark:border-zinc-800">
                      <span className="w-8 text-zinc-500 select-none">{ln.oldNum ?? ''}</span>
                      <span className="whitespace-pre">{ln.kind !== 'add' ? ln.text : ''}</span>
                    </div>
                    <div className="flex px-2 py-0.5">
                      <span className="w-8 text-zinc-500 select-none">{ln.newNum ?? ''}</span>
                      <span className="whitespace-pre">{ln.kind !== 'del' ? ln.text : ''}</span>
                    </div>
                  </div>
                ) : (
                  <div className={`flex px-3 py-0.5 ${rowBg}`}>
                    <span className="w-9 text-zinc-500 select-none">{ln.newNum ?? ln.oldNum ?? ''}</span>
                    <span className="w-4 text-zinc-400 select-none">
                      {ln.kind === 'add' ? '+' : ln.kind === 'del' ? '-' : ' '}
                    </span>
                    <span className="whitespace-pre">{ln.text}</span>
                  </div>
                )}

                {lineFindings.map((f) => (
                  <div
                    key={f.id}
                    className="mx-6 my-1.5 p-2.5 rounded border-l-4 border-rose-500 bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 font-sans"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusPill value={f.severity} />
                      <code className="text-xs font-semibold">{f.rule}</code>
                      {f.cwe && <span className="text-[11px] text-zinc-500">{f.cwe}</span>}
                      {f.owasp && <span className="text-[11px] text-zinc-500">· {f.owasp.split('-')[0]}</span>}
                      <StatusPill value={f.validation_status} />
                    </div>
                    <p className="text-xs text-zinc-800 dark:text-zinc-200 mt-1">{f.message}</p>
                    {f.remediation && (
                      <p className="text-[11px] text-zinc-500 dark:text-zinc-400 mt-1">
                        Remediation: {f.remediation}
                      </p>
                    )}
                  </div>
                ))}
              </React.Fragment>
            );
          })}
        </div>
      </div>
    </div>
  );
}
