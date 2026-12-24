"""GitHub REST API client and idempotent PR review publisher."""

import json
import os
import re
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from guardrail.models import AnalysisResult
from guardrail.policies.policy import PolicyDecision, evaluate_policy
from guardrail.rules.config import GuardrailConfig
from guardrail.rules.engine import analyze_diff

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_COMMENT_MARKER = "<!-- guardrail-ai-pr-review -->"


@dataclass
class PRMetadata:
    number: int
    title: str
    head_sha: str
    base_ref: str
    author: str
    html_url: str


class GitHubClient:
    """Minimal, least-privilege GitHub REST API client using stdlib urllib."""

    def __init__(
        self,
        token: Optional[str] = None,
        api_base: str = "https://api.github.com",
        timeout: int = 20,
    ) -> None:
        self._token = token or os.environ.get("GITHUB_TOKEN", "")
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout

    def _headers(self, accept: str = "application/vnd.github+json") -> Dict[str, str]:
        headers = {
            "Accept": accept,
            "User-Agent": "ai-pr-diff-guardrail",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        accept: str = "application/vnd.github+json",
    ) -> Any:
        url = f"{self.api_base}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = self._headers(accept=accept)
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8")
            if accept == "application/vnd.github.v3.diff":
                return raw
            return json.loads(raw) if raw else {}

    def _validate_repo(self, repo: str) -> None:
        if not _REPO_RE.match(repo):
            raise ValueError(f"Invalid GitHub repository format: '{repo}' (expected owner/repo)")

    def fetch_pr_metadata(self, repo: str, pr_number: int) -> PRMetadata:
        self._validate_repo(repo)
        data = self._request("GET", f"/repos/{repo}/pulls/{pr_number}")
        return PRMetadata(
            number=int(data["number"]),
            title=str(data.get("title", "")),
            head_sha=str(data.get("head", {}).get("sha", "")),
            base_ref=str(data.get("base", {}).get("ref", "main")),
            author=str(data.get("user", {}).get("login", "unknown")),
            html_url=str(data.get("html_url", "")),
        )

    def fetch_pr_diff(self, repo: str, pr_number: int) -> str:
        self._validate_repo(repo)
        return str(
            self._request(
                "GET",
                f"/repos/{repo}/pulls/{pr_number}",
                accept="application/vnd.github.v3.diff",
            )
        )

    def publish_review_summary(
        self, repo: str, pr_number: int, body: str, marker: str = _COMMENT_MARKER
    ) -> Dict[str, Any]:
        """Idempotently create or update the Guardrail PR summary comment."""
        self._validate_repo(repo)
        if not self._token:
            raise RuntimeError("GITHUB_TOKEN is required to publish PR comments")

        marked_body = f"{marker}\n{body}"
        comments = self._request("GET", f"/repos/{repo}/issues/{pr_number}/comments")
        for c in comments:
            if marker in str(c.get("body", "")):
                comment_id = c["id"]
                return self._request(
                    "PATCH",
                    f"/repos/{repo}/issues/comments/{comment_id}",
                    body={"body": marked_body},
                )
        return self._request(
            "POST",
            f"/repos/{repo}/issues/{pr_number}/comments",
            body={"body": marked_body},
        )


def format_pr_comment(
    meta: PRMetadata, result: AnalysisResult, decision: PolicyDecision
) -> str:
    """Group findings by file and severity into a clean Markdown PR review."""
    lines = [
        f"## Guardrail AI PR Review — `{decision.status}`",
        f"**PR:** #{meta.number} ({meta.title}) | **Commit:** `{meta.head_sha[:8]}` | **Risk:** `{result.risk}`",
        f"**Files changed:** {result.files_changed} | **Added:** +{result.lines_added} | **Removed:** -{result.lines_removed}",
    ]
    if result.summary:
        lines.append(f"\n### Summary\n{result.summary}")

    if not result.findings:
        lines.append("\nNo security or reliability findings detected.")
        return "\n".join(lines)

    by_file: Dict[str, List[Any]] = {}
    for f in result.findings:
        by_file.setdefault(f.file or "<general>", []).append(f)

    lines.append("\n### Findings by File")
    for fname, items in by_file.items():
        lines.append(f"\n#### `{fname}`")
        for f in items:
            loc = f"L{f.line}" if f.line else "file"
            cwe = f" ({f.cwe})" if f.cwe else ""
            lines.append(f"- **[{f.severity.upper()}]** `{f.rule}`{cwe} at `{loc}`: {f.message}")
            if f.remediation:
                lines.append(f"  - *Remediation:* {f.remediation}")

    return "\n".join(lines)


def review_pull_request(
    repo: str,
    pr_number: int,
    client: Optional[GitHubClient] = None,
    config: Optional[GuardrailConfig] = None,
    publish: bool = False,
) -> Dict[str, Any]:
    """Fetch PR diff, analyze it, evaluate policy, and optionally publish an idempotent comment."""
    gh = client or GitHubClient()
    cfg = config or GuardrailConfig()
    meta = gh.fetch_pr_metadata(repo, pr_number)
    diff_text = gh.fetch_pr_diff(repo, pr_number)
    result = analyze_diff(diff_text, config=cfg)
    decision = evaluate_policy(result, cfg.policy)
    comment_body = format_pr_comment(meta, result, decision)

    published_comment = None
    if publish:
        published_comment = gh.publish_review_summary(repo, pr_number, comment_body)

    return {
        "pr": meta.__dict__,
        "analysis": result.to_dict(),
        "policy": decision.to_dict(),
        "comment_body": comment_body,
        "published": publish,
        "comment_id": published_comment.get("id") if isinstance(published_comment, dict) else None,
    }
