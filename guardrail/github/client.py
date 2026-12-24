"""GitHub REST API client and idempotent PR review publisher using unified ReviewService."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from guardrail.ai.provider import LLMProvider
from guardrail.db.database import Database
from guardrail.models import AnalysisResult
from guardrail.policies.policy import PolicyDecision
from guardrail.review.service import ReviewOptions, ReviewService
from guardrail.rules.config import GuardrailConfig

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_COMMENT_MARKER = "<!-- guardrail-ai-pr-review -->"


class GitHubAPIError(RuntimeError):
    """Error raised when GitHub REST API calls fail."""


@dataclass
class PRMetadata:
    number: int
    title: str
    head_sha: str
    base_ref: str
    author: str
    html_url: str


class GitHubClient:
    """Minimal, least-privilege GitHub REST API client with rate-limit handling."""

    def __init__(
        self,
        token: str | None = None,
        api_base: str = "https://api.github.com",
        timeout: int = 20,
        max_retries: int = 2,
    ) -> None:
        self._token = token if token is not None else os.environ.get("GITHUB_TOKEN", "")
        parsed = urllib.parse.urlparse(api_base.strip())
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError(f"Invalid GitHub API base URL: '{api_base}'")
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries

    def _headers(self, accept: str = "application/vnd.github+json") -> dict[str, str]:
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
        body: dict[str, Any] | None = None,
        accept: str = "application/vnd.github+json",
    ) -> Any:
        url = f"{self.api_base}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = self._headers(accept=accept)
        if data is not None:
            headers["Content-Type"] = "application/json"

        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8")
                    if accept == "application/vnd.github.v3.diff":
                        return raw
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as exc:
                if exc.code in (403, 429, 500, 502, 503) and attempt < self.max_retries:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    delay = min(float(retry_after) if retry_after else 2.0 ** attempt, 5.0)
                    time.sleep(delay)
                    continue
                raise GitHubAPIError(f"GitHub HTTP {exc.code}: {exc.reason}") from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt < self.max_retries:
                    time.sleep(min(2.0 ** attempt, 4.0))
                    continue
                raise GitHubAPIError(f"GitHub network error: {exc}") from exc

        raise GitHubAPIError("GitHub request exhausted retries")

    def _validate_repo(self, repo: str) -> None:
        if not _REPO_RE.match(repo):
            raise ValueError(f"Invalid GitHub repository format: '{repo}' (expected owner/repo)")

    def list_pull_requests(self, repo: str, state: str = "open") -> list[dict[str, Any]]:
        self._validate_repo(repo)
        clean_state = state if state in ("open", "closed", "all") else "open"
        data = self._request("GET", f"/repos/{repo}/pulls?state={clean_state}&per_page=25")
        return [
            {
                "number": int(pr["number"]),
                "title": str(pr.get("title", "")),
                "author": str(pr.get("user", {}).get("login", "unknown")),
                "head_sha": str(pr.get("head", {}).get("sha", "")),
                "base_ref": str(pr.get("base", {}).get("ref", "main")),
                "html_url": str(pr.get("html_url", "")),
            }
            for pr in data
        ]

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
    ) -> dict[str, Any]:
        """Idempotently create or update the Guardrail PR summary comment."""
        self._validate_repo(repo)
        if not self._token:
            raise RuntimeError("GITHUB_TOKEN is required to publish PR comments")

        marked_body = f"{marker}\n{body}"
        comments = self._request("GET", f"/repos/{repo}/issues/{pr_number}/comments")
        for c in comments:
            if marker in str(c.get("body", "")):
                comment_id = c["id"]
                return dict(
                    self._request(
                        "PATCH",
                        f"/repos/{repo}/issues/comments/{comment_id}",
                        body={"body": marked_body},
                    )
                )
        return dict(
            self._request(
                "POST",
                f"/repos/{repo}/issues/{pr_number}/comments",
                body={"body": marked_body},
            )
        )

    def publish_inline_review(
        self,
        repo: str,
        pr_number: int,
        commit_id: str,
        findings: list[Any],
    ) -> dict[str, Any] | None:
        """Post file-specific inline review comments on changed lines."""
        self._validate_repo(repo)
        if not self._token:
            raise RuntimeError("GITHUB_TOKEN is required to publish inline review comments")

        inline_comments = []
        for f in findings:
            if f.file and f.line is not None:
                cwe = f" ({f.cwe})" if f.cwe else ""
                rem = f"\n\n**Remediation:** {f.remediation}" if f.remediation else ""
                inline_comments.append(
                    {
                        "path": f.file,
                        "line": int(f.line),
                        "side": "RIGHT",
                        "body": f"**[{f.severity.upper()}] `{f.rule}`{cwe}**\n{f.message}{rem}",
                    }
                )
        if not inline_comments:
            return None

        return dict(
            self._request(
                "POST",
                f"/repos/{repo}/pulls/{pr_number}/reviews",
                body={
                    "commit_id": commit_id,
                    "event": "COMMENT",
                    "body": "Guardrail AI inline findings",
                    "comments": inline_comments[:25],
                },
            )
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

    by_file: dict[str, list[Any]] = {}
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
    client: GitHubClient | None = None,
    config: GuardrailConfig | None = None,
    provider: LLMProvider | None = None,
    db: Database | None = None,
    use_ai: bool = False,
    use_ai_mock: bool = False,
    publish: bool = False,
    publish_inline: bool = False,
    tenant_id: str = "default",
) -> dict[str, Any]:
    """Fetch PR diff, run unified ReviewService, and optionally publish idempotent comments."""
    gh = client or GitHubClient()
    meta = gh.fetch_pr_metadata(repo, pr_number)
    diff_text = gh.fetch_pr_diff(repo, pr_number)

    service = ReviewService(config=config, db=db, provider=provider)
    outcome = service.review(
        diff_text,
        ReviewOptions(
            title=f"PR #{meta.number}: {meta.title}",
            repo_name=repo,
            tenant_id=tenant_id,
            commit_sha=meta.head_sha,
            use_ai=use_ai,
            use_ai_mock=use_ai_mock,
            actor=f"github:{meta.author}",
            persist=db is not None,
        ),
    )

    if db is not None:
        db.upsert_repository(
            name=repo,
            default_branch=meta.base_ref,
            last_commit_sha=meta.head_sha,
            risk_score=outcome.result.risk,
            tenant_id=tenant_id,
        )

    comment_body = format_pr_comment(meta, outcome.result, outcome.decision)
    published_comment = None
    inline_review = None
    # Safety: never publish PR comments when analysis errored
    if publish and outcome.decision.status != "ERROR":
        published_comment = gh.publish_review_summary(repo, pr_number, comment_body)
        if publish_inline and meta.head_sha and outcome.result.findings:
            inline_review = gh.publish_inline_review(
                repo, pr_number, meta.head_sha, outcome.result.findings
            )
        if db is not None:
            db.record_audit(
                actor=f"github:{meta.author}",
                action="github_comment_published",
                resource=f"{repo}#{pr_number}",
                detail=f"comment_id={published_comment.get('id') if isinstance(published_comment, dict) else None}",
                tenant_id=tenant_id,
            )

    return {
        "pr": meta.__dict__,
        "analysis": outcome.result.to_dict(),
        "policy": outcome.decision.to_dict(),
        "comment_body": comment_body,
        "published": publish and outcome.decision.status != "ERROR",
        "comment_id": published_comment.get("id") if isinstance(published_comment, dict) else None,
        "inline_review_id": inline_review.get("id") if isinstance(inline_review, dict) else None,
    }
