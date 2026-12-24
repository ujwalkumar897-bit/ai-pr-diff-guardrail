"""Structured JSON logging and scan/provider telemetry."""

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "extra_data", None)
        if isinstance(extra, dict):
            payload.update(extra)
        return json.dumps(payload)


def get_logger(name: str = "guardrail") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        if os.environ.get("GUARDRAIL_LOG_FORMAT", "json").lower() == "json":
            handler.setFormatter(_JsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(os.environ.get("GUARDRAIL_LOG_LEVEL", "INFO").upper())
    return logger


class MetricsCollector:
    """Thread-safe in-memory telemetry for scans, latency, tokens, and blocks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_scans = 0
        self.successful_scans = 0
        self.failed_scans = 0
        self.total_duration_ms = 0.0
        self.total_provider_latency_ms = 0.0
        self.total_tokens = 0
        self.total_cost_usd = 0.0
        self.policy_blocks = 0
        self.findings_by_severity: Dict[str, int] = {
            "low": 0,
            "medium": 0,
            "high": 0,
            "critical": 0,
        }

    def record_scan(
        self,
        duration_ms: float,
        policy_status: str,
        severities: list[str],
        provider_latency_ms: float = 0.0,
        tokens: int = 0,
        cost_usd: float = 0.0,
        failed: bool = False,
    ) -> None:
        with self._lock:
            self.total_scans += 1
            if failed:
                self.failed_scans += 1
            else:
                self.successful_scans += 1
            self.total_duration_ms += duration_ms
            self.total_provider_latency_ms += provider_latency_ms
            self.total_tokens += tokens
            self.total_cost_usd += cost_usd
            if policy_status in ("BLOCK", "FAIL"):
                self.policy_blocks += 1
            for sev in severities:
                self.findings_by_severity[sev] = self.findings_by_severity.get(sev, 0) + 1

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            avg_dur = self.total_duration_ms / self.total_scans if self.total_scans else 0.0
            return {
                "total_scans": self.total_scans,
                "successful_scans": self.successful_scans,
                "failed_scans": self.failed_scans,
                "avg_analysis_duration_ms": round(avg_dur, 2),
                "total_provider_latency_ms": round(self.total_provider_latency_ms, 2),
                "total_tokens": self.total_tokens,
                "total_cost_usd": round(self.total_cost_usd, 6),
                "policy_blocks": self.policy_blocks,
                "findings_by_severity": dict(self.findings_by_severity),
            }


metrics = MetricsCollector()
