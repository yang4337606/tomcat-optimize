"""Text and JSON renderers for diagnostic results."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
import json
from typing import Iterable, List

from .model import Finding, Snapshot
from .redact import redact_mapping, redact_text


READ_ONLY_BANNER = "READ-ONLY: no system, JVM, or Tomcat settings were changed"
_STATUS_ORDER = {"CONFIRMED": 0, "SUSPECTED": 1, "UNKNOWN": 2, "OK": 3}
_SENSITIVE_METADATA_KEYS = {"catalina_home", "catalina_base"}


def _ordered(findings: Iterable[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda item: (_STATUS_ORDER.get(item.status, 9), item.id))


def _summary(findings: Iterable[Finding]) -> dict[str, int]:
    counts = Counter(item.status for item in findings)
    return {name: counts[name] for name in ("CONFIRMED", "SUSPECTED", "UNKNOWN", "OK")}


def _safe_metadata(snapshot: Snapshot) -> dict:
    metadata = redact_mapping(snapshot.metadata)
    for key in _SENSITIVE_METADATA_KEYS:
        if key in metadata:
            metadata[key] = "[REDACTED]"
    return metadata


def render_json(snapshot: Snapshot, findings: Iterable[Finding]) -> str:
    ordered = _ordered(findings)
    payload = {
        "title": "Tomcat Performance Diagnosis",
        "read_only": READ_ONLY_BANNER,
        "target": _safe_metadata(snapshot),
        "capabilities_missing": [redact_text(item) for item in snapshot.capabilities_missing],
        "summary": _summary(ordered),
        "findings": [redact_mapping(asdict(item)) for item in ordered],
    }
    # Redact the structured payload before serialization. Running text regexes
    # over serialized JSON can consume quoting delimiters and corrupt syntax.
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def render_text(snapshot: Snapshot, findings: Iterable[Finding]) -> str:
    ordered = _ordered(findings)
    summary = _summary(ordered)
    lines = [
        "Tomcat Performance Diagnosis",
        READ_ONLY_BANNER,
        "",
        "Target:",
    ]
    safe_metadata = _safe_metadata(snapshot)
    for key in (
        "pid",
        "os_pretty_name",
        "kernel_release",
        "architecture",
        "tomcat_version",
        "catalina_home",
        "catalina_base",
        "collection_mode",
        "sample_started_at",
        "sample_ended_at",
        "successful_samples",
        "failed_samples",
        "incomplete",
    ):
        if key in safe_metadata:
            lines.append(f"  {key}: {safe_metadata[key]}")
    lines.extend(
        [
            "",
            "Summary: " + ", ".join(f"{name}={count}" for name, count in summary.items()),
        ]
    )
    if snapshot.capabilities_missing:
        lines.extend(["", "Missing capabilities:"])
        lines.extend(f"  - {redact_text(item)}" for item in snapshot.capabilities_missing)
    for item in ordered:
        lines.extend(
            [
                "",
                f"[{item.status}][{item.severity}][{item.confidence} confidence] {item.id} {item.title}",
                f"Component: {item.component}",
                f"Evidence: {item.evidence}",
                f"Impact: {item.impact}",
                f"Recommendation: {item.recommendation}",
                f"Validation: {item.validation}",
            ]
        )
    lines.extend(["", READ_ONLY_BANNER, ""])
    return redact_text("\n".join(lines))
