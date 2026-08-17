"""Read-only Tomcat Manager Status XML support."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import stat
from typing import List, Optional
from urllib.parse import urlsplit
import ipaddress
import urllib.request
import xml.etree.ElementTree as ET


@dataclass(frozen=True)
class StatusSample:
    connector_name: Optional[str] = None
    thread_busy: Optional[int] = None
    thread_max: Optional[int] = None
    request_count: Optional[int] = None
    error_count: Optional[int] = None
    processing_time_ms: Optional[int] = None
    heap_used_bytes: Optional[int] = None
    warnings: List[str] = field(default_factory=list)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("status URL redirects are not followed")


def format_status_tsv(sample: StatusSample) -> str:
    """Serialize one sample in the collector's stable column order."""

    values = (
        sample.connector_name,
        sample.thread_busy,
        sample.thread_max,
        sample.request_count,
        sample.error_count,
        sample.processing_time_ms,
        sample.heap_used_bytes,
    )
    return "\t".join("" if value is None else str(value) for value in values)


def format_status_lines(sample: StatusSample) -> str:
    """Serialize one sample as keyed lines, preserving every empty field."""

    values = (
        ("connector_name", sample.connector_name),
        ("thread_busy", sample.thread_busy),
        ("thread_max", sample.thread_max),
        ("request_count", sample.request_count),
        ("error_count", sample.error_count),
        ("processing_time_ms", sample.processing_time_ms),
        ("heap_used_bytes", sample.heap_used_bytes),
    )
    return "\n".join(
        f"{key}={'' if value is None else value}" for key, value in values
    )


def _integer(value: Optional[str]) -> Optional[int]:
    if value is None or len(value) > 128:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_status_xml(payload: bytes) -> StatusSample:
    """Parse a bounded Manager Status XML response into one sample."""

    root = ET.fromstring(payload)
    warnings: List[str] = []
    thread_candidates = []
    request_count = 0
    error_count = 0
    processing_time = 0
    saw_request_info = False
    heap_used: Optional[int] = None

    for element in root.iter():
        if _local_name(element.tag) == "memory":
            total = _integer(element.attrib.get("total"))
            free = _integer(element.attrib.get("free"))
            if (
                total is not None
                and free is not None
                and total >= 0
                and free >= 0
                and total >= free
            ):
                heap_used = total - free
            else:
                warnings.append("status memory metrics are invalid")

    for connector in root.iter():
        if _local_name(connector.tag) != "connector":
            continue
        name = connector.attrib.get("name", "unknown")
        for child in connector.iter():
            child_name = _local_name(child.tag)
            if child_name == "threadInfo":
                maximum = _integer(child.attrib.get("maxThreads"))
                busy = _integer(child.attrib.get("currentThreadsBusy"))
                if (
                    maximum is None
                    or maximum <= 0
                    or busy is None
                    or busy < 0
                ):
                    warnings.append(f"connector {name} has invalid thread metrics")
                else:
                    thread_candidates.append((busy / maximum, name, busy, maximum))
            elif child_name == "requestInfo":
                request = _integer(child.attrib.get("requestCount"))
                errors = _integer(child.attrib.get("errorCount"))
                processing = _integer(child.attrib.get("processingTime"))
                if None not in (request, errors, processing) and all(
                    value >= 0 for value in (request, errors, processing)  # type: ignore[operator]
                ):
                    request_count += request  # type: ignore[operator]
                    error_count += errors  # type: ignore[operator]
                    processing_time += processing  # type: ignore[operator]
                    saw_request_info = True
                else:
                    warnings.append(f"connector {name} has invalid request metrics")

    connector_name = None
    thread_busy = None
    thread_max = None
    if thread_candidates:
        _, connector_name, thread_busy, thread_max = max(thread_candidates)

    return StatusSample(
        connector_name=connector_name,
        thread_busy=thread_busy,
        thread_max=thread_max,
        request_count=request_count if saw_request_info else None,
        error_count=error_count if saw_request_info else None,
        processing_time_ms=processing_time if saw_request_info else None,
        heap_used_bytes=heap_used,
        warnings=warnings,
    )


def validate_status_url(url: str) -> str:
    """Allow only HTTP(S) URLs without embedded user information."""

    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("status URL must use http or https")
    if not parsed.hostname:
        raise ValueError("status URL must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("status URL must not contain embedded credentials")
    if parsed.fragment:
        raise ValueError("status URL must not contain a fragment")
    if parsed.scheme == "http":
        host = parsed.hostname
        is_local = host == "localhost"
        if host:
            try:
                is_local = ipaddress.ip_address(host).is_loopback
            except ValueError:
                pass
        if not is_local:
            raise ValueError("plain HTTP status URLs are restricted to loopback hosts")
    return url


def read_password_file(path: Path) -> str:
    """Read one bounded secret from a non-shared regular file."""

    path = Path(path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise PermissionError("status password path must be a regular file")
    if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077:
        raise PermissionError("status password file must not be accessible by group or others")
    if info.st_size > 4096:
        raise ValueError("status password file is too large")
    value = path.read_text(encoding="utf-8").rstrip("\r\n")
    if not value:
        raise ValueError("status password file is empty")
    return value


def fetch_status_xml(
    url: str,
    username: Optional[str] = None,
    password_file: Optional[Path] = None,
    timeout_seconds: float = 3.0,
    maximum_bytes: int = 2 * 1024 * 1024,
) -> StatusSample:
    """Fetch a bounded XML response without putting credentials in argv."""

    validated = validate_status_url(url)
    request = urllib.request.Request(validated, headers={"Accept": "application/xml"})
    if username or password_file:
        if not username or password_file is None:
            raise ValueError("status username and password file must be provided together")
        import base64

        password = read_password_file(password_file)
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        request.add_header("Authorization", f"Basic {token}")
    opener = urllib.request.build_opener(_NoRedirectHandler)
    with opener.open(request, timeout=timeout_seconds) as response:
        payload = response.read(maximum_bytes + 1)
    if len(payload) > maximum_bytes:
        raise ValueError("status XML response exceeds size limit")
    return parse_status_xml(payload)
