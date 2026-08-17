"""Normalize the collector's narrow, line-oriented fact files."""

from __future__ import annotations

import csv
import math
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from .model import Snapshot
from .parsers import detect_tomcat_version, parse_server_xml, parse_size


def _read_text(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except (FileNotFoundError, PermissionError, OSError):
        return None


def _read_tsv_map(path: Path) -> Dict[str, str]:
    text = _read_text(path)
    if text is None:
        return {}
    result: Dict[str, str] = {}
    for line in text.splitlines():
        if not line or line.startswith("#") or "\t" not in line:
            continue
        key, value = line.split("\t", 1)
        result[key.strip()] = value.strip()
    return result


def _as_int(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    text = value.strip()
    if text in {"", "-", "unknown", "max", "unlimited"}:
        return None
    if len(text) > 128:
        return None
    match = re.fullmatch(r"([+-]?\d+)(?:\.0+)?", text)
    if not match:
        return None
    try:
        return int(match.group(1))
    except (ValueError, OverflowError):
        return None


def _as_float(value: Optional[str]) -> Optional[float]:
    if value is None:
        return None
    text = value.strip()
    if text in {"", "-", "unknown", "max"} or len(text) > 128:
        return None
    try:
        parsed = float(text)
    except (ValueError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) else None


def _delta(rows: List[Dict[str, str]], key: str) -> Optional[int]:
    if len(rows) < 2:
        return None
    first = _as_int(rows[0].get(key))
    last = _as_int(rows[-1].get(key))
    if first is None or last is None or first < 0 or last < first:
        return None
    return last - first


def _values(rows: Iterable[Dict[str, str]], key: str) -> List[int]:
    result = []
    for row in rows:
        value = _as_int(row.get(key))
        if value is not None and value >= 0:
            result.append(value)
    return result


def _float_values(rows: Iterable[Dict[str, str]], key: str) -> List[float]:
    result = []
    for row in rows:
        value = _as_float(row.get(key))
        if value is not None and value >= 0:
            result.append(value)
    return result


def _max_paired_ratio(
    rows: Iterable[Dict[str, str]], current_key: str, limit_key: str
) -> tuple[Optional[int], Optional[int], Optional[float]]:
    best: tuple[Optional[int], Optional[int], Optional[float]] = (None, None, None)
    for row in rows:
        current = _as_int(row.get(current_key))
        limit = _as_int(row.get(limit_key))
        if current is None or current < 0 or limit is None or limit <= 0:
            continue
        ratio = current / limit
        if best[2] is None or ratio > best[2]:
            best = current, limit, ratio
    return best


def _paired_thread_samples(
    rows: Iterable[Dict[str, str]],
) -> tuple[List[int], List[int]]:
    """Keep valid busy/max values paired within the same sample."""

    pairs = []
    for row in rows:
        busy = _as_int(row.get("thread_busy"))
        maximum = _as_int(row.get("thread_max"))
        if (
            busy is None
            or maximum is None
            or busy < 0
            or maximum <= 0
        ):
            continue
        pairs.append((busy, maximum))
    return [pair[0] for pair in pairs], [pair[1] for pair in pairs]


def _load_samples(path: Path) -> List[Dict[str, str]]:
    text = _read_text(path)
    if not text:
        return []
    return list(csv.DictReader(text.splitlines(), delimiter="\t"))


def _parse_limit_pair(
    text: Optional[str], label: str
) -> tuple[Optional[int], Optional[int]]:
    if not text:
        return None, None
    match = re.search(
        rf"^{re.escape(label)}\s+(\S+)\s+(\S+)", text, flags=re.MULTILINE
    )
    if not match:
        return None, None
    return _as_int(match.group(1)), _as_int(match.group(2))


def _parse_limits(text: Optional[str]) -> tuple[Optional[int], Optional[int]]:
    return _parse_limit_pair(text, "Max open files")


def _parse_nested_count_limit(text: Optional[str]) -> Optional[int]:
    limits = [
        value
        for value in (_as_int(line) for line in (text or "").splitlines())
        if value is not None and value >= 0
    ]
    return min(limits) if limits else None


def _string_values(rows: Iterable[Dict[str, str]], key: str) -> List[str]:
    values: List[str] = []
    for row in rows:
        value = (row.get(key) or "").strip()
        if value and value not in values:
            values.append(value)
    return values


def _parse_cpu_limit(text: Optional[str], host_cpu_count: Optional[float]) -> Optional[float]:
    if not text:
        return host_cpu_count
    fields = text.split()
    if len(fields) < 2 or fields[0] == "max":
        return host_cpu_count
    quota = _as_float(fields[0])
    period = _as_float(fields[1])
    if quota is None or not period:
        return host_cpu_count
    quota_cores = quota / period
    if host_cpu_count is None:
        return quota_cores
    return min(host_cpu_count, quota_cores)


def _parse_cgroup_v1_cpu_limit(
    quota_text: Optional[str],
    period_text: Optional[str],
    host_cpu_count: Optional[float],
) -> Optional[float]:
    quota = _as_float(quota_text)
    period = _as_float(period_text)
    if quota is None or quota < 0 or not period:
        return host_cpu_count
    quota_cores = quota / period
    return quota_cores if host_cpu_count is None else min(host_cpu_count, quota_cores)


def _parse_memory_limit(text: Optional[str], host_memory: Optional[int]) -> Optional[int]:
    if not text:
        return host_memory
    raw = text.strip()
    limit = _as_int(raw)
    if raw == "max" or limit is None:
        return host_memory
    if host_memory is None:
        return limit
    return min(host_memory, limit)


def _parse_nested_cpu_limits(
    text: Optional[str], host_cpu_count: Optional[float]
) -> Optional[float]:
    limits = []
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] == "max":
            continue
        quota = _as_float(fields[0])
        period = _as_float(fields[1])
        if quota is not None and quota >= 0 and period:
            limits.append(quota / period)
    candidates = limits + ([host_cpu_count] if host_cpu_count is not None else [])
    return min(candidates) if candidates else None


def _parse_nested_memory_limits(
    text: Optional[str], host_memory: Optional[int]
) -> Optional[int]:
    limits = [
        value
        for value in (_as_int(line) for line in (text or "").splitlines())
        if value is not None and value >= 0
    ]
    candidates = limits + ([host_memory] if host_memory is not None else [])
    return min(candidates) if candidates else None


def _parse_cpu_list(text: Optional[str]) -> Optional[float]:
    if not text:
        return None
    cpus = set()
    try:
        for part in text.strip().split(","):
            fields = part.split("-", 1)
            start = int(fields[0])
            end = int(fields[1]) if len(fields) == 2 else start
            if start < 0 or end < start:
                return None
            cpus.update(range(start, end + 1))
    except ValueError:
        return None
    return float(len(cpus)) if cpus else None


def _parse_jvm_flags(text: Optional[str]) -> Dict[str, int]:
    if not text:
        return {}
    values: Dict[str, int] = {}
    patterns = {
        "xms_bytes": r"(?:^|\s)-Xms(\d+[kmgt]?)\b",
        "xmx_bytes": r"(?:^|\s)-Xmx(\d+[kmgt]?)\b",
        "thread_stack_bytes": r"(?:^|\s)-Xss(\d+[kmgt]?)\b",
        "max_direct_memory_bytes": r"(?:^|\s)-XX:MaxDirectMemorySize=(\d+[kmgt]?)\b",
    }
    joined = " ".join(text.splitlines())
    for name, pattern in patterns.items():
        match = re.search(pattern, joined, flags=re.IGNORECASE)
        if match:
            try:
                values[name] = parse_size(match.group(1))
            except ValueError:
                pass
    # jcmd may expose ergonomic byte values instead of -Xms/-Xmx spellings.
    for name, option in (
        ("xms_bytes", "InitialHeapSize"),
        ("xmx_bytes", "MaxHeapSize"),
        ("thread_stack_bytes", "ThreadStackSize"),
        ("max_direct_memory_bytes", "MaxDirectMemorySize"),
    ):
        if name in values:
            continue
        match = re.search(rf"-XX:{option}=(\d+)", joined)
        if match:
            raw = int(match.group(1))
            # ThreadStackSize from HotSpot is expressed in KiB.
            values[name] = raw * 1024 if option == "ThreadStackSize" else raw
    return values


def _parse_jcmd_heap_used(text: Optional[str]) -> Optional[int]:
    if not text:
        return None
    match = re.search(
        r"\bheap\b[^\n]*\bused\s+(\d+)\s*([kmgt]?)\b",
        text,
        flags=re.IGNORECASE,
    )
    if not match:
        return None
    try:
        return parse_size(match.group(1) + match.group(2))
    except ValueError:
        return None


def _process_cpu_samples(
    rows: List[Dict[str, str]], host_cpu_count: Optional[float]
) -> List[float]:
    if not host_cpu_count or len(rows) < 2:
        return _float_values(rows, "process_cpu_percent")
    result = []
    for previous, current in zip(rows, rows[1:]):
        proc_before = _as_int(previous.get("proc_ticks"))
        proc_after = _as_int(current.get("proc_ticks"))
        sys_before = _as_int(previous.get("system_ticks"))
        sys_after = _as_int(current.get("system_ticks"))
        if None in (proc_before, proc_after, sys_before, sys_after):
            continue
        proc_delta = proc_after - proc_before  # type: ignore[operator]
        system_delta = sys_after - sys_before  # type: ignore[operator]
        if proc_delta < 0 or system_delta <= 0:
            continue
        result.append(proc_delta / system_delta * host_cpu_count * 100)
    return result or _float_values(rows, "process_cpu_percent")


def load_snapshot(input_dir: Path, catalina_base: Optional[Path] = None) -> Snapshot:
    """Load a collector directory without treating missing facts as zero."""

    input_dir = Path(input_dir)
    metadata = _read_tsv_map(input_dir / "metadata.tsv")
    sysctl = _read_tsv_map(input_dir / "sysctl.tsv")
    rows = _load_samples(input_dir / "samples.tsv")
    missing_text = _read_text(input_dir / "capabilities_missing.txt") or ""
    missing = [line.strip() for line in missing_text.splitlines() if line.strip()]

    host_cpu_count = _as_float(metadata.get("host_cpu_count"))
    host_memory = _as_int(metadata.get("host_memory_bytes"))
    nested_cpu_text = _read_text(input_dir / "cgroup.cpu.limits.tsv")
    cpu_max_text = _read_text(input_dir / "cgroup.cpu.max")
    if nested_cpu_text is not None:
        effective_cpu = _parse_nested_cpu_limits(nested_cpu_text, host_cpu_count)
    elif cpu_max_text is not None:
        effective_cpu = _parse_cpu_limit(cpu_max_text, host_cpu_count)
    else:
        effective_cpu = _parse_cgroup_v1_cpu_limit(
            _read_text(input_dir / "cgroup.cpu.cfs_quota_us"),
            _read_text(input_dir / "cgroup.cpu.cfs_period_us"),
            host_cpu_count,
        )
    affinity_cpu = _parse_cpu_list(metadata.get("cpu_allowed_list"))
    if affinity_cpu is not None:
        effective_cpu = (
            min(effective_cpu, affinity_cpu)
            if effective_cpu is not None
            else affinity_cpu
        )
    nested_memory_text = _read_text(input_dir / "cgroup.memory.limits.tsv")
    if nested_memory_text is not None:
        effective_memory = _parse_nested_memory_limits(nested_memory_text, host_memory)
    else:
        memory_max_text = _read_text(input_dir / "cgroup.memory.max")
        if memory_max_text is None:
            memory_max_text = _read_text(input_dir / "cgroup.memory.limit_in_bytes")
        effective_memory = _parse_memory_limit(memory_max_text, host_memory)
    limits_text = _read_text(input_dir / "limits.txt")
    fd_soft, fd_hard = _parse_limits(limits_text)
    process_soft, process_hard = _parse_limit_pair(limits_text, "Max processes")
    jvm = _parse_jvm_flags(_read_text(input_dir / "jvm_flags.txt"))
    jcmd_heap_used = _parse_jcmd_heap_used(_read_text(input_dir / "jcmd.heap_info.txt"))
    (
        constrained_pids_current,
        constrained_pids_limit,
        constrained_pids_ratio,
    ) = _max_paired_ratio(
        rows,
        "cgroup_pids_constrained_current",
        "cgroup_pids_constrained_limit",
    )
    local_pids_events_delta = _delta(rows, "cgroup_pids_local_events_max")
    hierarchical_pids_events_delta = _delta(
        rows, "cgroup_pids_hierarchical_events_max"
    )
    # Older collectors aggregated ancestor counters. Preserve their data only
    # as unattributed hierarchical evidence; it must never confirm a local
    # Tomcat-cgroup failure.
    if hierarchical_pids_events_delta is None:
        if any("cgroup_pids_events_total" in row for row in rows):
            hierarchical_pids_events_delta = _delta(rows, "cgroup_pids_events_total")
        elif any("cgroup_pids_events_max" in row for row in rows):
            hierarchical_pids_events_delta = _delta(rows, "cgroup_pids_events_max")

    duration = _as_float(metadata.get("sample_duration_seconds"))
    epochs = _float_values(rows, "epoch")
    if duration is None and len(epochs) >= 2:
        duration = max(0.0, epochs[-1] - epochs[0])
    thread_busy_samples, thread_max_samples = _paired_thread_samples(rows)

    snapshot = Snapshot(
        metadata=metadata,
        capabilities_missing=missing,
        sample_duration_seconds=duration,
        fd_peak=max(_values(rows, "fd_count"), default=None),
        fd_soft_limit=fd_soft,
        fd_hard_limit=fd_hard,
        accept_count=_as_int(metadata.get("accept_count")),
        somaxconn=_as_int(sysctl.get("net.core.somaxconn")),
        tcp_max_syn_backlog=_as_int(sysctl.get("net.ipv4.tcp_max_syn_backlog")),
        connector_max_connections=_as_int(metadata.get("max_connections")),
        connector_max_threads=_as_int(metadata.get("max_threads")),
        process_thread_peak=max(_values(rows, "process_threads"), default=None),
        process_limit_soft=process_soft,
        process_limit_hard=process_hard,
        cgroup_pids_peak=max(_values(rows, "cgroup_pids_current"), default=None),
        cgroup_pids_limit=_parse_nested_count_limit(
            _read_text(input_dir / "cgroup.pids.limits.tsv")
        ),
        cgroup_pids_constrained_current=constrained_pids_current,
        cgroup_pids_constrained_limit=constrained_pids_limit,
        cgroup_pids_utilization_peak=constrained_pids_ratio,
        cgroup_pids_events_delta=local_pids_events_delta,
        cgroup_pids_hierarchical_events_delta=hierarchical_pids_events_delta,
        active_connections_peak=max(_values(rows, "active_connections"), default=None),
        thread_busy_samples=thread_busy_samples,
        thread_max_samples=thread_max_samples,
        runtime_connector_names=_string_values(rows, "connector_name"),
        request_count_delta=_delta(rows, "request_count"),
        error_count_delta=_delta(rows, "error_count"),
        processing_time_ms_delta=_delta(rows, "processing_time_ms"),
        listen_overflows_delta=_delta(rows, "listen_overflows"),
        listen_drops_delta=_delta(rows, "listen_drops"),
        effective_memory_bytes=effective_memory,
        rss_peak_bytes=(max(_values(rows, "rss_kb"), default=0) * 1024 or None),
        heap_used_peak_bytes=max(_values(rows, "heap_used_bytes"), default=jcmd_heap_used),
        memory_available_min_bytes=(min(_values(rows, "mem_available_kb"), default=0) * 1024 or None),
        process_swap_peak_bytes=(
            max(_values(rows, "swap_kb")) * 1024
            if _values(rows, "swap_kb")
            else None
        ),
        major_fault_delta=_delta(rows, "majflt"),
        cgroup_oom_delta=_delta(rows, "cgroup_oom"),
        cgroup_oom_kill_delta=_delta(rows, "cgroup_oom_kill"),
        cgroup_memory_limit_fail_delta=_delta(rows, "cgroup_memory_limit_fail"),
        memory_psi_some_delta_us=_delta(rows, "memory_psi_some_total"),
        memory_psi_full_delta_us=_delta(rows, "memory_psi_full_total"),
        effective_cpu_cores=effective_cpu,
        process_cpu_percent_samples=_process_cpu_samples(rows, host_cpu_count),
        cgroup_throttled_usec_delta=_delta(rows, "cgroup_throttled_usec"),
        cpu_psi_some_delta_us=_delta(rows, "cpu_psi_some_total"),
        process_read_bytes_delta=_delta(rows, "read_bytes"),
        process_write_bytes_delta=_delta(rows, "write_bytes"),
        io_psi_some_delta_us=_delta(rows, "io_psi_some_total"),
        io_psi_full_delta_us=_delta(rows, "io_psi_full_total"),
        conntrack_peak=max(_values(rows, "conntrack_count"), default=None),
        conntrack_max=_as_int(sysctl.get("net.netfilter.nf_conntrack_max")),
        tcp_out_segs_delta=_delta(rows, "tcp_out_segs"),
        tcp_retrans_segs_delta=_delta(rows, "tcp_retrans_segs"),
        young_gc_delta=_delta(rows, "ygc"),
        full_gc_delta=_delta(rows, "fgc"),
        gc_time_ms_delta=_delta(rows, "gct_ms"),
        **jvm,
    )

    server_xml = input_dir / "server.xml"
    if not server_xml.is_file() and catalina_base is not None:
        server_xml = Path(catalina_base) / "conf" / "server.xml"
    if server_xml.is_file():
        try:
            tomcat_version = metadata.get("tomcat_version")
            if not tomcat_version and metadata.get("catalina_home"):
                tomcat_version = detect_tomcat_version(
                    Path(metadata["catalina_home"])
                )
            if tomcat_version:
                metadata["tomcat_version"] = tomcat_version
            snapshot.tomcat = parse_server_xml(
                server_xml,
                tomcat_version=tomcat_version,
                properties=_read_tsv_map(input_dir / "jvm_properties.tsv"),
            )
            connectors = snapshot.tomcat.connectors
            if connectors:
                snapshot.connector_max_threads = max(
                    (item.effective_max_threads for item in connectors if item.effective_max_threads is not None),
                    default=snapshot.connector_max_threads,
                )
                snapshot.connector_max_connections = max(
                    (item.max_connections for item in connectors if item.max_connections is not None),
                    default=snapshot.connector_max_connections,
                )
                snapshot.accept_count = max(
                    (item.accept_count for item in connectors if item.accept_count is not None),
                    default=snapshot.accept_count,
                )
        except Exception as exc:  # malformed/unreadable configuration is a capability gap
            snapshot.capabilities_missing.append(
                f"server.xml could not be parsed: {type(exc).__name__}"
            )
    return snapshot
