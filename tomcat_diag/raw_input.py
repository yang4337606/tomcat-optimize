"""Normalize a validated tomcat-facts-v1 raw bundle."""

from __future__ import annotations

import csv
import os
import shlex
from pathlib import Path, PurePosixPath
from typing import Dict, Iterable, List, Optional, Tuple

from .bundle import read_manifest
from .input import (
    _as_float,
    _as_int,
    _delta,
    _float_values,
    _max_paired_ratio,
    _parse_cpu_list,
    _parse_jcmd_heap_used,
    _parse_limit_pair,
    _parse_limits,
    _parse_jvm_flags,
    _paired_thread_samples,
    _process_cpu_samples,
    _string_values,
    _values,
)
from .model import Snapshot
from .parsers import (
    detect_tomcat_version_from_jar,
    filter_referenced_system_properties,
    parse_server_xml,
)
from .status import parse_status_xml


MAX_TEXT_FACT_BYTES = 64 * 1024 * 1024


def _read_bytes(path: Path, maximum: int = MAX_TEXT_FACT_BYTES) -> Optional[bytes]:
    try:
        info = path.stat()
        if not path.is_file() or path.is_symlink() or info.st_size > maximum:
            return None
        return path.read_bytes()
    except (FileNotFoundError, PermissionError, OSError):
        return None


def _read_text(path: Path, maximum: int = MAX_TEXT_FACT_BYTES) -> Optional[str]:
    payload = _read_bytes(path, maximum)
    if payload is None:
        return None
    return payload.decode("utf-8", errors="replace")


def _one_line(path: Path) -> Optional[str]:
    text = _read_text(path)
    if text is None:
        return None
    value = text.strip()
    return value or None


def _parse_os_release(text: Optional[str]) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for line in (text or "").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw = line.split("=", 1)
        if not key or not all(character.isupper() or character.isdigit() or character == "_" for character in key):
            continue
        try:
            parsed = shlex.split(raw, posix=True)
        except ValueError:
            continue
        if len(parsed) == 1:
            values[key] = parsed[0]
        elif raw == "":
            values[key] = ""
    return values


def parse_named_kib(text: Optional[str], name: str) -> Optional[int]:
    prefix = f"{name}:"
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == prefix:
            return _as_int(fields[1])
    return None


def _parse_named_value(text: Optional[str], name: str) -> Optional[str]:
    prefix = f"{name}:"
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == prefix:
            return fields[1]
    return None


def _cmdline_arguments(path: Path) -> List[str]:
    payload = _read_bytes(path)
    if not payload:
        return []
    return [
        item.decode("utf-8", errors="replace")
        for item in payload.split(b"\0")
        if item
    ]


def count_nonempty_lines(text: Optional[str]) -> Optional[int]:
    if text is None:
        return None
    return sum(1 for line in text.splitlines() if line.strip())


def parse_proc_pid_stat(text: Optional[str]) -> Dict[str, int]:
    """Parse proc stat fields after the final command-name parenthesis."""

    if not text:
        return {}
    line = text.splitlines()[0]
    closing = line.rfind(") ")
    if closing < 0:
        return {}
    fields = line[closing + 2 :].split()
    # fields[0] is Linux field 3 (state).
    try:
        return {
            "major_faults": int(fields[9]),
            "process_ticks": int(fields[11]) + int(fields[12]),
            "threads": int(fields[17]),
            "start_time_ticks": int(fields[19]),
        }
    except (IndexError, ValueError):
        return {}


def parse_proc_io(text: Optional[str]) -> Dict[str, int]:
    values: Dict[str, int] = {}
    wanted = {"read_bytes", "write_bytes"}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        key, raw = line.split(":", 1)
        value = _as_int(raw)
        if key in wanted and value is not None and value >= 0:
            values[key] = value
    return values


def parse_system_ticks(text: Optional[str]) -> Optional[int]:
    for line in (text or "").splitlines():
        fields = line.split()
        if fields and fields[0] == "cpu":
            try:
                values = [int(field) for field in fields[1:]]
            except ValueError:
                return None
            return sum(values) if values else None
    return None


def parse_psi(text: Optional[str]) -> Dict[str, int]:
    values: Dict[str, int] = {}
    for line in (text or "").splitlines():
        fields = line.split()
        if not fields or fields[0] not in {"some", "full"}:
            continue
        for field in fields[1:]:
            if not field.startswith("total="):
                continue
            value = _as_int(field.split("=", 1)[1])
            if value is not None and value >= 0:
                values[fields[0]] = value
            break
    return values


def parse_protocol_table(text: Optional[str], section: str) -> Dict[str, int]:
    prefix = f"{section}:"
    header: Optional[List[str]] = None
    for line in (text or "").splitlines():
        fields = line.split()
        if not fields or fields[0] != prefix:
            continue
        if header is None:
            header = fields[1:]
            continue
        raw_values = fields[1:]
        if len(raw_values) != len(header):
            return {}
        try:
            return dict(zip(header, (int(value) for value in raw_values)))
        except ValueError:
            return {}
    return {}


def parse_jstat_gcutil(text: Optional[str]) -> Dict[str, object]:
    lines = [line.split() for line in (text or "").splitlines() if line.strip()]
    if len(lines) < 2:
        return {}
    header = lines[0]
    values = lines[-1]
    if len(header) != len(values):
        return {}
    columns = dict(zip(header, values))
    if not {"YGC", "FGC", "GCT"}.issubset(columns):
        return {}
    try:
        young = int(columns["YGC"])
        full = int(columns["FGC"])
        elapsed = float(columns["GCT"])
    except ValueError:
        return {}
    if young < 0 or full < 0 or elapsed < 0:
        return {}
    return {
        "young_gc": young,
        "full_gc": full,
        "gc_time_ms": elapsed * 1000,
    }


def _key_value_lines(text: Optional[str]) -> Dict[str, int]:
    values: Dict[str, int] = {}
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        value = _as_int(fields[1])
        if value is not None and value >= 0:
            values[fields[0]] = value
    return values


def _layout_rows(root: Path) -> List[Dict[str, str]]:
    text = _read_text(root / "static/cgroup/layout.tsv")
    if not text:
        return []
    rows: List[Dict[str, str]] = []
    for row in csv.DictReader(text.splitlines(), delimiter="\t"):
        version = (row.get("version") or "").strip()
        controller = (row.get("controller") or "").strip()
        level = (row.get("level") or "").strip()
        relative = (row.get("path") or "").strip()
        parts = PurePosixPath(relative).parts
        level_number = _as_int(level)
        expected_prefix = (
            ("v2",)
            if version == "v2" and controller == "unified"
            else ("v1", controller)
            if version == "v1" and controller in {"cpu", "memory", "pids", "blkio"}
            else ()
        )
        if (
            not expected_prefix
            or level_number is None
            or level_number < 0
            or not relative
            or "\\" in relative
            or PurePosixPath(relative).is_absolute()
            or any(part in {"", ".", ".."} for part in parts)
            or parts[: len(expected_prefix)] != expected_prefix
        ):
            continue
        cgroup_root = (root / "static/cgroup").resolve()
        candidate = cgroup_root.joinpath(*parts).resolve(strict=False)
        try:
            if os.path.commonpath((str(cgroup_root), str(candidate))) != str(cgroup_root):
                continue
        except ValueError:
            continue
        rows.append(
            {
                "version": version,
                "controller": controller,
                "level": level,
                "path": relative,
            }
        )
    return sorted(rows, key=lambda row: (row["controller"], int(row["level"])))


def _controller_rows(
    layout: Iterable[Dict[str, str]], controller: str
) -> List[Dict[str, str]]:
    return [
        row
        for row in layout
        if row["controller"] in {controller, "unified"}
    ]


def _static_cgroup_limits(
    root: Path,
    layout: List[Dict[str, str]],
    host_cpu: Optional[float],
    host_memory: Optional[int],
) -> Tuple[Optional[float], Optional[int], Optional[int]]:
    cpu_candidates: List[float] = []
    memory_candidates: List[int] = []
    pids_candidates: List[int] = []
    if host_cpu is not None:
        cpu_candidates.append(host_cpu)
    if host_memory is not None:
        memory_candidates.append(host_memory)

    for row in _controller_rows(layout, "cpu"):
        base = root / "static/cgroup" / row["path"]
        if row["version"] == "v2":
            fields = (_read_text(base / "cpu.max") or "").split()
            if len(fields) >= 2 and fields[0] != "max":
                quota = _as_float(fields[0])
                period = _as_float(fields[1])
                if quota is not None and quota >= 0 and period and period > 0:
                    cpu_candidates.append(quota / period)
        else:
            quota = _as_float(_one_line(base / "cpu.cfs_quota_us"))
            period = _as_float(_one_line(base / "cpu.cfs_period_us"))
            if quota is not None and quota >= 0 and period and period > 0:
                cpu_candidates.append(quota / period)

    for row in _controller_rows(layout, "memory"):
        base = root / "static/cgroup" / row["path"]
        filename = "memory.max" if row["version"] == "v2" else "memory.limit_in_bytes"
        value = _as_int(_one_line(base / filename))
        if value is not None and value >= 0:
            memory_candidates.append(value)

    for row in _controller_rows(layout, "pids"):
        value = _as_int(
            _one_line(root / "static/cgroup" / row["path"] / "pids.max")
        )
        if value is not None and value >= 0:
            pids_candidates.append(value)

    return (
        min(cpu_candidates) if cpu_candidates else None,
        min(memory_candidates) if memory_candidates else None,
        min(pids_candidates) if pids_candidates else None,
    )


def _delta_float(rows: List[Dict[str, str]], key: str) -> Optional[float]:
    if len(rows) < 2:
        return None
    first = _as_float(rows[0].get(key))
    last = _as_float(rows[-1].get(key))
    if first is None or last is None or first < 0 or last < first:
        return None
    return last - first


def _sample_pressure(
    sample: Path,
    resource: str,
    layout: List[Dict[str, str]],
) -> Dict[str, int]:
    preferred_controller = "cpu" if resource == "cpu" else resource
    rows = _controller_rows(layout, preferred_controller)
    for row in rows:
        if int(row["level"]) != 0:
            continue
        parsed = parse_psi(
            _read_text(sample / "cgroup" / row["path"] / f"{resource}.pressure")
        )
        if parsed:
            return parsed
    return parse_psi(_read_text(sample / "pressure" / resource))


def _sample_cgroup_values(
    root: Path,
    sample: Path,
    layout: List[Dict[str, str]],
) -> Dict[str, str]:
    values: Dict[str, str] = {}

    cpu_rows = _controller_rows(layout, "cpu")
    if cpu_rows:
        leaf = next((row for row in cpu_rows if int(row["level"]) == 0), cpu_rows[0])
        base = sample / "cgroup" / leaf["path"]
        stats = _key_value_lines(_read_text(base / "cpu.stat"))
        if leaf["version"] == "v2":
            throttled = stats.get("throttled_usec")
        else:
            raw_ns = stats.get("throttled_time")
            throttled = raw_ns // 1000 if raw_ns is not None else None
        if throttled is not None:
            values["cgroup_throttled_usec"] = str(throttled)

    memory_rows = _controller_rows(layout, "memory")
    if memory_rows:
        leaf = next(
            (row for row in memory_rows if int(row["level"]) == 0),
            memory_rows[0],
        )
        memory_base = sample / "cgroup" / leaf["path"]
        if leaf["version"] == "v2":
            events = _key_value_lines(_read_text(memory_base / "memory.events"))
            for source, target in (
                ("oom", "cgroup_oom"),
                ("oom_kill", "cgroup_oom_kill"),
            ):
                if source in events:
                    values[target] = str(events[source])
        else:
            fail_count = _as_int(_one_line(memory_base / "memory.failcnt"))
            if fail_count is not None and fail_count >= 0:
                values["cgroup_memory_limit_fail"] = str(fail_count)
            oom_control = _key_value_lines(
                _read_text(memory_base / "memory.oom_control")
            )
            if "oom_kill" in oom_control:
                values["cgroup_oom_kill"] = str(oom_control["oom_kill"])

    pids_rows = _controller_rows(layout, "pids")
    best_pair: Optional[Tuple[int, int, float]] = None
    leaf_row: Optional[Dict[str, str]] = None
    for row in pids_rows:
        if int(row["level"]) == 0 and leaf_row is None:
            leaf_row = row
        sample_base = sample / "cgroup" / row["path"]
        static_base = root / "static/cgroup" / row["path"]
        current = _as_int(_one_line(sample_base / "pids.current"))
        limit = _as_int(_one_line(sample_base / "pids.max"))
        if limit is None:
            limit = _as_int(_one_line(static_base / "pids.max"))
        if current is not None and limit is not None and limit > 0:
            ratio = current / limit
            if best_pair is None or ratio > best_pair[2]:
                best_pair = (current, limit, ratio)
        if row is leaf_row and current is not None:
            values["cgroup_pids_current"] = str(current)
    if best_pair is not None:
        values["cgroup_pids_constrained_current"] = str(best_pair[0])
        values["cgroup_pids_constrained_limit"] = str(best_pair[1])
    if leaf_row is not None:
        leaf_base = sample / "cgroup" / leaf_row["path"]
        if leaf_row["version"] == "v2":
            local = _key_value_lines(_read_text(leaf_base / "pids.events.local")).get("max")
            hierarchical = _key_value_lines(_read_text(leaf_base / "pids.events")).get("max")
            if hierarchical is not None:
                values["cgroup_pids_hierarchical_events_max"] = str(hierarchical)
        else:
            local = _key_value_lines(_read_text(leaf_base / "pids.events")).get("max")
        if local is not None:
            values["cgroup_pids_local_events_max"] = str(local)
    return values


def _sample_row(root: Path, sample: Path, layout: List[Dict[str, str]]) -> Dict[str, str]:
    row: Dict[str, str] = {}

    def put(name: str, value: object) -> None:
        if value is not None:
            row[name] = str(value)

    put("epoch", _as_float(_one_line(sample / "epoch.txt")))
    status = _read_text(sample / "target/status")
    put("rss_kb", parse_named_kib(status, "VmRSS"))
    put("swap_kb", parse_named_kib(status, "VmSwap"))
    put("process_threads", _as_int(_parse_named_value(status, "Threads")))
    proc_stat = parse_proc_pid_stat(_read_text(sample / "target/stat"))
    put("majflt", proc_stat.get("major_faults"))
    put("proc_ticks", proc_stat.get("process_ticks"))
    put("system_ticks", parse_system_ticks(_read_text(sample / "host/proc-stat")))
    io_values = parse_proc_io(_read_text(sample / "target/io"))
    put("read_bytes", io_values.get("read_bytes"))
    put("write_bytes", io_values.get("write_bytes"))
    put("fd_count", count_nonempty_lines(_read_text(sample / "target/fd-names.txt")))
    put(
        "mem_available_kb",
        parse_named_kib(_read_text(sample / "host/proc-meminfo"), "MemAvailable"),
    )
    put("conntrack_count", _as_int(_one_line(sample / "net/conntrack-count")))
    tcp = parse_protocol_table(_read_text(sample / "net/snmp"), "Tcp")
    put("tcp_out_segs", tcp.get("OutSegs"))
    put("tcp_retrans_segs", tcp.get("RetransSegs"))
    tcp_ext = parse_protocol_table(_read_text(sample / "net/netstat"), "TcpExt")
    put("listen_overflows", tcp_ext.get("ListenOverflows"))
    put("listen_drops", tcp_ext.get("ListenDrops"))
    put(
        "active_connections",
        count_nonempty_lines(_read_text(sample / "net/ss-target.txt")),
    )
    for resource, keys in (
        ("cpu", (("some", "cpu_psi_some_total"),)),
        (
            "memory",
            (
                ("some", "memory_psi_some_total"),
                ("full", "memory_psi_full_total"),
            ),
        ),
        (
            "io",
            (
                ("some", "io_psi_some_total"),
                ("full", "io_psi_full_total"),
            ),
        ),
    ):
        pressure = _sample_pressure(sample, resource, layout)
        for source, target in keys:
            put(target, pressure.get(source))
    row.update(_sample_cgroup_values(root, sample, layout))

    jstat = parse_jstat_gcutil(_read_text(sample / "jvm/jstat-gcutil.txt"))
    put("ygc", jstat.get("young_gc"))
    put("fgc", jstat.get("full_gc"))
    put("gct_ms", jstat.get("gc_time_ms"))
    status_payload = _read_bytes(sample / "tomcat/manager-status.xml", 2 * 1024 * 1024)
    if status_payload is not None:
        try:
            manager = parse_status_xml(status_payload)
        except Exception:
            manager = None
        if manager is not None:
            put("connector_name", manager.connector_name)
            put("thread_busy", manager.thread_busy)
            put("thread_max", manager.thread_max)
            put("request_count", manager.request_count)
            put("error_count", manager.error_count)
            put("processing_time_ms", manager.processing_time_ms)
            put("heap_used_bytes", manager.heap_used_bytes)
    return row


def _sample_directories(root: Path) -> List[Path]:
    samples = root / "samples"
    try:
        children = list(samples.iterdir())
    except (FileNotFoundError, PermissionError, OSError):
        return []
    return sorted(
        child
        for child in children
        if child.name.isdigit()
        and len(child.name) == 6
        and child.is_dir()
        and not child.is_symlink()
    )


def _safe_properties(server_xml: Path, payload: Optional[str]) -> Dict[str, str]:
    if not payload:
        return {}
    try:
        return filter_referenced_system_properties(server_xml, payload)
    except Exception:
        return {}


def _tomcat_config(snapshot: Snapshot, root: Path) -> None:
    server_xml = root / "static/tomcat/server.xml"
    if not server_xml.is_file() or server_xml.is_symlink():
        snapshot.capabilities_missing.append("server.xml is unavailable in the bundle")
        return
    version = detect_tomcat_version_from_jar(root / "static/tomcat/catalina.jar")
    if version:
        snapshot.metadata["tomcat_version"] = version
    properties = _safe_properties(
        server_xml,
        _read_text(root / "static/jvm/jcmd-system-properties.txt"),
    )
    try:
        snapshot.tomcat = parse_server_xml(
            server_xml,
            tomcat_version=version,
            properties=properties,
        )
    except Exception as exc:
        snapshot.capabilities_missing.append(
            f"server.xml could not be parsed: {type(exc).__name__}"
        )
        return
    connectors = snapshot.tomcat.connectors
    if not connectors:
        return
    snapshot.connector_max_threads = max(
        (
            connector.effective_max_threads
            for connector in connectors
            if connector.effective_max_threads is not None
        ),
        default=None,
    )
    snapshot.connector_max_connections = max(
        (
            connector.max_connections
            for connector in connectors
            if connector.max_connections is not None
        ),
        default=None,
    )
    snapshot.accept_count = max(
        (
            connector.accept_count
            for connector in connectors
            if connector.accept_count is not None
        ),
        default=None,
    )


def load_raw_snapshot(root: Path) -> Snapshot:
    """Load a validated raw collector directory without guessing missing facts."""

    root = Path(root)
    manifest = read_manifest(root)
    os_release = _parse_os_release(_read_text(root / "static/host/os-release"))
    metadata: Dict[str, str] = {
        key: value
        for key, value in manifest.items()
        if key
        in {
            "pid",
            "catalina_home",
            "catalina_base",
            "collection_mode",
            "sample_started_at",
            "sample_ended_at",
            "successful_samples",
            "failed_samples",
            "incomplete",
        }
    }
    pretty_name = os_release.get("PRETTY_NAME") or os_release.get("NAME")
    if pretty_name:
        metadata["os_pretty_name"] = pretty_name
    for key, path in (
        ("kernel_release", root / "static/host/uname-release.txt"),
        ("architecture", root / "static/host/uname-machine.txt"),
    ):
        value = _one_line(path)
        if value:
            metadata[key] = value

    missing_text = _read_text(root / "capabilities_missing.txt") or ""
    missing = [line.strip() for line in missing_text.splitlines() if line.strip()]
    host_meminfo = _read_text(root / "static/host/proc-meminfo")
    host_memory_kib = parse_named_kib(host_meminfo, "MemTotal")
    host_memory = host_memory_kib * 1024 if host_memory_kib is not None else None
    host_cpu = _as_float(_one_line(root / "static/host/nprocessors-onln.txt"))
    target_status = _read_text(root / "static/target/status")
    affinity = _parse_cpu_list(_parse_named_value(target_status, "Cpus_allowed_list"))
    layout = _layout_rows(root)
    effective_cpu, effective_memory, cgroup_pids_limit = _static_cgroup_limits(
        root, layout, host_cpu, host_memory
    )
    if affinity is not None:
        effective_cpu = (
            min(effective_cpu, affinity)
            if effective_cpu is not None
            else affinity
        )

    limits = _read_text(root / "static/target/limits")
    fd_soft, fd_hard = _parse_limits(limits)
    process_soft, process_hard = _parse_limit_pair(limits, "Max processes")
    command_flags = "\n".join(_cmdline_arguments(root / "static/target/cmdline.bin"))
    jcmd_flags = _read_text(root / "static/jvm/jcmd-vm-flags.txt") or ""
    jvm = _parse_jvm_flags(command_flags + "\n" + jcmd_flags)
    jcmd_heap = _parse_jcmd_heap_used(
        _read_text(root / "static/jvm/jcmd-gc-heap-info.txt")
    )

    samples = _sample_directories(root)
    rows = [_sample_row(root, sample, layout) for sample in samples]
    epochs = _float_values(rows, "epoch")
    thread_busy_samples, thread_max_samples = _paired_thread_samples(rows)
    (
        constrained_pids_current,
        constrained_pids_limit,
        constrained_pids_ratio,
    ) = _max_paired_ratio(
        rows,
        "cgroup_pids_constrained_current",
        "cgroup_pids_constrained_limit",
    )

    duration: Optional[float]
    if len(epochs) >= 2:
        duration = max(0.0, epochs[-1] - epochs[0])
    else:
        duration = _as_float(manifest.get("sample_requested_seconds"))

    snapshot = Snapshot(
        metadata=metadata,
        capabilities_missing=missing,
        sample_duration_seconds=duration,
        fd_peak=max(_values(rows, "fd_count"), default=None),
        fd_soft_limit=fd_soft,
        fd_hard_limit=fd_hard,
        somaxconn=_as_int(_one_line(root / "static/sysctl/net.core.somaxconn")),
        tcp_max_syn_backlog=_as_int(
            _one_line(root / "static/sysctl/net.ipv4.tcp_max_syn_backlog")
        ),
        process_thread_peak=max(_values(rows, "process_threads"), default=None),
        process_limit_soft=process_soft,
        process_limit_hard=process_hard,
        cgroup_pids_peak=max(_values(rows, "cgroup_pids_current"), default=None),
        cgroup_pids_limit=cgroup_pids_limit,
        cgroup_pids_constrained_current=constrained_pids_current,
        cgroup_pids_constrained_limit=constrained_pids_limit,
        cgroup_pids_utilization_peak=constrained_pids_ratio,
        cgroup_pids_events_delta=_delta(rows, "cgroup_pids_local_events_max"),
        cgroup_pids_hierarchical_events_delta=_delta(
            rows, "cgroup_pids_hierarchical_events_max"
        ),
        active_connections_peak=max(
            _values(rows, "active_connections"), default=None
        ),
        thread_busy_samples=thread_busy_samples,
        thread_max_samples=thread_max_samples,
        runtime_connector_names=_string_values(rows, "connector_name"),
        request_count_delta=_delta(rows, "request_count"),
        error_count_delta=_delta(rows, "error_count"),
        processing_time_ms_delta=_delta(rows, "processing_time_ms"),
        listen_overflows_delta=_delta(rows, "listen_overflows"),
        listen_drops_delta=_delta(rows, "listen_drops"),
        effective_memory_bytes=effective_memory,
        rss_peak_bytes=max(_values(rows, "rss_kb"), default=0) * 1024 or None,
        heap_used_peak_bytes=max(
            _values(rows, "heap_used_bytes"), default=jcmd_heap
        ),
        memory_available_min_bytes=(
            min(_values(rows, "mem_available_kb"), default=0) * 1024 or None
        ),
        process_swap_peak_bytes=(
            max(_values(rows, "swap_kb"), default=0) * 1024 or None
        ),
        major_fault_delta=_delta(rows, "majflt"),
        cgroup_oom_delta=_delta(rows, "cgroup_oom"),
        cgroup_oom_kill_delta=_delta(rows, "cgroup_oom_kill"),
        cgroup_memory_limit_fail_delta=_delta(rows, "cgroup_memory_limit_fail"),
        memory_psi_some_delta_us=_delta(rows, "memory_psi_some_total"),
        memory_psi_full_delta_us=_delta(rows, "memory_psi_full_total"),
        effective_cpu_cores=effective_cpu,
        process_cpu_percent_samples=_process_cpu_samples(rows, host_cpu),
        cgroup_throttled_usec_delta=_delta(rows, "cgroup_throttled_usec"),
        cpu_psi_some_delta_us=_delta(rows, "cpu_psi_some_total"),
        process_read_bytes_delta=_delta(rows, "read_bytes"),
        process_write_bytes_delta=_delta(rows, "write_bytes"),
        io_psi_some_delta_us=_delta(rows, "io_psi_some_total"),
        io_psi_full_delta_us=_delta(rows, "io_psi_full_total"),
        conntrack_peak=max(_values(rows, "conntrack_count"), default=None),
        conntrack_max=_as_int(
            _one_line(root / "static/sysctl/net.netfilter.nf_conntrack_max")
        ),
        tcp_out_segs_delta=_delta(rows, "tcp_out_segs"),
        tcp_retrans_segs_delta=_delta(rows, "tcp_retrans_segs"),
        young_gc_delta=_delta(rows, "ygc"),
        full_gc_delta=_delta(rows, "fgc"),
        gc_time_ms_delta=_delta_float(rows, "gct_ms"),
        **jvm,
    )
    _tomcat_config(snapshot, root)
    return snapshot
