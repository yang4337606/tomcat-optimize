"""Data structures shared by collectors, parsers, rules, and renderers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class Executor:
    """A Tomcat Executor definition."""

    name: str
    implementation: str = "org.apache.catalina.core.StandardThreadExecutor"
    max_threads: Optional[int] = None
    max_threads_source: str = "absent"
    min_spare_threads: Optional[int] = None
    min_spare_threads_source: str = "absent"
    uses_virtual_threads: Optional[bool] = False


@dataclass(frozen=True)
class Connector:
    """The performance-relevant portion of one Tomcat Connector."""

    port: Optional[int]
    protocol: str
    protocol_family: str = "UNKNOWN"
    protocol_source: str = "absent"
    protocol_confidence: str = "LOW"
    executor: Optional[str] = None
    use_virtual_threads: Optional[bool] = False
    use_virtual_threads_source: str = "tomcat-default"
    max_threads: Optional[int] = None
    effective_max_threads: Optional[int] = None
    max_threads_source: str = "absent"
    min_spare_threads: Optional[int] = None
    min_spare_threads_source: str = "absent"
    max_connections: Optional[int] = None
    max_connections_source: str = "absent"
    accept_count: Optional[int] = None
    accept_count_source: str = "absent"
    connection_timeout_ms: Optional[int] = None
    connection_timeout_source: str = "absent"
    keep_alive_timeout_ms: Optional[int] = None
    keep_alive_timeout_source: str = "absent"
    max_keep_alive_requests: Optional[int] = None
    max_keep_alive_requests_source: str = "absent"


@dataclass(frozen=True)
class TomcatConfig:
    """Parsed Tomcat configuration plus non-fatal parse warnings."""

    connectors: List[Connector] = field(default_factory=list)
    executors: Dict[str, Executor] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    """One evidence-backed diagnostic conclusion."""

    id: str
    component: str
    status: str
    severity: str
    confidence: str
    title: str
    evidence: str
    impact: str
    recommendation: str
    validation: str


@dataclass
class Snapshot:
    """Normalized facts consumed by diagnostic rules.

    The structure deliberately keeps unavailable measurements as ``None``.
    Rules must report UNKNOWN rather than manufacture values from defaults.
    """

    metadata: Dict[str, Any] = field(default_factory=dict)
    capabilities_missing: List[str] = field(default_factory=list)
    tomcat: Optional[TomcatConfig] = None
    sample_duration_seconds: Optional[float] = None

    fd_peak: Optional[int] = None
    fd_soft_limit: Optional[int] = None
    fd_hard_limit: Optional[int] = None
    connector_max_connections: Optional[int] = None
    active_connections_peak: Optional[int] = None

    accept_count: Optional[int] = None
    somaxconn: Optional[int] = None
    tcp_max_syn_backlog: Optional[int] = None
    listen_overflows_delta: Optional[int] = None
    listen_drops_delta: Optional[int] = None

    connector_max_threads: Optional[int] = None
    process_thread_peak: Optional[int] = None
    process_limit_soft: Optional[int] = None
    process_limit_hard: Optional[int] = None
    cgroup_pids_peak: Optional[int] = None
    cgroup_pids_limit: Optional[int] = None
    cgroup_pids_constrained_current: Optional[int] = None
    cgroup_pids_constrained_limit: Optional[int] = None
    cgroup_pids_utilization_peak: Optional[float] = None
    # Local-origin failures are safe confirmation evidence. A hierarchical
    # counter can include descendant workloads and is therefore kept separate.
    cgroup_pids_events_delta: Optional[int] = None
    cgroup_pids_hierarchical_events_delta: Optional[int] = None
    thread_busy_samples: List[int] = field(default_factory=list)
    thread_max_samples: List[int] = field(default_factory=list)
    runtime_connector_names: List[str] = field(default_factory=list)
    request_count_delta: Optional[int] = None
    error_count_delta: Optional[int] = None
    processing_time_ms_delta: Optional[int] = None

    effective_memory_bytes: Optional[int] = None
    xms_bytes: Optional[int] = None
    xmx_bytes: Optional[int] = None
    max_direct_memory_bytes: Optional[int] = None
    thread_stack_bytes: Optional[int] = None
    rss_peak_bytes: Optional[int] = None
    heap_used_peak_bytes: Optional[int] = None
    memory_available_min_bytes: Optional[int] = None
    process_swap_peak_bytes: Optional[int] = None
    major_fault_delta: Optional[int] = None
    cgroup_oom_delta: Optional[int] = None
    cgroup_oom_kill_delta: Optional[int] = None
    cgroup_memory_limit_fail_delta: Optional[int] = None
    memory_psi_some_delta_us: Optional[int] = None
    memory_psi_full_delta_us: Optional[int] = None

    effective_cpu_cores: Optional[float] = None
    process_cpu_percent_samples: List[float] = field(default_factory=list)
    cgroup_throttled_usec_delta: Optional[int] = None
    cpu_psi_some_delta_us: Optional[int] = None

    process_read_bytes_delta: Optional[int] = None
    process_write_bytes_delta: Optional[int] = None
    io_psi_some_delta_us: Optional[int] = None
    io_psi_full_delta_us: Optional[int] = None

    conntrack_peak: Optional[int] = None
    conntrack_max: Optional[int] = None
    tcp_retrans_segs_delta: Optional[int] = None
    tcp_out_segs_delta: Optional[int] = None

    young_gc_delta: Optional[int] = None
    full_gc_delta: Optional[int] = None
    gc_time_ms_delta: Optional[float] = None
