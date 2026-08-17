"""Evidence-based diagnostic rules.

Every rule emits a result, including UNKNOWN when required evidence is absent.
This makes collection gaps visible instead of silently treating them as healthy.
"""

from __future__ import annotations

import math
import re
from statistics import mean
from typing import Iterable, List, Optional

from .model import Finding, Snapshot


def _finding(
    finding_id: str,
    component: str,
    status: str,
    severity: str,
    confidence: str,
    title: str,
    evidence: str,
    impact: str,
    recommendation: str,
    validation: str,
) -> Finding:
    return Finding(
        id=finding_id,
        component=component,
        status=status,
        severity=severity,
        confidence=confidence,
        title=title,
        evidence=evidence,
        impact=impact,
        recommendation=recommendation,
        validation=validation,
    )


def _unknown(
    finding_id: str,
    component: str,
    title: str,
    evidence: str,
    recommendation: str,
) -> Finding:
    return _finding(
        finding_id,
        component,
        "UNKNOWN",
        "INFO",
        "LOW",
        title,
        evidence,
        "数据不足，不能判断该项是否正在限制性能。",
        recommendation,
        "在代表性负载窗口重新采集缺失指标后再判断。",
    )


def _format_bytes(value: int) -> str:
    for suffix, factor in (("TiB", 1024**4), ("GiB", 1024**3), ("MiB", 1024**2)):
        if value >= factor:
            return f"{value / factor:.2f} {suffix}"
    return f"{value:,} bytes"


def _configured_thread_capacity(snapshot: Snapshot) -> Optional[int]:
    """Sum distinct Tomcat thread pools without double-counting Executors."""

    if not snapshot.tomcat or not snapshot.tomcat.connectors:
        return snapshot.connector_max_threads
    pools = {}
    for index, connector in enumerate(snapshot.tomcat.connectors):
        if connector.use_virtual_threads is True:
            continue
        if connector.effective_max_threads is None:
            continue
        key = (
            f"executor:{connector.executor}"
            if connector.executor
            else f"connector:{index}"
        )
        pools[key] = connector.effective_max_threads
    return sum(pools.values()) if pools else snapshot.connector_max_threads


def _fd_rule(snapshot: Snapshot) -> Finding:
    if snapshot.fd_peak is None or not snapshot.fd_soft_limit:
        return _unknown(
            "OS-FD-001",
            "OS",
            "文件描述符余量",
            "缺少目标进程的 FD 峰值或 soft limit。",
            "读取 /proc/<pid>/fd 和 /proc/<pid>/limits。",
        )
    ratio = snapshot.fd_peak / snapshot.fd_soft_limit
    evidence = (
        f"采样峰值 {snapshot.fd_peak:,} / soft limit "
        f"{snapshot.fd_soft_limit:,}（{ratio:.1%}）。"
    )
    suggested = math.ceil(snapshot.fd_peak * 1.3)
    recommendation = (
        "先确认打开的 socket/文件来源；若该窗口具有代表性，候选 soft limit "
        f"至少按实测峰值 × 1.30 计算为 {suggested:,}，并同时校验 hard limit、"
        "Connector 容量及其他文件开销。"
    )
    if ratio >= 0.9:
        return _finding(
            "OS-FD-001", "OS", "CONFIRMED", "HIGH", "HIGH",
            "文件描述符余量不足", evidence,
            "继续增长可能使新连接或文件打开失败。", recommendation,
            "代表性峰值低于新限制的 70%，且无 too many open files 错误。",
        )
    if ratio >= 0.8:
        return _finding(
            "OS-FD-001", "OS", "SUSPECTED", "MEDIUM", "MEDIUM",
            "文件描述符余量偏低", evidence,
            "流量峰值继续增长时可能触及进程限制。", recommendation,
            "延长采样覆盖业务峰值，并确认峰值稳定低于 80%。",
        )
    return _finding(
        "OS-FD-001", "OS", "OK", "INFO", "HIGH",
        "文件描述符仍有余量", evidence,
        "本次窗口未发现进程 FD 限制。", "当前没有仅凭该指标提高限制的依据。",
        "继续在业务峰值监测 FD 使用率。",
    )


def _connection_rule(snapshot: Snapshot) -> Finding:
    limit = snapshot.fd_soft_limit
    connectors = snapshot.tomcat.connectors if snapshot.tomcat else []
    configured = snapshot.connector_max_connections
    unresolved = []
    unlimited = []
    details = []
    if connectors:
        finite = []
        for item in connectors:
            port = item.port if item.port is not None else "unknown"
            source = item.max_connections_source
            if item.max_connections is None:
                unresolved.append(f"port={port} maxConnections 来源={source}")
                details.append(f"port={port}:未知[{source}]")
            elif item.max_connections < 0:
                unlimited.append(item)
                details.append(
                    f"port={port}:unlimited({item.max_connections})[{source}]"
                )
            else:
                finite.append(item.max_connections)
                details.append(f"port={port}:{item.max_connections:,}[{source}]")
        configured = sum(finite) if finite else None
    if not limit:
        return _unknown(
            "TC-CONN-001",
            "Tomcat connector",
            "连接容量与 FD 限制",
            "缺少目标进程 FD soft limit。",
            "读取目标进程的实际限制，并与每个 Connector 的容量求和比较。",
        )
    if unlimited:
        evidence = (
            "以下 Connector 使用 maxConnections=-1，禁用 Tomcat 连接计数："
            + "；".join(details)
            + f"；进程 FD soft limit={limit:,}。"
        )
        return _finding(
            "TC-CONN-001",
            "Tomcat connector",
            "SUSPECTED",
            "MEDIUM",
            "MEDIUM",
            "Connector 未设置自身连接上限",
            evidence,
            "连接容量最终仍受进程 FD、内存和下游资源限制，突发连接可能先触及这些约束。",
            "根据实测连接峰值、每连接内存、非 socket FD 和下游容量评估是否需要有限上限；不要套用固定值。",
            "代表性峰值下 FD、RSS、积压与拒绝连接均保持可解释余量。",
        )
    if configured is None:
        evidence = (
            "无法解析 Connector 有效连接容量：" + "；".join(unresolved) + "。"
            if unresolved
            else "缺少 Connector maxConnections 或目标进程 FD soft limit。"
        )
        return _unknown(
            "TC-CONN-001", "Tomcat connector", "连接容量与 FD 限制",
            evidence,
            "解析目标 Connector，并读取目标进程的实际限制。",
        )
    if unresolved and configured < limit:
        return _unknown(
            "TC-CONN-001",
            "Tomcat connector",
            "连接容量与 FD 限制",
            f"已知 Connector 理论容量合计={configured:,}，但仍有无法解析项："
            + "；".join(unresolved)
            + f"；进程 FD soft limit={limit:,}。",
            "解析剩余属性占位符或从运行态 JMX/Manager 获取有效值后再判断总容量。",
        )
    evidence = (
        f"Connector 理论总连接容量={configured:,}；进程 FD soft limit={limit:,}"
    )
    if details:
        evidence += "；逐 Connector=" + "，".join(details)
    if configured >= limit:
        return _finding(
            "TC-CONN-001", "Tomcat connector", "SUSPECTED", "MEDIUM", "MEDIUM",
            "配置的连接容量超过进程 FD 可用容量", evidence + "。",
            "达到配置连接数前，进程可能先耗尽文件描述符；此外 JVM 还需要日志、JAR 等非 socket FD。",
            "根据实测连接和非 socket FD 峰值核算一致的容量链，不要只放大其中一个参数。",
            "峰值连接、非 socket FD 和安全余量之和低于进程 soft limit。",
        )
    if snapshot.active_connections_peak is not None and snapshot.active_connections_peak >= configured * 0.9:
        return _finding(
            "TC-CONN-001", "Tomcat connector", "CONFIRMED", "HIGH", "HIGH",
            "连接数接近 Connector 上限",
            evidence + f"；采样连接峰值={snapshot.active_connections_peak:,}（{snapshot.active_connections_peak/configured:.1%}）。",
            "新连接可能排队或被拒绝。",
            "先验证后端处理能力和连接生命周期，再按实测峰值、FD 与内存预算计算候选容量。",
            "代表性峰值低于容量的 70%，且无连接拒绝或积压。",
        )
    return _finding(
        "TC-CONN-001", "Tomcat connector", "OK", "INFO", "MEDIUM",
        "连接容量与 FD 限制未见静态冲突", evidence + "。",
        "本次检查未发现该容量链的直接限制。", "无需仅凭配置值调整。",
        "在业务峰值继续观察活跃连接与 FD。",
    )


def _protocol_rule(snapshot: Snapshot) -> Finding:
    if not snapshot.tomcat or not snapshot.tomcat.connectors:
        return _unknown(
            "TC-PROTOCOL-001",
            "Tomcat connector",
            "Connector I/O 实现",
            "缺少可解析的 Connector 配置。",
            "确认 CATALINA_BASE/conf/server.xml 与目标实例一致。",
        )
    connectors = snapshot.tomcat.connectors
    runtime_by_port = {}
    for name in snapshot.runtime_connector_names:
        lowered = name.lower()
        family = None
        for candidate in ("nio2", "nio", "apr", "bio"):
            if f"-{candidate}-" in f"-{lowered}-":
                family = candidate.upper()
                break
        port_match = re.search(r"-(\d+)$", lowered)
        if family and port_match:
            runtime_by_port.setdefault(int(port_match.group(1)), set()).add(family)

    unresolved = []
    evidence_rows = []
    confidences = []
    for item in connectors:
        family = item.protocol_family
        confidence = item.protocol_confidence
        runtime = runtime_by_port.get(item.port, set())
        if family == "AUTO_NIO_APR" and len(runtime) == 1:
            family = next(iter(runtime))
            confidence = "MEDIUM"
            runtime_text = f"，运行态名称={family}"
        else:
            runtime_text = ""
        if family in {"UNKNOWN", "UNKNOWN_DEFAULT", "AUTO_NIO_APR", "CUSTOM"}:
            unresolved.append(item)
        confidences.append(confidence)
        evidence_rows.append(
            f"port={item.port if item.port is not None else 'unknown'} "
            f"protocol={family}（来源={item.protocol_source}{runtime_text}）"
        )
    evidence = "；".join(evidence_rows) + "。"
    recommendation = (
        "不要仅因 API 名称更新就在 NIO 与 NIO2 之间切换；如需比较，"
        "应在相同 Tomcat/JDK/配置和代表性业务负载下做 A/B 测试，"
        "同时比较吞吐、P95/P99、CPU、GC 与错误率。"
    )
    if unresolved:
        return _unknown(
            "TC-PROTOCOL-001",
            "Tomcat connector",
            "Connector I/O 实现尚未完全确定",
            evidence,
            recommendation
            + " 对 Tomcat 8/8.5/9 的 HTTP/1.1 自动选择，应以运行态 Connector 名称或 JMX 确认。",
        )
    return _finding(
        "TC-PROTOCOL-001",
        "Tomcat connector",
        "OK",
        "INFO",
        "HIGH" if all(value == "HIGH" for value in confidences) else "MEDIUM",
        "已识别 Connector I/O 实现",
        evidence,
        "连接器类型本身不能证明存在性能瓶颈。",
        recommendation,
        "只有 A/B 数据显示吞吐或尾延迟稳定改善且资源代价可接受时，才考虑切换实现。",
    )


def _backlog_rule(snapshot: Snapshot) -> Finding:
    overflows = snapshot.listen_overflows_delta or 0
    drops = snapshot.listen_drops_delta or 0
    if overflows > 0 or drops > 0:
        return _finding(
            "OS-BACKLOG-001", "OS networking", "CONFIRMED", "HIGH", "HIGH",
            "采样期间监听队列发生溢出",
            f"TcpExt ListenOverflows 增量={overflows:,}，ListenDrops 增量={drops:,}。",
            "连接突发时可能增加建立连接延迟或丢弃连接。",
            "先确认应用 accept 能力与线程阻塞，再联合核对 acceptCount、somaxconn 和 SYN backlog；不要单独无限放大队列。",
            "相同负载下溢出计数不再增长，连接建立延迟恢复正常。",
        )
    if snapshot.somaxconn is None:
        return _unknown(
            "OS-BACKLOG-001", "OS networking", "监听队列容量",
            "缺少 net.core.somaxconn。",
            "读取 Connector 配置和只读 sysctl，并在业务峰值采样监听计数器。",
        )
    connectors = snapshot.tomcat.connectors if snapshot.tomcat else []
    if connectors:
        unresolved = [
            item for item in connectors if item.accept_count is None
        ]
        offenders = [
            item
            for item in connectors
            if item.accept_count is not None
            and item.accept_count > snapshot.somaxconn
        ]
        connector_evidence = "；".join(
            f"port={item.port if item.port is not None else 'unknown'} "
            f"acceptCount={item.accept_count:,}[{item.accept_count_source}]"
            for item in connectors
            if item.accept_count is not None
        )
        if unresolved and not offenders:
            return _unknown(
                "OS-BACKLOG-001",
                "OS networking",
                "监听队列容量",
                f"net.core.somaxconn={snapshot.somaxconn:,}；部分 Connector acceptCount 无法解析。",
                "解析属性占位符，并在业务峰值采样监听溢出计数。",
            )
        evidence = (
            f"net.core.somaxconn={snapshot.somaxconn:,}；{connector_evidence}；"
            "本次未观测到监听溢出增长。"
        )
    else:
        if snapshot.accept_count is None:
            return _unknown(
                "OS-BACKLOG-001", "OS networking", "监听队列容量",
                "缺少 Tomcat acceptCount。",
                "读取 Connector 配置，并在业务峰值采样监听计数器。",
            )
        offenders = [snapshot] if snapshot.accept_count > snapshot.somaxconn else []
        evidence = (
            f"Tomcat acceptCount={snapshot.accept_count:,}；"
            f"net.core.somaxconn={snapshot.somaxconn:,}；本次未观测到监听溢出增长。"
        )
    if offenders:
        return _finding(
            "OS-BACKLOG-001", "OS networking", "SUSPECTED", "MEDIUM", "MEDIUM",
            "Tomcat 队列配置可能被内核上限截断", evidence,
            "实际 listen backlog 可能低于 Tomcat 配置期望。",
            "在确认有连接突发和队列压力后，使 acceptCount 与 somaxconn 协同；没有溢出证据时不要盲目提高。",
            "高峰期 ListenOverflows/ListenDrops 不增长，连接建立延迟符合目标。",
        )
    return _finding(
        "OS-BACKLOG-001", "OS networking", "OK", "INFO", "MEDIUM",
        "监听队列未见容量冲突", evidence,
        "本次窗口未发现监听队列限制。", "无需仅凭当前值修改内核队列。",
        "在更有代表性的峰值窗口复核内核计数器。",
    )


def _effective_config_rule(snapshot: Snapshot) -> Finding:
    if not snapshot.tomcat or not snapshot.tomcat.connectors:
        return _unknown(
            "TC-CONFIG-001",
            "Tomcat connector",
            "有效 Connector 配置",
            "缺少可解析的 Connector 配置。",
            "确认 CATALINA_BASE/conf/server.xml 属于目标实例。",
        )
    version = snapshot.metadata.get("tomcat_version", "unknown")
    rows = []
    incomplete = False
    for item in snapshot.tomcat.connectors:
        port = item.port if item.port is not None else "unknown"
        if item.use_virtual_threads is True:
            threads = "virtual/unbounded"
        else:
            threads = (
                f"{item.effective_max_threads:,}" if item.effective_max_threads is not None else "未知"
            )
        connections = (
            f"{item.max_connections:,}" if item.max_connections is not None else "未知"
        )
        backlog = f"{item.accept_count:,}" if item.accept_count is not None else "未知"
        connection_timeout = (
            f"{item.connection_timeout_ms}ms"
            if item.connection_timeout_ms is not None
            else "未知"
        )
        keepalive_timeout = (
            f"{item.keep_alive_timeout_ms}ms"
            if item.keep_alive_timeout_ms is not None
            else "未知"
        )
        rows.append(
            f"port={port} protocol={item.protocol_family}[{item.protocol_source}] "
            f"virtualThreads={str(item.use_virtual_threads).lower() if item.use_virtual_threads is not None else '未知'}"
            f"[{item.use_virtual_threads_source}] "
            f"maxThreads={threads}[{item.max_threads_source}] "
            f"minSpareThreads={item.min_spare_threads if item.min_spare_threads is not None else '未知'}"
            f"[{item.min_spare_threads_source}] "
            f"maxConnections={connections}[{item.max_connections_source}] "
            f"acceptCount={backlog}[{item.accept_count_source}] "
            f"connectionTimeout={connection_timeout}[{item.connection_timeout_source}] "
            f"keepAliveTimeout={keepalive_timeout}[{item.keep_alive_timeout_source}] "
            f"maxKeepAliveRequests={item.max_keep_alive_requests if item.max_keep_alive_requests is not None else '未知'}"
            f"[{item.max_keep_alive_requests_source}]"
        )
        thread_capacity_unknown = (
            item.use_virtual_threads is not True
            and item.effective_max_threads is None
        )
        incomplete = (
            incomplete
            or item.use_virtual_threads is None
            or thread_capacity_unknown
            or any(
                value is None
                for value in (
                    item.max_connections,
                    item.accept_count,
                    item.connection_timeout_ms,
                    item.keep_alive_timeout_ms,
                )
            )
        )
    evidence = f"Tomcat={version}；" + "；".join(rows) + "。"
    if snapshot.tomcat.warnings or incomplete:
        warning_text = "；".join(snapshot.tomcat.warnings)
        if warning_text:
            evidence += f" 解析提示：{warning_text}。"
        return _unknown(
            "TC-CONFIG-001",
            "Tomcat connector",
            "有效 Connector 配置未完全确定",
            evidence,
            "解析属性占位符、缺失 Executor 或运行时覆盖来源后，再使用这些值参与容量判断。",
        )
    return _finding(
        "TC-CONFIG-001",
        "Tomcat connector",
        "OK",
        "INFO",
        "HIGH",
        "已解析有效 Connector 配置及来源",
        evidence,
        "配置来源已明确，但值是否适合业务仍需运行态证据。",
        "保持现状；只有相应容量或延迟证据出现时才计算候选调整范围。",
        "在代表性负载窗口把各 Connector 指标与对应端口、线程池及 OS 限制关联验证。",
    )


def _has_three_consecutive_saturated(samples: Iterable[int], maximum: int) -> bool:
    run = 0
    for sample in samples:
        run = run + 1 if sample / maximum >= 0.9 else 0
        if run >= 3:
            return True
    return False


def _thread_rule(snapshot: Snapshot) -> Finding:
    maximum = snapshot.connector_max_threads
    samples = snapshot.thread_busy_samples
    sample_maxima = snapshot.thread_max_samples
    if not samples or (not sample_maxima and not maximum):
        return _unknown(
            "TC-THREAD-001", "Tomcat connector", "线程池饱和度",
            "缺少 Tomcat 运行态 currentThreadsBusy 样本；仅有 maxThreads 配置不能判断是否偏小。",
            "在已启用的 Manager Status/JMX 只读端点采样线程池，或接入现有监控。",
        )
    if sample_maxima:
        if len(sample_maxima) != len(samples) or any(item <= 0 for item in sample_maxima):
            return _unknown(
                "TC-THREAD-001", "Tomcat connector", "线程池饱和度",
                "运行态 busy 与 maxThreads 样本无法一一对应。",
                "重新采集同一 Connector 的成对线程指标。",
            )
        ratios = [busy / item_max for busy, item_max in zip(samples, sample_maxima)]
    else:
        ratios = [sample / maximum for sample in samples]  # type: ignore[operator]
    sorted_ratios = sorted(ratios)
    p95_index = max(0, math.ceil(len(sorted_ratios) * 0.95) - 1)
    p95 = sorted_ratios[p95_index]
    evidence = (
        f"busy/maxThreads 峰值={max(ratios):.1%}，P95={p95:.1%}，"
        f"平均={mean(ratios):.1%}，样本数={len(samples)}。"
    )
    if snapshot.request_count_delta is not None:
        evidence += f" 请求增量={snapshot.request_count_delta:,}"
        if snapshot.error_count_delta is not None:
            evidence += f"，错误增量={snapshot.error_count_delta:,}"
        if snapshot.processing_time_ms_delta is not None and snapshot.request_count_delta > 0:
            average_ms = snapshot.processing_time_ms_delta / snapshot.request_count_delta
            evidence += f"，平均处理时间={average_ms:.1f}ms"
        evidence += "。"
    consecutive_saturated = 0
    for ratio in ratios:
        consecutive_saturated = consecutive_saturated + 1 if ratio >= 0.9 else 0
        if consecutive_saturated >= 3:
            break
    if consecutive_saturated >= 3:
        return _finding(
            "TC-THREAD-001", "Tomcat connector", "CONFIRMED", "HIGH", "HIGH",
            "线程池持续接近饱和", evidence,
            "请求可能排队，延迟上升；若下游阻塞，简单加线程还会放大资源竞争。",
            "先定位慢下游和线程栈；确认 CPU、连接池和内存有余量后，再以实测并发峰值计算候选线程数。",
            "代表性窗口 busy/maxThreads P95 低于 70%，且请求队列与延迟改善。",
        )
    if max(ratios) >= 0.9 or p95 >= 0.85:
        return _finding(
            "TC-THREAD-001", "Tomcat connector", "SUSPECTED", "MEDIUM", "MEDIUM",
            "线程池出现短时高占用", evidence,
            "突发流量期间可能形成请求排队。",
            "延长采样并关联请求延迟和下游耗时，不使用 CPU 核数乘固定倍数。",
            "确认持续性，并观察队列、延迟和下游连接池。",
        )
    return _finding(
        "TC-THREAD-001", "Tomcat connector", "OK", "INFO", "HIGH",
        "线程池在采样期内有余量", evidence,
        "本次窗口未发现线程数限制。", "无需仅凭 maxThreads 配置调整。",
        "在业务峰值持续观察 P95 饱和度和请求延迟。",
    )


def _thread_limit_rule(snapshot: Snapshot) -> Finding:
    configured = _configured_thread_capacity(snapshot)
    process_peak = snapshot.process_thread_peak
    pids_peak = snapshot.cgroup_pids_peak
    pids_limit = snapshot.cgroup_pids_limit
    constrained_current = snapshot.cgroup_pids_constrained_current
    constrained_limit = snapshot.cgroup_pids_constrained_limit
    constrained_ratio = snapshot.cgroup_pids_utilization_peak
    process_limit = snapshot.process_limit_soft
    local_events = snapshot.cgroup_pids_events_delta or 0
    hierarchical_events = snapshot.cgroup_pids_hierarchical_events_delta or 0
    facts = []
    if configured is not None:
        facts.append(f"Tomcat 线程池理论容量/maxThreads={configured:,}")
    if process_peak is not None:
        facts.append(f"JVM Threads 峰值={process_peak:,}")
    if pids_peak is not None:
        facts.append(f"目标叶 cgroup pids.current 峰值={pids_peak:,}")
    if pids_limit:
        facts.append(f"cgroup 层级有效 pids.max={pids_limit:,}")
    if constrained_current is not None and constrained_limit:
        facts.append(
            f"最紧张 cgroup 层级 pids={constrained_current:,}/{constrained_limit:,}"
            f"（{constrained_current / constrained_limit:.1%}）"
        )
    if process_limit:
        facts.append(f"RLIMIT_NPROC soft={process_limit:,}")
    if snapshot.cgroup_pids_events_delta is not None:
        facts.append(f"本地 pids.events 增量={local_events:,}")
    if snapshot.cgroup_pids_hierarchical_events_delta is not None:
        facts.append(
            f"目标叶 cgroup 层级 pids.events 增量={hierarchical_events:,}"
            "（含后代，单独不可归因 Tomcat）"
        )
    evidence = "；".join(facts) + ("。" if facts else "")

    if not facts or (
        configured is None
        and process_peak is None
        and pids_peak is None
        and constrained_ratio is None
        and snapshot.cgroup_pids_events_delta is None
        and snapshot.cgroup_pids_hierarchical_events_delta is None
    ):
        return _unknown(
            "OS-THREAD-LIMIT-001",
            "OS/container/Tomcat",
            "线程与进程数量上限",
            evidence or "缺少 JVM 线程峰值、Tomcat 线程池容量及 pids 使用量。",
            "读取 /proc/<pid>/status、RLIMIT_NPROC 与目标 cgroup 的 pids.current/pids.max。",
        )

    if local_events > 0 or (constrained_ratio is not None and constrained_ratio >= 0.9):
        return _finding(
            "OS-THREAD-LIMIT-001", "OS/container/Tomcat", "CONFIRMED", "HIGH", "HIGH",
            "cgroup 线程/进程容量余量不足", evidence,
            "新线程或同 cgroup 中的新进程可能创建失败，Tomcat 扩线程也无法突破该边界。",
            "先定位同 cgroup 的任务构成与线程增长来源；只有线程确有需求且 CPU、内存和下游均有余量时，才联合评估线程池及 pids 容量。",
            "代表性峰值低于 pids.max 的 70%，且本地 pids.events 不再增长。",
        )

    if hierarchical_events > 0:
        return _finding(
            "OS-THREAD-LIMIT-001", "OS/container/Tomcat", "SUSPECTED", "MEDIUM", "MEDIUM",
            "目标 cgroup 层级出现 pids 限制事件，但尚不能归因 Tomcat", evidence,
            "事件可能来自目标叶 cgroup 的后代任务；仅凭层级计数不能证明 Tomcat 或其所在层本地创建线程失败。",
            "核对目标 cgroup 的任务层级、应用日志中的 unable to create native thread/EAGAIN，并结合本地事件与同期 pids.current 定位来源。",
            "在相同峰值窗口中，本地事件不增长、层级事件来源已定位，且各层 pids 使用率低于 70%。",
        )

    ratios = []
    if constrained_ratio is not None:
        ratios.append(constrained_ratio)
    # RLIMIT_NPROC is shared by the real user, so this comparison can expose a
    # risk but cannot prove the Tomcat process alone exhausted the allowance.
    if process_peak is not None and process_limit:
        ratios.append(process_peak / process_limit)
    effective_static_limits = [
        value for value in (pids_limit, process_limit) if value is not None and value > 0
    ]
    if configured is not None and effective_static_limits:
        ratios.append(configured / min(effective_static_limits))
    if ratios and max(ratios) >= 0.8:
        return _finding(
            "OS-THREAD-LIMIT-001", "OS/container/Tomcat", "SUSPECTED", "MEDIUM", "MEDIUM",
            "线程池容量与 OS/cgroup 上限余量偏小", evidence,
            "线程池触顶或其他同组任务增长时，可能先碰到 pids/RLIMIT 边界。",
            "核对同 UID 和同 cgroup 的其他任务，并用实测线程峰值、Xss、CPU 和下游容量联合计算候选值；不要只提高 maxThreads。",
            "峰值覆盖业务高峰且各层使用率低于 70%，无 unable to create native thread 或 pids.max 事件。",
        )
    return _finding(
        "OS-THREAD-LIMIT-001", "OS/container/Tomcat", "OK", "INFO", "MEDIUM",
        "线程数量上限未见直接冲突", evidence,
        "本次数据未显示线程创建边界正在限制 Tomcat。",
        "无需仅凭 maxThreads 配置修改 pids 或 RLIMIT；继续覆盖业务峰值采样。",
        "持续观察 JVM Threads、pids.current 和线程池饱和度。",
    )


def _jvm_memory_rule(snapshot: Snapshot) -> Finding:
    oom_kills = snapshot.cgroup_oom_kill_delta or 0
    oom_events = snapshot.cgroup_oom_delta or 0
    if oom_kills > 0 or oom_events > 0:
        return _finding(
            "JVM-MEM-001", "JVM/container", "CONFIRMED", "HIGH", "HIGH",
            "采样期间容器发生 OOM 事件",
            f"cgroup OOM 增量={oom_events:,}，OOM kill 增量={oom_kills:,}。",
            "JVM 或同组进程可能被终止，吞吐和可用性直接受损。",
            "基于 cgroup 有效内存重新核算堆、Metaspace、直接内存、线程栈、页缓存和安全余量，并定位实际 OOM 对象。",
            "相同峰值负载下无 OOM 事件，RSS 与 native memory 保持可解释余量。",
        )
    limit = snapshot.effective_memory_bytes
    xmx = snapshot.xmx_bytes
    if not limit or xmx is None:
        return _unknown(
            "JVM-MEM-001", "JVM/container", "JVM 内存预算",
            "缺少 cgroup/主机有效内存或 JVM Xmx。",
            "读取 cgroup 限制和允许列表 JVM flags；同时采集 RSS 与堆峰值。",
        )
    ratio = xmx / limit
    thread_capacity = _configured_thread_capacity(snapshot)
    stack_reservation = None
    if snapshot.thread_stack_bytes is not None and thread_capacity is not None:
        stack_reservation = snapshot.thread_stack_bytes * thread_capacity
    evidence = f"Xmx={_format_bytes(xmx)}；有效内存={_format_bytes(limit)}（{ratio:.1%}）"
    known_budget = xmx
    if stack_reservation is not None:
        known_budget += stack_reservation
        evidence += (
            f"；Tomcat 线程池容量={thread_capacity:,}，线程栈理论预留="
            f"{_format_bytes(stack_reservation)}"
        )
    if snapshot.max_direct_memory_bytes is not None:
        known_budget += snapshot.max_direct_memory_bytes
        evidence += f"；显式 DirectMemory={_format_bytes(snapshot.max_direct_memory_bytes)}"
    evidence += "。"
    if snapshot.rss_peak_bytes is not None and snapshot.rss_peak_bytes / limit >= 0.9:
        return _finding(
            "JVM-MEM-001", "JVM/container", "CONFIRMED", "HIGH", "HIGH",
            "进程 RSS 接近有效内存限制",
            evidence + f" RSS 峰值={_format_bytes(snapshot.rss_peak_bytes)}。",
            "本地内存增长或页缓存波动可能触发回收、OOM 或容器终止。",
            "按有效内存减去实测非堆峰值和明确安全余量反推候选堆上限，而非固定使用物理内存百分比。",
            "代表性窗口 RSS 峰值低于限制的 80%，且无 reclaim/OOM 压力。",
        )
    if ratio >= 0.85:
        if ratio > 1:
            confidence = "HIGH"
        else:
            confidence = "MEDIUM" if snapshot.rss_peak_bytes is not None else "LOW"
        return _finding(
            "JVM-MEM-001", "JVM/container", "SUSPECTED", "MEDIUM", confidence,
            "堆上限可能挤压 JVM 本地内存", evidence,
            "线程栈、Metaspace、直接内存和 socket buffer 可用空间可能不足。",
            "补充 RSS、堆峰值和 native memory 数据，再按有效内存减去实测非堆峰值与安全余量计算候选 Xmx。",
            "在代表性负载下验证 RSS、GC、OOM 与吞吐变化。",
        )
    if known_budget / limit >= 0.85 and known_budget > xmx:
        return _finding(
            "JVM-MEM-001", "JVM/container", "SUSPECTED", "MEDIUM", "MEDIUM",
            "堆、线程栈与显式直接内存预算可能冲突", evidence,
            "线程增长时，Metaspace、代码缓存、socket buffer 等尚未计入部分的余量可能不足。",
            "用运行态线程峰值与 native memory/RSS 校正理论预留，再联合评估 Xmx、Xss 和线程池容量；理论栈预留不等于已提交 RSS。",
            "代表性峰值下 RSS 保持安全余量，且无 native thread/OOM/持续回收事件。",
        )
    return _finding(
        "JVM-MEM-001", "JVM/container", "OK", "INFO", "MEDIUM",
        "堆上限未挤占大部分有效内存", evidence,
        "静态预算未显示明显冲突，但仍需运行态数据排除 native memory 压力。",
        "没有仅凭当前比例调整 Xmx 的依据。", "继续观察 RSS、堆和 GC 峰值。",
    )


def _os_memory_rule(snapshot: Snapshot) -> Finding:
    oom_deltas = (snapshot.cgroup_oom_delta, snapshot.cgroup_oom_kill_delta)
    oom = sum(value or 0 for value in oom_deltas)
    oom_evidence = oom if any(value is not None for value in oom_deltas) else "未知"
    limit_failure_delta = snapshot.cgroup_memory_limit_fail_delta
    limit_failures = limit_failure_delta or 0
    full_pressure = snapshot.memory_psi_full_delta_us
    duration = snapshot.sample_duration_seconds
    if oom > 0:
        status, confidence = "CONFIRMED", "HIGH"
        title = "系统或 cgroup 发生内存耗尽事件"
    elif limit_failures > 0:
        status, confidence = "CONFIRMED", "HIGH"
        title = "cgroup v1 内存限制在采样期被触发"
    elif full_pressure and duration and full_pressure / (duration * 1_000_000) >= 0.01:
        status, confidence = "CONFIRMED", "HIGH"
        title = "采样期间存在显著内存阻塞"
    elif (
        snapshot.effective_memory_bytes
        and snapshot.memory_available_min_bytes is not None
        and snapshot.memory_available_min_bytes / snapshot.effective_memory_bytes < 0.1
        and (snapshot.major_fault_delta or 0) > 0
    ):
        status, confidence = "SUSPECTED", "MEDIUM"
        title = "可用内存偏低并出现 major fault"
    elif any(
        value is not None
        for value in (
            snapshot.memory_available_min_bytes,
            snapshot.process_swap_peak_bytes,
            snapshot.major_fault_delta,
            snapshot.memory_psi_full_delta_us,
            snapshot.cgroup_oom_delta,
            snapshot.cgroup_oom_kill_delta,
            snapshot.cgroup_memory_limit_fail_delta,
        )
    ):
        status, confidence = "OK", "MEDIUM"
        title = "采样期未见明确内存压力"
    else:
        return _unknown(
            "OS-MEM-001", "OS/container", "系统内存压力",
            "缺少可用内存、fault、PSI 和 OOM 运行数据。",
            "动态采样 MemAvailable、进程 Swap/major fault、memory PSI 和 cgroup 内存事件。",
        )
    evidence = (
        f"MemAvailable 最低={_format_bytes(snapshot.memory_available_min_bytes) if snapshot.memory_available_min_bytes is not None else '未知'}；"
        f"进程 Swap 峰值={_format_bytes(snapshot.process_swap_peak_bytes) if snapshot.process_swap_peak_bytes is not None else '未知'}；"
        f"major fault 增量={snapshot.major_fault_delta if snapshot.major_fault_delta is not None else '未知'}；"
        f"memory PSI full 增量={full_pressure if full_pressure is not None else '未知'}us；"
        f"OOM 事件增量={oom_evidence}；cgroup v1 memory.failcnt 增量="
        f"{limit_failure_delta if limit_failure_delta is not None else '未知'}。"
    )
    severity = "HIGH" if status == "CONFIRMED" else "MEDIUM" if status == "SUSPECTED" else "INFO"
    return _finding(
        "OS-MEM-001", "OS/container", status, severity, confidence, title, evidence,
        "持续回收或换页会增加请求延迟，OOM 会影响可用性。" if status != "OK" else "本次窗口未观察到内存资源竞争。",
        "关联 RSS、堆、页缓存和同 cgroup 进程定位来源；Swap 存在本身不是修改 swappiness 的依据。" if status != "OK" else "无需仅因存在 Swap 修改 vm.swappiness。",
        "在代表性峰值验证 PSI、fault、RSS、cgroup 内存事件、OOM 与请求延迟。",
    )


def _cpu_rule(snapshot: Snapshot) -> Finding:
    if not snapshot.sample_duration_seconds or not snapshot.effective_cpu_cores or not snapshot.process_cpu_percent_samples:
        return _unknown(
            "OS-CPU-001", "OS/container", "CPU 配额与压力",
            "缺少采样时长、cgroup 有效 CPU 或进程 CPU 样本。",
            "按 cgroup CPU 配额归一化采样进程 CPU、throttling 和 cpu PSI。",
        )
    capacity_percent = snapshot.effective_cpu_cores * 100
    utilization = mean(snapshot.process_cpu_percent_samples) / capacity_percent
    duration_us = snapshot.sample_duration_seconds * 1_000_000
    throttle_ratio = (snapshot.cgroup_throttled_usec_delta or 0) / duration_us
    psi_ratio = (snapshot.cpu_psi_some_delta_us or 0) / duration_us
    evidence = (
        f"进程 CPU 平均占有效配额 {utilization:.1%}；"
        f"throttled time/window={throttle_ratio:.1%}；CPU PSI some/window={psi_ratio:.1%}。"
    )
    if utilization >= 0.9 and (throttle_ratio >= 0.01 or psi_ratio >= 0.01):
        return _finding(
            "OS-CPU-001", "OS/container", "CONFIRMED", "HIGH", "HIGH",
            "CPU 配额已饱和并产生等待或节流", evidence,
            "请求吞吐受 CPU 配额限制，尾延迟可能上升。",
            "先用 profiler/线程栈定位 CPU 热点；无法降低消耗时，再评估 cgroup CPU 配额或实例扩容。",
            "相同负载下 CPU 余量增加、throttling/PSI 下降且延迟改善。",
        )
    if utilization >= 0.9 or throttle_ratio >= 0.01 or psi_ratio >= 0.01:
        return _finding(
            "OS-CPU-001", "OS/container", "SUSPECTED", "MEDIUM", "MEDIUM",
            "CPU 资源出现高占用或竞争信号", evidence,
            "持续发生时可能限制吞吐或放大延迟。",
            "延长采样并关联负载、热点方法与容器 CPU 配额。",
            "确认信号是否持续，并对比请求吞吐和延迟。",
        )
    return _finding(
        "OS-CPU-001", "OS/container", "OK", "INFO", "HIGH",
        "CPU 在采样期内有余量", evidence,
        "本次窗口未显示 CPU 配额瓶颈。", "无需仅凭 CPU 核数调整 Tomcat 线程数。",
        "在业务峰值复核 CPU、PSI 和 throttling。",
    )


def _io_rule(snapshot: Snapshot) -> Finding:
    if not snapshot.sample_duration_seconds or snapshot.io_psi_full_delta_us is None:
        return _unknown(
            "OS-IO-001", "OS/storage", "I/O 压力",
            "缺少 I/O PSI 采样数据。",
            "在代表性窗口读取 /proc/pressure/io 或目标 cgroup io.pressure。",
        )
    ratio = snapshot.io_psi_full_delta_us / (snapshot.sample_duration_seconds * 1_000_000)
    evidence = (
        f"I/O PSI full/window={ratio:.2%}；进程读取增量="
        f"{_format_bytes(snapshot.process_read_bytes_delta) if snapshot.process_read_bytes_delta is not None else '未知'}；"
        f"写入增量={_format_bytes(snapshot.process_write_bytes_delta) if snapshot.process_write_bytes_delta is not None else '未知'}。"
    )
    if ratio >= 0.01:
        return _finding(
            "OS-IO-001", "OS/storage", "CONFIRMED", "HIGH", "HIGH",
            "采样期间存在 I/O 阻塞", evidence,
            "日志、部署文件或存储延迟可能增加请求等待。",
            "关联块设备延迟和进程 I/O，确认是日志、应用访问还是共享存储，再优化对应路径。",
            "相同负载下 I/O PSI 与请求尾延迟下降。",
        )
    return _finding(
        "OS-IO-001", "OS/storage", "OK", "INFO", "HIGH",
        "采样期未见全局 I/O 阻塞", evidence,
        "本次窗口未发现 I/O 资源竞争。", "无需仅凭磁盘容量或一次 I/O 数值调整 Tomcat。",
        "在日志高峰或慢请求发生时复核。",
    )


def _conntrack_rule(snapshot: Snapshot) -> Finding:
    if snapshot.conntrack_peak is None or not snapshot.conntrack_max:
        return _unknown(
            "OS-CONNTRACK-001", "OS networking", "conntrack 容量",
            "缺少 nf_conntrack_count 或 nf_conntrack_max。",
            "仅在主机启用 conntrack 时读取其计数和上限。",
        )
    ratio = snapshot.conntrack_peak / snapshot.conntrack_max
    evidence = f"conntrack 峰值={snapshot.conntrack_peak:,}/{snapshot.conntrack_max:,}（{ratio:.1%}）。"
    recommendation = (
        "先排查连接生命周期、异常来源和防火墙/NAT 需求；若峰值具有代表性，再按实测峰值与内存预算核算容量。"
    )
    if ratio >= 0.9:
        return _finding(
            "OS-CONNTRACK-001", "OS networking", "CONFIRMED", "HIGH", "HIGH",
            "conntrack 表接近容量上限", evidence,
            "新连接可能无法建立或被丢弃。", recommendation,
            "峰值保持在容量 70% 以下，且内核无 table full 事件。",
        )
    if ratio >= 0.8:
        return _finding(
            "OS-CONNTRACK-001", "OS networking", "SUSPECTED", "MEDIUM", "MEDIUM",
            "conntrack 表余量偏低", evidence,
            "更高流量峰值可能触及上限。", recommendation,
            "覆盖峰值流量延长采样，并核对 table full 计数。",
        )
    return _finding(
        "OS-CONNTRACK-001", "OS networking", "OK", "INFO", "HIGH",
        "conntrack 表仍有余量", evidence,
        "本次窗口未发现 conntrack 容量限制。", "无需套用固定 nf_conntrack_max。",
        "在连接峰值继续监测使用率。",
    )


def _tcp_rule(snapshot: Snapshot) -> Finding:
    retrans = snapshot.tcp_retrans_segs_delta
    sent = snapshot.tcp_out_segs_delta
    if retrans is None or sent is None or sent <= 0:
        return _unknown(
            "OS-TCP-001", "OS networking", "TCP 重传",
            "缺少有效的 RetransSegs 与 OutSegs 增量。",
            "在采样窗口读取 /proc/net/snmp 的 TCP 累计计数差值。",
        )
    ratio = retrans / sent
    evidence = f"TCP RetransSegs 增量={retrans:,}，OutSegs 增量={sent:,}（{ratio:.2%}）。"
    if ratio >= 0.05:
        status, severity, confidence, title = "CONFIRMED", "HIGH", "HIGH", "TCP 重传比例显著"
    elif ratio >= 0.02:
        status, severity, confidence, title = "SUSPECTED", "MEDIUM", "MEDIUM", "TCP 重传比例偏高"
    else:
        status, severity, confidence, title = "OK", "INFO", "HIGH", "TCP 重传比例未见异常"
    return _finding(
        "OS-TCP-001", "OS networking", status, severity, confidence, title, evidence,
        "重传会降低有效吞吐并增加请求延迟。" if status != "OK" else "本次窗口未显示明显网络丢包信号。",
        "关联目标接口、路径、负载均衡和对端指标定位丢包；不要用通用 TCP 缓冲区模板掩盖网络问题。" if status != "OK" else "无需仅凭当前数据修改 TCP sysctl。",
        "相同流量下重传比例和请求延迟下降。",
    )


def _gc_rule(snapshot: Snapshot) -> Finding:
    if not snapshot.sample_duration_seconds or snapshot.gc_time_ms_delta is None:
        return _unknown(
            "JVM-GC-001", "JVM", "GC 压力",
            "缺少 GC 累计时间增量或采样时长。",
            "在同一目标 JVM 上使用只读 jstat/jcmd 或现有 JMX 监控采样。",
        )
    pause_ratio = snapshot.gc_time_ms_delta / (snapshot.sample_duration_seconds * 1000)
    full_gc = snapshot.full_gc_delta or 0
    evidence = (
        f"GC 时间增量={snapshot.gc_time_ms_delta:.0f}ms/{snapshot.sample_duration_seconds:.0f}s"
        f"（{pause_ratio:.1%}）；Full GC 增量={full_gc:,}。"
    )
    if full_gc > 0 and pause_ratio >= 0.1:
        return _finding(
            "JVM-GC-001", "JVM", "CONFIRMED", "HIGH", "HIGH",
            "GC 明显消耗采样窗口", evidence,
            "停顿与回收开销可能直接降低吞吐并增加尾延迟。",
            "先检查分配速率、老年代占用和对象存活，再评估堆预算或 GC 参数；不要仅因 GC 类型不同而切换算法。",
            "相同负载下 GC 时间占比与 Full GC 降低，请求延迟改善。",
        )
    if full_gc > 0 or pause_ratio >= 0.05:
        return _finding(
            "JVM-GC-001", "JVM", "SUSPECTED", "MEDIUM", "MEDIUM",
            "GC 出现压力信号", evidence,
            "持续发生时可能影响吞吐和延迟。",
            "延长采样并关联堆占用、分配速率和请求延迟。",
            "确认该信号在业务峰值是否持续。",
        )
    return _finding(
        "JVM-GC-001", "JVM", "OK", "INFO", "HIGH",
        "采样期 GC 开销较低", evidence,
        "本次窗口未显示 GC 是主要限制。", "无需仅凭 GC 算法名称调参。",
        "在峰值流量继续观察 GC 时间占比和 Full GC。",
    )


def evaluate(snapshot: Snapshot) -> List[Finding]:
    """Evaluate all first-version rules in stable report order."""

    return [
        _effective_config_rule(snapshot),
        _protocol_rule(snapshot),
        _fd_rule(snapshot),
        _connection_rule(snapshot),
        _backlog_rule(snapshot),
        _thread_rule(snapshot),
        _thread_limit_rule(snapshot),
        _jvm_memory_rule(snapshot),
        _os_memory_rule(snapshot),
        _cpu_rule(snapshot),
        _io_rule(snapshot),
        _conntrack_rule(snapshot),
        _tcp_rule(snapshot),
        _gc_rule(snapshot),
    ]
