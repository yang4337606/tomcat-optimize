"""Evidence-based diagnostic rules.

Every rule emits a result, including UNKNOWN when required evidence is absent.
This makes collection gaps visible instead of silently treating them as healthy.
"""

from __future__ import annotations

import math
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
    configured = snapshot.connector_max_connections
    limit = snapshot.fd_soft_limit
    if configured is None or not limit:
        return _unknown(
            "TC-CONN-001", "Tomcat connector", "连接容量与 FD 限制",
            "缺少 Connector maxConnections 或目标进程 FD soft limit。",
            "解析目标 Connector，并读取目标进程的实际限制。",
        )
    evidence = (
        f"Connector maxConnections={configured:,}；进程 FD soft limit={limit:,}"
    )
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
    if snapshot.accept_count is None or snapshot.somaxconn is None:
        return _unknown(
            "OS-BACKLOG-001", "OS networking", "监听队列容量",
            "缺少 Tomcat acceptCount 或 net.core.somaxconn。",
            "读取 Connector 配置和只读 sysctl，并在业务峰值采样监听计数器。",
        )
    evidence = (
        f"Tomcat acceptCount={snapshot.accept_count:,}；"
        f"net.core.somaxconn={snapshot.somaxconn:,}；本次未观测到监听溢出增长。"
    )
    if snapshot.accept_count > snapshot.somaxconn:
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
    evidence = f"Xmx={_format_bytes(xmx)}；有效内存={_format_bytes(limit)}（{ratio:.1%}）。"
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
    return _finding(
        "JVM-MEM-001", "JVM/container", "OK", "INFO", "MEDIUM",
        "堆上限未挤占大部分有效内存", evidence,
        "静态预算未显示明显冲突，但仍需运行态数据排除 native memory 压力。",
        "没有仅凭当前比例调整 Xmx 的依据。", "继续观察 RSS、堆和 GC 峰值。",
    )


def _os_memory_rule(snapshot: Snapshot) -> Finding:
    oom = (snapshot.cgroup_oom_delta or 0) + (snapshot.cgroup_oom_kill_delta or 0)
    full_pressure = snapshot.memory_psi_full_delta_us
    duration = snapshot.sample_duration_seconds
    if oom > 0:
        status, confidence = "CONFIRMED", "HIGH"
        title = "系统或 cgroup 发生内存耗尽事件"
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
            snapshot.cgroup_oom_kill_delta,
        )
    ):
        status, confidence = "OK", "MEDIUM"
        title = "采样期未见明确内存压力"
    else:
        return _unknown(
            "OS-MEM-001", "OS/container", "系统内存压力",
            "缺少可用内存、fault、PSI 和 OOM 运行数据。",
            "动态采样 MemAvailable、进程 Swap/major fault、memory PSI 和 cgroup events。",
        )
    evidence = (
        f"MemAvailable 最低={_format_bytes(snapshot.memory_available_min_bytes) if snapshot.memory_available_min_bytes is not None else '未知'}；"
        f"进程 Swap 峰值={_format_bytes(snapshot.process_swap_peak_bytes) if snapshot.process_swap_peak_bytes is not None else '未知'}；"
        f"major fault 增量={snapshot.major_fault_delta if snapshot.major_fault_delta is not None else '未知'}；"
        f"memory PSI full 增量={full_pressure if full_pressure is not None else '未知'}us；OOM 事件增量={oom}。"
    )
    severity = "HIGH" if status == "CONFIRMED" else "MEDIUM" if status == "SUSPECTED" else "INFO"
    return _finding(
        "OS-MEM-001", "OS/container", status, severity, confidence, title, evidence,
        "持续回收或换页会增加请求延迟，OOM 会影响可用性。" if status != "OK" else "本次窗口未观察到内存资源竞争。",
        "关联 RSS、堆、页缓存和同 cgroup 进程定位来源；Swap 存在本身不是修改 swappiness 的依据。" if status != "OK" else "无需仅因存在 Swap 修改 vm.swappiness。",
        "在代表性峰值验证 PSI、fault、RSS、OOM 与请求延迟。",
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
        _fd_rule(snapshot),
        _connection_rule(snapshot),
        _backlog_rule(snapshot),
        _thread_rule(snapshot),
        _jvm_memory_rule(snapshot),
        _os_memory_rule(snapshot),
        _cpu_rule(snapshot),
        _io_rule(snapshot),
        _conntrack_rule(snapshot),
        _tcp_rule(snapshot),
        _gc_rule(snapshot),
    ]
