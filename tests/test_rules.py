import unittest

from tomcat_diag.model import Snapshot
from tomcat_diag.rules import evaluate


MIB = 1024**2
GIB = 1024**3


def finding_by_id(findings, finding_id):
    matches = [finding for finding in findings if finding.id == finding_id]
    if len(matches) != 1:
        raise AssertionError(
            f"expected one {finding_id} finding, got {len(matches)}"
        )
    return matches[0]


class RuleTests(unittest.TestCase):
    def test_fd_usage_over_ninety_percent_is_confirmed(self):
        findings = evaluate(Snapshot(fd_peak=910, fd_soft_limit=1000))

        item = finding_by_id(findings, "OS-FD-001")

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))
        self.assertIn("91.0%", item.evidence)
        self.assertIn("1,183", item.recommendation)

    def test_fd_usage_under_eighty_percent_is_ok(self):
        item = finding_by_id(
            evaluate(Snapshot(fd_peak=700, fd_soft_limit=1000)), "OS-FD-001"
        )

        self.assertEqual(item.status, "OK")

    def test_static_connection_capacity_conflict_is_only_suspected(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    connector_max_connections=10000,
                    fd_soft_limit=4096,
                    fd_peak=200,
                )
            ),
            "TC-CONN-001",
        )

        self.assertEqual((item.status, item.confidence), ("SUSPECTED", "MEDIUM"))
        self.assertIn("10,000", item.evidence)

    def test_accept_count_above_somaxconn_is_suspected_without_overflow(self):
        item = finding_by_id(
            evaluate(Snapshot(accept_count=5000, somaxconn=4096)),
            "OS-BACKLOG-001",
        )

        self.assertEqual((item.status, item.confidence), ("SUSPECTED", "MEDIUM"))

    def test_listen_overflow_during_sampling_confirms_backlog_pressure(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    accept_count=1000,
                    somaxconn=4096,
                    listen_overflows_delta=7,
                    listen_drops_delta=2,
                )
            ),
            "OS-BACKLOG-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))
        self.assertIn("7", item.evidence)

    def test_busy_threads_require_three_saturated_samples(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    thread_busy_samples=[150, 190, 192, 195],
                    connector_max_threads=200,
                )
            ),
            "TC-THREAD-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))

    def test_busy_threads_use_per_sample_maximum_for_multiple_connectors(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    thread_busy_samples=[90, 180, 95],
                    thread_max_samples=[100, 200, 100],
                    connector_max_threads=500,
                )
            ),
            "TC-THREAD-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))

    def test_thread_evidence_includes_request_window_context(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    sample_duration_seconds=60,
                    thread_busy_samples=[100, 120, 130],
                    thread_max_samples=[200, 200, 200],
                    request_count_delta=600,
                    error_count_delta=6,
                    processing_time_ms_delta=30000,
                )
            ),
            "TC-THREAD-001",
        )

        self.assertIn("请求增量=600", item.evidence)
        self.assertIn("平均处理时间=50.0ms", item.evidence)

    def test_p95_not_average_triggers_short_thread_pressure(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    thread_busy_samples=[100] * 18 + [180, 180],
                    thread_max_samples=[200] * 20,
                )
            ),
            "TC-THREAD-001",
        )

        self.assertEqual(item.status, "SUSPECTED")
        self.assertIn("P95=90.0%", item.evidence)

    def test_missing_busy_metrics_are_unknown(self):
        item = finding_by_id(
            evaluate(Snapshot(connector_max_threads=200)), "TC-THREAD-001"
        )

        self.assertEqual(item.status, "UNKNOWN")
        self.assertIn("运行态", item.evidence)

    def test_cgroup_oom_event_confirms_memory_pressure(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    effective_memory_bytes=4 * GIB,
                    xmx_bytes=3 * GIB,
                    rss_peak_bytes=3500 * MIB,
                    heap_used_peak_bytes=2800 * MIB,
                    cgroup_oom_kill_delta=1,
                )
            ),
            "JVM-MEM-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))
        self.assertIn("OOM", item.evidence)

    def test_large_heap_without_native_memory_measurement_is_suspected_not_confirmed(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    effective_memory_bytes=4 * GIB,
                    xmx_bytes=3800 * MIB,
                )
            ),
            "JVM-MEM-001",
        )

        self.assertEqual((item.status, item.confidence), ("SUSPECTED", "LOW"))

    def test_xmx_above_effective_memory_is_high_confidence_capacity_conflict(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    effective_memory_bytes=2 * GIB,
                    xmx_bytes=3 * GIB,
                )
            ),
            "JVM-MEM-001",
        )

        self.assertEqual((item.status, item.confidence), ("SUSPECTED", "HIGH"))
        self.assertIn("150.0%", item.evidence)

    def test_swap_presence_alone_does_not_report_memory_pressure(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    effective_memory_bytes=8 * GIB,
                    memory_available_min_bytes=5 * GIB,
                    process_swap_peak_bytes=128 * MIB,
                    major_fault_delta=0,
                    memory_psi_full_delta_us=0,
                    cgroup_oom_kill_delta=0,
                )
            ),
            "OS-MEM-001",
        )

        self.assertEqual(item.status, "OK")

    def test_cpu_throttling_with_pressure_is_confirmed(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    sample_duration_seconds=60,
                    effective_cpu_cores=2.0,
                    process_cpu_percent_samples=[185.0, 195.0, 190.0],
                    cgroup_throttled_usec_delta=9_000_000,
                    cpu_psi_some_delta_us=8_000_000,
                )
            ),
            "OS-CPU-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))

    def test_io_pressure_requires_a_stall_delta(self):
        item = finding_by_id(
            evaluate(Snapshot(sample_duration_seconds=60, io_psi_full_delta_us=0)),
            "OS-IO-001",
        )

        self.assertEqual(item.status, "OK")

    def test_conntrack_over_ninety_percent_is_confirmed(self):
        item = finding_by_id(
            evaluate(Snapshot(conntrack_peak=950, conntrack_max=1000)),
            "OS-CONNTRACK-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))
        self.assertNotIn("65535", item.recommendation)

    def test_tcp_retransmission_without_sent_packets_is_unknown(self):
        item = finding_by_id(
            evaluate(Snapshot(tcp_retrans_segs_delta=10, tcp_out_segs_delta=None)),
            "OS-TCP-001",
        )

        self.assertEqual(item.status, "UNKNOWN")

    def test_full_gc_with_high_pause_ratio_is_confirmed(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    sample_duration_seconds=60,
                    full_gc_delta=2,
                    gc_time_ms_delta=9000,
                )
            ),
            "JVM-GC-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))


if __name__ == "__main__":
    unittest.main()
