from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tomcat_diag.model import Connector, Snapshot, TomcatConfig
from tomcat_diag.input import load_snapshot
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

    def test_process_threads_near_cgroup_pids_limit_are_confirmed(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    process_thread_peak=460,
                    cgroup_pids_peak=475,
                    cgroup_pids_limit=500,
                    cgroup_pids_constrained_current=475,
                    cgroup_pids_constrained_limit=500,
                    cgroup_pids_utilization_peak=0.95,
                    process_limit_soft=4096,
                    connector_max_threads=400,
                )
            ),
            "OS-THREAD-LIMIT-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))
        self.assertIn("475/500", item.evidence)
        self.assertIn("maxThreads=400", item.evidence)

    def test_ancestor_pids_usage_is_not_paired_with_leaf_current(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    process_thread_peak=40,
                    cgroup_pids_peak=10,
                    cgroup_pids_limit=100,
                    cgroup_pids_constrained_current=95,
                    cgroup_pids_constrained_limit=100,
                    cgroup_pids_utilization_peak=0.95,
                )
            ),
            "OS-THREAD-LIMIT-001",
        )

        self.assertEqual(item.status, "CONFIRMED")
        self.assertIn("95/100", item.evidence)
        self.assertNotIn("10/100", item.evidence)

    def test_local_pids_failure_event_confirms_capacity_exhaustion(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    cgroup_pids_constrained_current=20,
                    cgroup_pids_constrained_limit=100,
                    cgroup_pids_utilization_peak=0.2,
                    cgroup_pids_events_delta=1,
                )
            ),
            "OS-THREAD-LIMIT-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))
        self.assertIn("本地 pids.events 增量=1", item.evidence)

    def test_hierarchical_pids_event_without_local_evidence_is_not_confirmed(self):
        item = finding_by_id(
            evaluate(
                Snapshot(
                    cgroup_pids_constrained_current=20,
                    cgroup_pids_constrained_limit=100,
                    cgroup_pids_utilization_peak=0.2,
                    cgroup_pids_hierarchical_events_delta=1,
                )
            ),
            "OS-THREAD-LIMIT-001",
        )

        self.assertEqual((item.status, item.confidence), ("SUSPECTED", "MEDIUM"))
        self.assertIn("不可归因", item.evidence)

    def test_configured_thread_capacity_above_os_limit_is_only_suspected(self):
        snapshot = Snapshot(
            process_thread_peak=120,
            process_limit_soft=300,
            tomcat=TomcatConfig(
                connectors=[
                    Connector(
                        port=8080,
                        protocol="org.apache.coyote.http11.Http11NioProtocol",
                        executor="shared",
                        effective_max_threads=250,
                    ),
                    Connector(
                        port=8443,
                        protocol="org.apache.coyote.http11.Http11NioProtocol",
                        executor="shared",
                        effective_max_threads=250,
                    ),
                ]
            ),
        )

        item = finding_by_id(evaluate(snapshot), "OS-THREAD-LIMIT-001")

        self.assertEqual((item.status, item.confidence), ("SUSPECTED", "MEDIUM"))
        self.assertIn("线程池理论容量/maxThreads=250", item.evidence)
        self.assertNotIn("500", item.evidence)

    def test_thread_limit_without_runtime_or_static_capacity_is_unknown(self):
        item = finding_by_id(
            evaluate(Snapshot(process_limit_soft=4096)),
            "OS-THREAD-LIMIT-001",
        )

        self.assertEqual(item.status, "UNKNOWN")

    def test_thread_stack_reservation_is_linked_to_tomcat_capacity_and_memory(self):
        snapshot = Snapshot(
            effective_memory_bytes=2 * GIB,
            xmx_bytes=1 * GIB,
            thread_stack_bytes=4 * MIB,
            tomcat=TomcatConfig(
                connectors=[
                    Connector(
                        port=8080,
                        protocol="org.apache.coyote.http11.Http11NioProtocol",
                        effective_max_threads=300,
                    )
                ]
            ),
        )

        item = finding_by_id(evaluate(snapshot), "JVM-MEM-001")

        self.assertEqual(item.status, "SUSPECTED")
        self.assertIn("线程栈理论预留", item.evidence)
        self.assertIn("1.17 GiB", item.evidence)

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

    def test_cgroup_v1_memory_limit_failure_confirms_pressure(self):
        item = finding_by_id(
            evaluate(Snapshot(cgroup_memory_limit_fail_delta=2)),
            "OS-MEM-001",
        )

        self.assertEqual((item.status, item.confidence), ("CONFIRMED", "HIGH"))
        self.assertIn("memory.failcnt 增量=2", item.evidence)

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

    def test_connector_rule_observes_nio2_without_recommending_a_protocol_switch(self):
        snapshot = Snapshot(
            tomcat=TomcatConfig(
                connectors=[
                    Connector(
                        port=8443,
                        protocol="org.apache.coyote.http11.Http11Nio2Protocol",
                        protocol_family="NIO2",
                        protocol_source="explicit",
                        protocol_confidence="HIGH",
                    )
                ]
            )
        )

        item = finding_by_id(evaluate(snapshot), "TC-PROTOCOL-001")

        self.assertEqual((item.status, item.confidence), ("OK", "HIGH"))
        self.assertIn("NIO2", item.evidence)
        self.assertIn("A/B", item.recommendation)
        self.assertNotIn("切换到 NIO2", item.recommendation)
        self.assertNotIn("NIO2 性能更好", item.recommendation)

    def test_auto_or_custom_protocol_is_unknown_instead_of_assuming_nio(self):
        for family in ("AUTO_NIO_APR", "CUSTOM"):
            with self.subTest(family=family):
                snapshot = Snapshot(
                    tomcat=TomcatConfig(
                        connectors=[
                            Connector(
                                port=8080,
                                protocol="HTTP/1.1",
                                protocol_family=family,
                                protocol_source="tomcat-default",
                                protocol_confidence="LOW",
                            )
                        ]
                    )
                )

                item = finding_by_id(evaluate(snapshot), "TC-PROTOCOL-001")

                self.assertEqual(item.status, "UNKNOWN")
                self.assertNotIn("切换到 NIO2", item.recommendation)

    def test_old_tomcat_auto_protocol_can_be_resolved_from_manager_runtime_name(self):
        snapshot = Snapshot(
            runtime_connector_names=["http-nio-8080"],
            tomcat=TomcatConfig(
                connectors=[
                    Connector(
                        port=8080,
                        protocol="HTTP/1.1",
                        protocol_family="AUTO_NIO_APR",
                        protocol_source="tomcat-default",
                        protocol_confidence="LOW",
                    )
                ]
            ),
        )

        item = finding_by_id(evaluate(snapshot), "TC-PROTOCOL-001")

        self.assertEqual((item.status, item.confidence), ("OK", "MEDIUM"))
        self.assertIn("运行态名称=NIO", item.evidence)

    def test_unresolved_config_value_blocks_false_capacity_conclusion(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "metadata.tsv").write_text(
                "tomcat_version\t11.0.24\n", encoding="utf-8"
            )
            (root / "limits.txt").write_text(
                "Max open files            4096                 8192                 files\n",
                encoding="utf-8",
            )
            (root / "server.xml").write_text(
                """<Server><Service name="Catalina">
                <Connector port="8080" maxConnections="${connection.limit}" />
                </Service></Server>""",
                encoding="utf-8",
            )

            snapshot = load_snapshot(root)

        item = finding_by_id(evaluate(snapshot), "TC-CONN-001")
        self.assertEqual(item.status, "UNKNOWN")
        self.assertIn("无法解析", item.evidence)

    def test_multiple_connector_fd_budget_uses_sum_not_largest_value(self):
        snapshot = Snapshot(
            fd_soft_limit=4096,
            fd_peak=200,
            tomcat=TomcatConfig(
                connectors=[
                    Connector(
                        port=8080,
                        protocol="org.apache.coyote.http11.Http11NioProtocol",
                        max_connections=3000,
                        max_connections_source="connector",
                    ),
                    Connector(
                        port=8443,
                        protocol="org.apache.coyote.http11.Http11NioProtocol",
                        max_connections=3000,
                        max_connections_source="connector",
                    ),
                ]
            ),
        )

        item = finding_by_id(evaluate(snapshot), "TC-CONN-001")

        self.assertEqual(item.status, "SUSPECTED")
        self.assertIn("理论总连接容量=6,000", item.evidence)
        self.assertIn("port=8080", item.evidence)
        self.assertIn("port=8443", item.evidence)

    def test_unlimited_connector_capacity_is_not_compared_as_a_negative_limit(self):
        snapshot = Snapshot(
            fd_soft_limit=4096,
            tomcat=TomcatConfig(
                connectors=[
                    Connector(
                        port=8080,
                        protocol="org.apache.coyote.http11.Http11NioProtocol",
                        max_connections=-1,
                        max_connections_source="connector",
                    )
                ]
            ),
        )

        item = finding_by_id(evaluate(snapshot), "TC-CONN-001")

        self.assertEqual(item.status, "SUSPECTED")
        self.assertIn("禁用 Tomcat 连接计数", item.evidence)
        self.assertNotIn("-100.0%", item.evidence)

    def test_backlog_rule_identifies_the_specific_connector_above_somaxconn(self):
        snapshot = Snapshot(
            somaxconn=4096,
            tomcat=TomcatConfig(
                connectors=[
                    Connector(
                        port=8080,
                        protocol="org.apache.coyote.http11.Http11NioProtocol",
                        accept_count=128,
                    ),
                    Connector(
                        port=8443,
                        protocol="org.apache.coyote.http11.Http11NioProtocol",
                        accept_count=5000,
                    ),
                ]
            ),
        )

        item = finding_by_id(evaluate(snapshot), "OS-BACKLOG-001")

        self.assertEqual(item.status, "SUSPECTED")
        self.assertIn("port=8443 acceptCount=5,000", item.evidence)
        self.assertNotIn("port=8080 acceptCount=5,000", item.evidence)

    def test_effective_configuration_finding_shows_values_and_sources(self):
        snapshot = Snapshot(
            metadata={"tomcat_version": "11.0.24"},
            tomcat=TomcatConfig(
                connectors=[
                    Connector(
                        port=8080,
                        protocol="HTTP/1.1",
                        protocol_family="NIO",
                        protocol_source="tomcat-default",
                        protocol_confidence="HIGH",
                        effective_max_threads=275,
                        max_threads_source="property-default:worker.max",
                        max_connections=4096,
                        max_connections_source="property:connection.limit",
                        accept_count=777,
                        accept_count_source="property-default:queue.depth",
                        connection_timeout_ms=20000,
                        connection_timeout_source="connector",
                        keep_alive_timeout_ms=15000,
                        keep_alive_timeout_source="connector",
                        max_keep_alive_requests=100,
                        max_keep_alive_requests_source="tomcat-default",
                    )
                ]
            ),
        )

        item = finding_by_id(evaluate(snapshot), "TC-CONFIG-001")

        self.assertEqual(item.status, "OK")
        self.assertIn("Tomcat=11.0.24", item.evidence)
        self.assertIn("maxThreads=275[property-default:worker.max]", item.evidence)
        self.assertIn("maxConnections=4,096[property:connection.limit]", item.evidence)
        self.assertIn("keepAliveTimeout=15000ms[connector]", item.evidence)

    def test_virtual_thread_connector_is_complete_without_platform_max_threads(self):
        snapshot = Snapshot(
            metadata={"tomcat_version": "11.0.24"},
            tomcat=TomcatConfig(
                connectors=[
                    Connector(
                        port=8080,
                        protocol="HTTP/1.1",
                        protocol_family="NIO",
                        protocol_source="tomcat-default",
                        protocol_confidence="HIGH",
                        use_virtual_threads=True,
                        use_virtual_threads_source="connector",
                        effective_max_threads=None,
                        max_threads_source="virtual-threads-unbounded",
                        min_spare_threads=None,
                        min_spare_threads_source="not-applicable:virtual-threads",
                        max_connections=8192,
                        max_connections_source="tomcat-default",
                        accept_count=100,
                        accept_count_source="tomcat-default",
                        connection_timeout_ms=60000,
                        connection_timeout_source="tomcat-default",
                        keep_alive_timeout_ms=60000,
                        keep_alive_timeout_source="inherited:connectionTimeout",
                        max_keep_alive_requests=100,
                        max_keep_alive_requests_source="tomcat-default",
                    )
                ]
            ),
        )

        item = finding_by_id(evaluate(snapshot), "TC-CONFIG-001")

        self.assertEqual(item.status, "OK")
        self.assertIn("virtualThreads=true[connector]", item.evidence)
        self.assertIn("maxThreads=virtual/unbounded", item.evidence)


if __name__ == "__main__":
    unittest.main()
