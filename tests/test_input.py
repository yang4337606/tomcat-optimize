from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tomcat_diag.input import _as_float, _as_int, load_snapshot


GIB = 1024**3


class InputTests(unittest.TestCase):
    def write(self, root, name, content):
        path = Path(root) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_non_finite_and_fractional_integer_facts_are_unknown(self):
        for value in ("nan", "inf", "-inf", "1e309"):
            with self.subTest(value=value):
                self.assertIsNone(_as_float(value))
                self.assertIsNone(_as_int(value))

        self.assertIsNone(_as_int("1.9"))
        self.assertEqual(_as_int("2.0"), 2)
        self.assertIsNone(_as_int("9" * 10_000))
        self.assertIsNone(_as_float("9" * 10_000))

    def test_normalizes_limits_cgroup_jvm_and_sample_deltas(self):
        with TemporaryDirectory() as directory:
            self.write(
                directory,
                "metadata.tsv",
                "catalina_home\t/opt/tomcat\n"
                "catalina_base\t/srv/tomcat/a\n"
                "pid\t123\n"
                "sample_duration_seconds\t60\n"
                "host_cpu_count\t4\n",
            )
            self.write(
                directory,
                "limits.txt",
                "Max open files            4096                 8192                 files\n",
            )
            self.write(
                directory,
                "jvm_flags.txt",
                "-Xms1g\n-Xmx3g\n-Xss1m\n-XX:MaxDirectMemorySize=512m\n",
            )
            self.write(directory, "cgroup.cpu.max", "200000 100000\n")
            self.write(directory, "cgroup.memory.max", f"{4 * GIB}\n")
            self.write(directory, "sysctl.tsv", "net.core.somaxconn\t4096\n")
            self.write(
                directory,
                "samples.tsv",
                "epoch\tfd_count\trss_kb\tmem_available_kb\tswap_kb\tmajflt\t"
                "proc_ticks\tsystem_ticks\tread_bytes\twrite_bytes\t"
                "cpu_psi_some_total\tmemory_psi_full_total\tio_psi_full_total\t"
                "conntrack_count\ttcp_out_segs\ttcp_retrans_segs\t"
                "listen_overflows\tlisten_drops\tcgroup_throttled_usec\t"
                "heap_used_bytes\tygc\tfgc\tgct_ms\n"
                "100\t100\t102400\t2097152\t0\t10\t1000\t10000\t100\t200\t"
                "1000\t2000\t3000\t100\t1000\t10\t2\t1\t500\t1000000\t1\t0\t100\n"
                "160\t950\t3145728\t524288\t65536\t14\t1600\t12400\t1100\t4200\t"
                "9000\t14000\t63000\t950\t5000\t260\t9\t3\t9000500\t2900000000\t8\t2\t9100\n",
            )

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.fd_soft_limit, 4096)
        self.assertEqual(snapshot.fd_hard_limit, 8192)
        self.assertEqual(snapshot.fd_peak, 950)
        self.assertEqual(snapshot.effective_cpu_cores, 2.0)
        self.assertEqual(snapshot.effective_memory_bytes, 4 * GIB)
        self.assertEqual(snapshot.xmx_bytes, 3 * GIB)
        self.assertEqual(snapshot.max_direct_memory_bytes, 512 * 1024**2)
        self.assertEqual(snapshot.listen_overflows_delta, 7)
        self.assertEqual(snapshot.tcp_retrans_segs_delta, 250)
        self.assertEqual(snapshot.gc_time_ms_delta, 9000)
        self.assertAlmostEqual(snapshot.process_cpu_percent_samples[-1], 100.0)

    def test_unlimited_cgroup_values_fall_back_to_host_resources(self):
        with TemporaryDirectory() as directory:
            self.write(
                directory,
                "metadata.tsv",
                "host_cpu_count\t8\nhost_memory_bytes\t17179869184\n",
            )
            self.write(directory, "cgroup.cpu.max", "max 100000\n")
            self.write(directory, "cgroup.memory.max", "max\n")

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.effective_cpu_cores, 8.0)
        self.assertEqual(snapshot.effective_memory_bytes, 16 * GIB)

    def test_absent_process_samples_remain_unknown_instead_of_zero(self):
        with TemporaryDirectory() as directory:
            self.write(directory, "metadata.tsv", "collection_mode\tstatic\n")

            snapshot = load_snapshot(Path(directory))

        self.assertIsNone(snapshot.process_swap_peak_bytes)
        self.assertIsNone(snapshot.rss_peak_bytes)
        self.assertIsNone(snapshot.memory_available_min_bytes)

    def test_cgroup_v1_limits_are_normalized(self):
        with TemporaryDirectory() as directory:
            self.write(
                directory,
                "metadata.tsv",
                "host_cpu_count\t8\nhost_memory_bytes\t17179869184\n",
            )
            self.write(directory, "cgroup.cpu.cfs_quota_us", "150000\n")
            self.write(directory, "cgroup.cpu.cfs_period_us", "100000\n")
            self.write(directory, "cgroup.memory.limit_in_bytes", f"{3 * GIB}\n")

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.effective_cpu_cores, 1.5)
        self.assertEqual(snapshot.effective_memory_bytes, 3 * GIB)

    def test_tightest_nested_cgroup_limits_are_used(self):
        with TemporaryDirectory() as directory:
            self.write(
                directory,
                "metadata.tsv",
                "host_cpu_count\t8\nhost_memory_bytes\t17179869184\n",
            )
            self.write(
                directory,
                "cgroup.cpu.limits.tsv",
                "max 100000\n200000 100000\n100000 100000\n",
            )
            self.write(
                directory,
                "cgroup.memory.limits.tsv",
                f"max\n{4 * GIB}\n{2 * GIB}\n",
            )

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.effective_cpu_cores, 1.0)
        self.assertEqual(snapshot.effective_memory_bytes, 2 * GIB)

    def test_process_cpu_affinity_further_limits_effective_cpu(self):
        with TemporaryDirectory() as directory:
            self.write(
                directory,
                "metadata.tsv",
                "host_cpu_count\t16\ncpu_allowed_list\t0-1,4,6-7\n",
            )
            self.write(directory, "cgroup.cpu.limits.tsv", "max 100000\n")

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.effective_cpu_cores, 5.0)

    def test_runtime_thread_samples_keep_busy_and_maximum_paired(self):
        with TemporaryDirectory() as directory:
            self.write(directory, "metadata.tsv", "sample_duration_seconds\t10\n")
            self.write(
                directory,
                "samples.tsv",
                "epoch\tthread_busy\tthread_max\trequest_count\terror_count\tprocessing_time_ms\n"
                "100\t90\t100\t1000\t10\t50000\n"
                "105\t180\t200\t1200\t12\t65000\n"
                "110\t95\t100\t1500\t15\t80000\n",
            )

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.thread_busy_samples, [90, 180, 95])
        self.assertEqual(snapshot.thread_max_samples, [100, 200, 100])
        self.assertEqual(snapshot.request_count_delta, 500)
        self.assertEqual(snapshot.error_count_delta, 5)
        self.assertEqual(snapshot.processing_time_ms_delta, 30000)

    def test_runtime_thread_samples_discard_unpaired_or_negative_values(self):
        with TemporaryDirectory() as directory:
            self.write(directory, "metadata.tsv", "sample_duration_seconds\t10\n")
            self.write(
                directory,
                "samples.tsv",
                "epoch\tthread_busy\tthread_max\n"
                "100\t90\t\n"
                "105\t\t100\n"
                "110\t-1\t100\n"
                "112\t101\t100\n"
                "115\t50\t100\n",
            )

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.thread_busy_samples, [101, 50])
        self.assertEqual(snapshot.thread_max_samples, [100, 100])

    def test_runtime_connector_name_is_kept_for_old_tomcat_protocol_resolution(self):
        with TemporaryDirectory() as directory:
            self.write(
                directory,
                "samples.tsv",
                "epoch\tconnector_name\tthread_busy\tthread_max\n"
                "100\thttp-nio-8080\t10\t200\n"
                "105\thttp-nio-8080\t12\t200\n",
            )

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.runtime_connector_names, ["http-nio-8080"])

    def test_process_and_cgroup_thread_limits_are_normalized(self):
        with TemporaryDirectory() as directory:
            self.write(
                directory,
                "limits.txt",
                "Max processes             4096                 8192                 processes\n",
            )
            self.write(directory, "cgroup.pids.limits.tsv", "max\n512\n1024\n")
            self.write(
                directory,
                "samples.tsv",
                "epoch\tprocess_threads\tcgroup_pids_current\tcgroup_pids_constrained_current\tcgroup_pids_constrained_limit\n"
                "100\t180\t220\t450\t500\n"
                "105\t230\t275\t950\t1000\n",
            )

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.process_thread_peak, 230)
        self.assertEqual(snapshot.process_limit_soft, 4096)
        self.assertEqual(snapshot.process_limit_hard, 8192)
        self.assertEqual(snapshot.cgroup_pids_limit, 512)
        self.assertEqual(snapshot.cgroup_pids_peak, 275)
        self.assertEqual(snapshot.cgroup_pids_constrained_current, 950)
        self.assertEqual(snapshot.cgroup_pids_constrained_limit, 1000)
        self.assertEqual(snapshot.cgroup_pids_utilization_peak, 0.95)

    def test_local_and_hierarchical_pids_events_are_kept_separate(self):
        with TemporaryDirectory() as directory:
            self.write(
                directory,
                "samples.tsv",
                "epoch\tcgroup_pids_local_events_max\t"
                "cgroup_pids_hierarchical_events_max\n"
                "100\t3\t10\n"
                "105\t5\t14\n",
            )

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.cgroup_pids_events_delta, 2)
        self.assertEqual(snapshot.cgroup_pids_hierarchical_events_delta, 4)

    def test_legacy_aggregated_pids_events_are_never_treated_as_local(self):
        with TemporaryDirectory() as directory:
            self.write(
                directory,
                "samples.tsv",
                "epoch\tcgroup_pids_events_total\n100\t7\n105\t9\n",
            )

            snapshot = load_snapshot(Path(directory))

        self.assertIsNone(snapshot.cgroup_pids_events_delta)
        self.assertEqual(snapshot.cgroup_pids_hierarchical_events_delta, 2)

    def test_jcmd_heap_info_supplies_heap_usage_when_status_is_unavailable(self):
        with TemporaryDirectory() as directory:
            self.write(directory, "metadata.tsv", "host_cpu_count\t4\n")
            self.write(
                directory,
                "jcmd.heap_info.txt",
                "12345:\n garbage-first heap   total 4194304K, used 3145728K [0x0, 0x1)\n"
                "  region size 2048K, 100 young (204800K), 5 survivors (10240K)\n"
                " Metaspace       used 120000K, committed 125000K, reserved 1114112K\n",
            )

            snapshot = load_snapshot(Path(directory))

        self.assertEqual(snapshot.heap_used_peak_bytes, 3 * GIB)


if __name__ == "__main__":
    unittest.main()
