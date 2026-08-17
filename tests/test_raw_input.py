from pathlib import Path
from tempfile import TemporaryDirectory
import os
import unittest
import zipfile

from tomcat_diag.raw_input import (
    count_nonempty_lines,
    load_raw_snapshot,
    parse_jstat_gcutil,
    parse_proc_io,
    parse_proc_pid_stat,
    parse_protocol_table,
    parse_psi,
    parse_system_ticks,
)
from tomcat_diag.report import render_json, render_text
from tomcat_diag.rules import evaluate


GIB = 1024**3


class RawBundleFixtureMixin:
    def write(self, root: Path, name: str, payload, binary: bool = False) -> Path:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if binary:
            path.write_bytes(payload)
        else:
            path.write_text(payload, encoding="utf-8")
        return path

    def make_static_bundle(self, root: Path) -> Path:
        self.write(
            root,
            "manifest.tsv",
            "\n".join(
                (
                    "schema\ttomcat-facts-v1",
                    "collector_version\t1.0.0",
                    "pid\t4242",
                    "catalina_home\t/opt/apache tomcat",
                    "catalina_base\t/srv/tomcat/app1",
                    "collection_mode\tstatic",
                    "sample_requested_seconds\t0",
                    "sample_started_at\t2026-08-13T13:00:00+08:00",
                    "sample_ended_at\t2026-08-13T13:00:00+08:00",
                    "successful_samples\t1",
                    "failed_samples\t0",
                    "incomplete\t0",
                )
            )
            + "\n",
        )
        self.write(
            root,
            "capabilities_missing.txt",
            "Manager Status XML was not requested\n",
        )
        self.write(
            root,
            "static/host/os-release",
            'NAME="Red Hat Enterprise Linux"\n'
            'PRETTY_NAME="Red Hat Enterprise Linux 9.4 (Plow)"\n'
            'ID="rhel"\nVERSION_ID="9.4"\n',
        )
        self.write(root, "static/host/uname-release.txt", "5.14.0-427.el9.x86_64\n")
        self.write(root, "static/host/uname-machine.txt", "x86_64\n")
        self.write(root, "static/host/nprocessors-onln.txt", "4\n")
        self.write(
            root,
            "static/host/proc-meminfo",
            "MemTotal:        8388608 kB\n"
            "MemAvailable:    2097152 kB\n"
            "SwapTotal:       1048576 kB\n"
            "SwapFree:         983040 kB\n",
        )
        self.write(root, "static/host/proc-stat", "cpu  100 0 100 800 0 0 0 0 0 0\n")
        cmdline = b"\0".join(
            (
                b"/usr/bin/java",
                b"-Xms1g",
                b"-Xmx3g",
                b"-Xss1m",
                b"-Ddb.password=cmdline-supersecret",
                b"-Dcatalina.home=/opt/apache tomcat",
                b"-Dcatalina.base=/srv/tomcat/app1",
                b"org.apache.catalina.startup.Bootstrap",
            )
        ) + b"\0"
        self.write(root, "static/target/cmdline.bin", cmdline, binary=True)
        self.write(
            root,
            "static/target/status",
            "Name:\tjava\n"
            "VmRSS:\t3145728 kB\n"
            "VmSwap:\t65536 kB\n"
            "Threads:\t150\n"
            "Cpus_allowed_list:\t0-3\n",
        )
        self.write(
            root,
            "static/target/limits",
            "Max open files            4096                 8192                 files\n"
            "Max processes             512                  1024                 processes\n",
        )
        self.write(root, "static/target/cgroup", "0::/demo\n")
        self.write(root, "static/target/mountinfo", "")
        self.write(
            root,
            "static/tomcat/server.xml",
            """<Server><!-- xml-comment-supersecret -->
            <Service name="Catalina">
              <Connector port="8080" protocol="HTTP/1.1"
                maxThreads="${http.threads}" maxConnections="5000"
                acceptCount="300" connectionTimeout="20000" />
            </Service></Server>""",
        )
        jar = root / "static/tomcat/catalina.jar"
        jar.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(jar, "w") as archive:
            archive.writestr(
                "org/apache/catalina/util/ServerInfo.properties",
                "server.info=Apache Tomcat/9.0.120\nserver.number=9.0.120.0\n",
            )
        self.write(
            root,
            "static/jvm/jcmd-vm-flags.txt",
            "4242:\n-XX:InitialHeapSize=1073741824 -XX:MaxHeapSize=3221225472 "
            "-XX:ThreadStackSize=1024\n",
        )
        self.write(
            root,
            "static/jvm/jcmd-gc-heap-info.txt",
            "garbage-first heap total 3145728K, used 2097152K\n",
        )
        self.write(
            root,
            "static/jvm/jcmd-system-properties.txt",
            "http.threads=320\n"
            "db.password=bundle-supersecret\n"
            "jdbc.url=jdbc:postgresql://db/app?user=alice&password=jdbc-secret\n",
        )
        self.write(root, "static/sysctl/net.core.somaxconn", "4096\n")
        self.write(root, "static/sysctl/net.ipv4.tcp_max_syn_backlog", "2048\n")
        self.write(root, "static/sysctl/net.netfilter.nf_conntrack_max", "1000\n")
        self.write(root, "samples/000000/epoch.txt", "1786597200\n")
        self.write(root, "samples/000000/target/status", (root / "static/target/status").read_text(encoding="utf-8"))
        self.write(
            root,
            "samples/000000/target/stat",
            "4242 (java worker) S 1 1 1 0 -1 0 10 0 4 0 100 50 0 0 20 0 100 0 9000 0\n",
        )
        self.write(
            root,
            "samples/000000/target/io",
            "read_bytes: 1000\nwrite_bytes: 4000\n",
        )
        self.write(root, "samples/000000/target/fd-names.txt", "0\n1\n2\n")
        self.write(root, "samples/000000/host/proc-meminfo", (root / "static/host/proc-meminfo").read_text(encoding="utf-8"))
        self.write(root, "samples/000000/host/proc-stat", (root / "static/host/proc-stat").read_text(encoding="utf-8"))
        return root

    def set_manifest_values(self, root: Path, **updates) -> None:
        manifest_path = root / "manifest.tsv"
        values = {}
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            key, value = line.split("\t", 1)
            values[key] = value
        values.update({key: str(value) for key, value in updates.items()})
        manifest_path.write_text(
            "".join(f"{key}\t{value}\n" for key, value in values.items()),
            encoding="utf-8",
        )

    def write_v2_dynamic_bundle(self, root: Path) -> Path:
        self.make_static_bundle(root)
        self.set_manifest_values(
            root,
            collection_mode="dynamic",
            sample_requested_seconds=10,
            successful_samples=2,
            sample_ended_at="2026-08-13T13:00:10+08:00",
        )
        self.write(
            root,
            "static/cgroup/layout.tsv",
            "version\tcontroller\tlevel\tpath\n"
            "v2\tunified\t0\tv2/000-leaf\n"
            "v2\tunified\t1\tv2/001-parent\n",
        )
        for level, cpu, memory, pids in (
            ("v2/000-leaf", "400000 100000\n", f"{8 * GIB}\n", "100\n"),
            ("v2/001-parent", "200000 100000\n", f"{4 * GIB}\n", "100\n"),
        ):
            self.write(root, f"static/cgroup/{level}/cpu.max", cpu)
            self.write(root, f"static/cgroup/{level}/memory.max", memory)
            self.write(root, f"static/cgroup/{level}/pids.max", pids)

        sample_values = (
            {
                "name": "000000",
                "epoch": 1786597200,
                "rss": 3145728,
                "swap": 65536,
                "threads": 150,
                "majflt": 4,
                "utime": 100,
                "stime": 50,
                "system": "cpu 100 0 100 800 0 0 0 0 0 0\n",
                "read": 1000,
                "write": 4000,
                "fds": "0\n1\n2\n",
                "conntrack": 950,
                "out": 900,
                "retrans": 10,
                "overflow": 2,
                "drops": 1,
                "throttle": 500,
                "oom": 0,
                "oom_kill": 0,
                "local_current": 40,
                "parent_current": 95,
                "local_events": 2,
                "hierarchical_events": 10,
                "psi_cpu": 1000,
                "psi_mem_some": 2000,
                "psi_mem_full": 200,
                "psi_io_some": 3000,
                "psi_io_full": 300,
                "ygc": 7,
                "fgc": 2,
                "gct": "1.250",
                "request": 100,
                "errors": 1,
                "processing": 1000,
                "busy": 90,
                "free": GIB,
                "ss": "ESTAB 0 0 127.0.0.1:8080 127.0.0.1:50000 users:((\"java\",pid=4242,fd=10))\n",
            },
            {
                "name": "000001",
                "epoch": 1786597210,
                "rss": 4194304,
                "swap": 131072,
                "threads": 160,
                "majflt": 7,
                "utime": 150,
                "stime": 70,
                "system": "cpu 120 0 130 940 0 0 0 0 0 10\n",
                "read": 1500,
                "write": 5000,
                "fds": "0\n1\n2\n3\n",
                "conntrack": 960,
                "out": 1000,
                "retrans": 15,
                "overflow": 4,
                "drops": 3,
                "throttle": 1500,
                "oom": 1,
                "oom_kill": 1,
                "local_current": 50,
                "parent_current": 95,
                "local_events": 3,
                "hierarchical_events": 14,
                "psi_cpu": 1100,
                "psi_mem_some": 2200,
                "psi_mem_full": 250,
                "psi_io_some": 3300,
                "psi_io_full": 400,
                "ygc": 9,
                "fgc": 3,
                "gct": "1.500",
                "request": 150,
                "errors": 2,
                "processing": 1600,
                "busy": 95,
                "free": 512 * 1024**2,
                "ss": "ESTAB 0 0 127.0.0.1:8080 127.0.0.1:50000 users:((\"java\",pid=4242,fd=10))\n"
                "ESTAB 0 0 127.0.0.1:8080 127.0.0.1:50001 users:((\"java\",pid=4242,fd=11))\n",
            },
        )
        for item in sample_values:
            prefix = f"samples/{item['name']}"
            self.write(root, f"{prefix}/epoch.txt", f"{item['epoch']}\n")
            self.write(
                root,
                f"{prefix}/target/status",
                f"Name:\tjava\nVmRSS:\t{item['rss']} kB\n"
                f"VmSwap:\t{item['swap']} kB\nThreads:\t{item['threads']}\n",
            )
            self.write(
                root,
                f"{prefix}/target/stat",
                f"4242 (java worker) S 1 1 1 0 -1 0 10 0 {item['majflt']} 0 "
                f"{item['utime']} {item['stime']} 0 0 20 0 {item['threads']} 0 9000 0\n",
            )
            self.write(
                root,
                f"{prefix}/target/io",
                f"read_bytes: {item['read']}\nwrite_bytes: {item['write']}\n",
            )
            self.write(root, f"{prefix}/target/fd-names.txt", item["fds"])
            self.write(root, f"{prefix}/host/proc-stat", item["system"])
            self.write(
                root,
                f"{prefix}/host/proc-meminfo",
                "MemTotal: 8388608 kB\nMemAvailable: 2097152 kB\n",
            )
            self.write(root, f"{prefix}/net/conntrack-count", f"{item['conntrack']}\n")
            self.write(
                root,
                f"{prefix}/net/snmp",
                "Tcp: InSegs OutSegs RetransSegs\n"
                f"Tcp: 1000 {item['out']} {item['retrans']}\n",
            )
            self.write(
                root,
                f"{prefix}/net/netstat",
                "TcpExt: ListenOverflows ListenDrops\n"
                f"TcpExt: {item['overflow']} {item['drops']}\n",
            )
            self.write(root, f"{prefix}/net/ss-target.txt", item["ss"])
            leaf = f"{prefix}/cgroup/v2/000-leaf"
            parent = f"{prefix}/cgroup/v2/001-parent"
            self.write(root, f"{leaf}/cpu.stat", f"throttled_usec {item['throttle']}\n")
            self.write(root, f"{leaf}/memory.events", f"oom {item['oom']}\noom_kill {item['oom_kill']}\n")
            self.write(root, f"{leaf}/pids.current", f"{item['local_current']}\n")
            self.write(root, f"{leaf}/pids.max", "100\n")
            self.write(root, f"{leaf}/pids.events.local", f"max {item['local_events']}\n")
            self.write(root, f"{leaf}/pids.events", f"max {item['hierarchical_events']}\n")
            self.write(root, f"{parent}/pids.current", f"{item['parent_current']}\n")
            self.write(root, f"{parent}/pids.max", "100\n")
            self.write(root, f"{leaf}/cpu.pressure", f"some avg10=0 total={item['psi_cpu']}\n")
            self.write(
                root,
                f"{leaf}/memory.pressure",
                f"some avg10=0 total={item['psi_mem_some']}\n"
                f"full avg10=0 total={item['psi_mem_full']}\n",
            )
            self.write(
                root,
                f"{leaf}/io.pressure",
                f"some avg10=0 total={item['psi_io_some']}\n"
                f"full avg10=0 total={item['psi_io_full']}\n",
            )
            self.write(
                root,
                f"{prefix}/jvm/jstat-gcutil.txt",
                f"FGC S0 S1 YGC GCT\n{item['fgc']} 0 0 {item['ygc']} {item['gct']}\n",
            )
            total = 4 * GIB
            self.write(
                root,
                f"{prefix}/tomcat/manager-status.xml",
                f"<status><jvm><memory free=\"{item['free']}\" total=\"{total}\"/></jvm>"
                f"<connector name=\"http-nio-8080\"><threadInfo maxThreads=\"100\" currentThreadsBusy=\"{item['busy']}\"/>"
                f"<requestInfo requestCount=\"{item['request']}\" errorCount=\"{item['errors']}\" processingTime=\"{item['processing']}\"/>"
                "</connector></status>",
            )
        return root


class RawStaticInputTests(RawBundleFixtureMixin, unittest.TestCase):
    def test_static_bundle_restores_os_jvm_tomcat_and_limit_facts(self):
        with TemporaryDirectory() as directory:
            root = self.make_static_bundle(Path(directory))

            snapshot = load_raw_snapshot(root)

        self.assertEqual(snapshot.metadata["pid"], "4242")
        self.assertEqual(
            snapshot.metadata["os_pretty_name"],
            "Red Hat Enterprise Linux 9.4 (Plow)",
        )
        self.assertEqual(snapshot.metadata["kernel_release"], "5.14.0-427.el9.x86_64")
        self.assertEqual(snapshot.metadata["architecture"], "x86_64")
        self.assertEqual(snapshot.metadata["tomcat_version"], "9.0.120")
        self.assertEqual(snapshot.effective_cpu_cores, 4.0)
        self.assertEqual(snapshot.effective_memory_bytes, 8 * GIB)
        self.assertEqual(snapshot.xms_bytes, GIB)
        self.assertEqual(snapshot.xmx_bytes, 3 * GIB)
        self.assertEqual(snapshot.thread_stack_bytes, 1024**2)
        self.assertEqual(snapshot.heap_used_peak_bytes, 2 * GIB)
        self.assertEqual((snapshot.fd_soft_limit, snapshot.fd_hard_limit), (4096, 8192))
        self.assertEqual((snapshot.process_limit_soft, snapshot.process_limit_hard), (512, 1024))
        self.assertEqual(snapshot.somaxconn, 4096)
        self.assertEqual(snapshot.tcp_max_syn_backlog, 2048)
        self.assertEqual(snapshot.conntrack_max, 1000)
        self.assertEqual(snapshot.fd_peak, 3)
        self.assertEqual(snapshot.process_thread_peak, 150)
        self.assertEqual(snapshot.rss_peak_bytes, 3 * GIB)
        self.assertIsNotNone(snapshot.tomcat)
        connector = snapshot.tomcat.connectors[0]
        self.assertEqual(connector.effective_max_threads, 320)
        self.assertEqual(connector.max_connections, 5000)
        self.assertEqual(connector.accept_count, 300)

    def test_raw_secrets_never_enter_text_or_json_reports(self):
        secrets = (
            "xml-comment-supersecret",
            "cmdline-supersecret",
            "bundle-supersecret",
            "jdbc-secret",
        )
        with TemporaryDirectory() as directory:
            snapshot = load_raw_snapshot(self.make_static_bundle(Path(directory)))
            findings = evaluate(snapshot)
            outputs = (
                render_text(snapshot, findings),
                render_json(snapshot, findings),
                "\n".join(snapshot.tomcat.warnings),
            )

        for secret in secrets:
            for output in outputs:
                self.assertNotIn(secret, output)


class RawLinuxParserTests(unittest.TestCase):
    def test_proc_stat_uses_the_final_command_parenthesis(self):
        parsed = parse_proc_pid_stat(
            "42 (java ) worker) S 1 1 1 0 -1 0 10 0 4 0 "
            "100 50 0 0 20 0 100 0 9000 0\n"
        )

        self.assertEqual(parsed["major_faults"], 4)
        self.assertEqual(parsed["process_ticks"], 150)
        self.assertEqual(parsed["threads"], 100)
        self.assertEqual(parsed["start_time_ticks"], 9000)

    def test_truncated_or_malformed_proc_stat_is_unknown(self):
        self.assertEqual(parse_proc_pid_stat("42 (java) S 1 2\n"), {})
        self.assertEqual(parse_proc_pid_stat("not-a-stat-line\n"), {})

    def test_proc_io_and_system_ticks_use_named_raw_fields(self):
        self.assertEqual(
            parse_proc_io(
                "rchar: 9\nwchar: 8\nread_bytes: 1000\nwrite_bytes: 4000\n"
            ),
            {"read_bytes": 1000, "write_bytes": 4000},
        )
        self.assertEqual(
            parse_system_ticks(
                "cpu  100 2 50 800 4 5 6 7 8 9\n"
                "cpu0 50 1 25 400 2 2 3 3 4 4\n"
            ),
            991,
        )
        self.assertIsNone(parse_system_ticks("intr 100\n"))

    def test_psi_returns_some_and_full_totals_without_using_averages(self):
        self.assertEqual(
            parse_psi(
                "some avg10=99.00 avg60=50.00 avg300=1.00 total=1234\n"
                "full avg10=0.00 avg60=0.00 avg300=0.00 total=45\n"
            ),
            {"some": 1234, "full": 45},
        )
        self.assertEqual(parse_psi("some avg10=1.00\n"), {})

    def test_protocol_table_pairs_headers_with_the_matching_value_row(self):
        self.assertEqual(
            parse_protocol_table(
                "Ip: Forwarding DefaultTTL\nIp: 2 64\n"
                "Tcp: InSegs OutSegs RetransSegs\nTcp: 1000 900 10\n",
                "Tcp",
            ),
            {"InSegs": 1000, "OutSegs": 900, "RetransSegs": 10},
        )
        self.assertEqual(
            parse_protocol_table(
                "TcpExt: ListenDrops ListenOverflows\nTcpExt: 1 2\n",
                "TcpExt",
            ),
            {"ListenDrops": 1, "ListenOverflows": 2},
        )

    def test_jstat_parser_uses_headers_instead_of_fixed_columns(self):
        self.assertEqual(
            parse_jstat_gcutil(
                "FGC S0 S1 YGC GCT\n2 0.00 0.00 7 1.250\n"
            ),
            {"young_gc": 7, "full_gc": 2, "gc_time_ms": 1250.0},
        )
        self.assertEqual(parse_jstat_gcutil("YGC FGC\n7 2\n"), {})

    def test_line_counter_distinguishes_missing_from_empty(self):
        self.assertIsNone(count_nonempty_lines(None))
        self.assertEqual(count_nonempty_lines(""), 0)
        self.assertEqual(count_nonempty_lines("0\n1\n\n2\n"), 3)


class RawCgroupTests(RawBundleFixtureMixin, unittest.TestCase):
    def test_layout_rejects_backslash_paths_instead_of_normalizing_them(self):
        with TemporaryDirectory() as directory:
            root = self.make_static_bundle(Path(directory))
            self.write(
                root,
                "static/cgroup/layout.tsv",
                "version\tcontroller\tlevel\tpath\n"
                "v2\tunified\t0\tv2\\000-leaf\n",
            )
            self.write(root, "static/cgroup/v2/000-leaf/pids.max", "7\n")

            snapshot = load_raw_snapshot(root)

        self.assertIsNone(snapshot.cgroup_pids_limit)

    @unittest.skipIf(os.name == "nt", "backslash traversal is Linux-specific")
    def test_layout_path_cannot_escape_the_bundle_cgroup_directory(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            root = self.make_static_bundle(base / "facts")
            (root / "static/cgroup/v2").mkdir(parents=True)
            self.write(base, "outside/pids.max", "7\n")
            self.write(
                root,
                "static/cgroup/layout.tsv",
                "version\tcontroller\tlevel\tpath\n"
                "v2\tunified\t0\tv2\\..\\..\\..\\..\\outside\n",
            )

            snapshot = load_raw_snapshot(root)

        self.assertIsNone(snapshot.cgroup_pids_limit)

    def test_v2_uses_tightest_limits_and_keeps_pids_evidence_attributed(self):
        with TemporaryDirectory() as directory:
            snapshot = load_raw_snapshot(
                self.write_v2_dynamic_bundle(Path(directory))
            )

        self.assertEqual(snapshot.effective_cpu_cores, 2.0)
        self.assertEqual(snapshot.effective_memory_bytes, 4 * GIB)
        self.assertEqual(snapshot.cgroup_pids_limit, 100)
        self.assertEqual(snapshot.cgroup_pids_constrained_current, 95)
        self.assertEqual(snapshot.cgroup_pids_constrained_limit, 100)
        self.assertEqual(snapshot.cgroup_pids_utilization_peak, 0.95)
        self.assertEqual(snapshot.cgroup_pids_events_delta, 1)
        self.assertEqual(snapshot.cgroup_pids_hierarchical_events_delta, 4)
        finding = {item.id: item for item in evaluate(snapshot)}[
            "OS-THREAD-LIMIT-001"
        ]
        self.assertEqual((finding.status, finding.confidence), ("CONFIRMED", "HIGH"))

    def test_v1_ancestor_limits_and_leaf_events_are_normalized(self):
        with TemporaryDirectory() as directory:
            root = self.make_static_bundle(Path(directory))
            self.set_manifest_values(root, successful_samples=2, sample_requested_seconds=10)
            self.write(
                root,
                "static/cgroup/layout.tsv",
                "version\tcontroller\tlevel\tpath\n"
                "v1\tcpu\t0\tv1/cpu/000-leaf\n"
                "v1\tcpu\t1\tv1/cpu/001-parent\n"
                "v1\tmemory\t0\tv1/memory/000-leaf\n"
                "v1\tmemory\t1\tv1/memory/001-parent\n"
                "v1\tpids\t0\tv1/pids/000-leaf\n"
                "v1\tpids\t1\tv1/pids/001-parent\n",
            )
            for path, payload in (
                ("v1/cpu/000-leaf/cpu.cfs_quota_us", "400000\n"),
                ("v1/cpu/000-leaf/cpu.cfs_period_us", "100000\n"),
                ("v1/cpu/001-parent/cpu.cfs_quota_us", "150000\n"),
                ("v1/cpu/001-parent/cpu.cfs_period_us", "100000\n"),
                ("v1/memory/000-leaf/memory.limit_in_bytes", f"{8 * GIB}\n"),
                ("v1/memory/001-parent/memory.limit_in_bytes", f"{3 * GIB}\n"),
                ("v1/pids/000-leaf/pids.max", "200\n"),
                ("v1/pids/001-parent/pids.max", "100\n"),
            ):
                self.write(root, f"static/cgroup/{path}", payload)
            for index, epoch, leaf_current, parent_current, events, throttle, failcnt, oom_kill in (
                (0, 1786597200, 40, 90, 2, 1_000_000, 7, 0),
                (1, 1786597210, 50, 95, 3, 3_000_000, 9, 1),
            ):
                prefix = f"samples/{index:06d}"
                self.write(root, f"{prefix}/epoch.txt", f"{epoch}\n")
                self.write(
                    root,
                    f"{prefix}/cgroup/v1/pids/000-leaf/pids.current",
                    f"{leaf_current}\n",
                )
                self.write(root, f"{prefix}/cgroup/v1/pids/000-leaf/pids.max", "200\n")
                self.write(
                    root,
                    f"{prefix}/cgroup/v1/pids/000-leaf/pids.events",
                    f"max {events}\n",
                )
                self.write(
                    root,
                    f"{prefix}/cgroup/v1/pids/001-parent/pids.current",
                    f"{parent_current}\n",
                )
                self.write(root, f"{prefix}/cgroup/v1/pids/001-parent/pids.max", "100\n")
                self.write(
                    root,
                    f"{prefix}/cgroup/v1/cpu/000-leaf/cpu.stat",
                    f"throttled_time {throttle}\n",
                )
                self.write(
                    root,
                    f"{prefix}/cgroup/v1/memory/000-leaf/memory.failcnt",
                    f"{failcnt}\n",
                )
                self.write(
                    root,
                    f"{prefix}/cgroup/v1/memory/000-leaf/memory.oom_control",
                    f"oom_kill_disable 0\nunder_oom 0\noom_kill {oom_kill}\n",
                )

            snapshot = load_raw_snapshot(root)

        self.assertEqual(snapshot.effective_cpu_cores, 1.5)
        self.assertEqual(snapshot.effective_memory_bytes, 3 * GIB)
        self.assertEqual(snapshot.cgroup_pids_limit, 100)
        self.assertEqual(snapshot.cgroup_pids_constrained_current, 95)
        self.assertEqual(snapshot.cgroup_pids_constrained_limit, 100)
        self.assertEqual(snapshot.cgroup_pids_events_delta, 1)
        self.assertIsNone(snapshot.cgroup_pids_hierarchical_events_delta)
        self.assertEqual(snapshot.cgroup_throttled_usec_delta, 2000)
        self.assertEqual(snapshot.cgroup_memory_limit_fail_delta, 2)
        self.assertEqual(snapshot.cgroup_oom_kill_delta, 1)
        memory_finding = {item.id: item for item in evaluate(snapshot)}["OS-MEM-001"]
        self.assertEqual(
            (memory_finding.status, memory_finding.confidence),
            ("CONFIRMED", "HIGH"),
        )


class RawDynamicInputTests(RawBundleFixtureMixin, unittest.TestCase):
    def test_raw_samples_restore_peaks_and_monotonic_deltas(self):
        with TemporaryDirectory() as directory:
            snapshot = load_raw_snapshot(
                self.write_v2_dynamic_bundle(Path(directory))
            )

        self.assertEqual(snapshot.sample_duration_seconds, 10.0)
        self.assertEqual(snapshot.fd_peak, 4)
        self.assertEqual(snapshot.process_thread_peak, 160)
        self.assertEqual(snapshot.rss_peak_bytes, 4 * GIB)
        self.assertEqual(snapshot.process_swap_peak_bytes, 128 * 1024**2)
        self.assertEqual(snapshot.major_fault_delta, 3)
        self.assertEqual(snapshot.process_read_bytes_delta, 500)
        self.assertEqual(snapshot.process_write_bytes_delta, 1000)
        self.assertEqual(snapshot.conntrack_peak, 960)
        self.assertEqual(snapshot.tcp_out_segs_delta, 100)
        self.assertEqual(snapshot.tcp_retrans_segs_delta, 5)
        self.assertEqual(snapshot.listen_overflows_delta, 2)
        self.assertEqual(snapshot.listen_drops_delta, 2)
        self.assertEqual(snapshot.cgroup_throttled_usec_delta, 1000)
        self.assertEqual(snapshot.cgroup_oom_delta, 1)
        self.assertEqual(snapshot.cgroup_oom_kill_delta, 1)
        self.assertEqual(snapshot.cpu_psi_some_delta_us, 100)
        self.assertEqual(snapshot.memory_psi_some_delta_us, 200)
        self.assertEqual(snapshot.memory_psi_full_delta_us, 50)
        self.assertEqual(snapshot.io_psi_some_delta_us, 300)
        self.assertEqual(snapshot.io_psi_full_delta_us, 100)
        self.assertEqual(snapshot.young_gc_delta, 2)
        self.assertEqual(snapshot.full_gc_delta, 1)
        self.assertEqual(snapshot.gc_time_ms_delta, 250.0)
        self.assertEqual(snapshot.active_connections_peak, 2)
        self.assertEqual(snapshot.thread_busy_samples, [90, 95])
        self.assertEqual(snapshot.thread_max_samples, [100, 100])
        self.assertEqual(snapshot.runtime_connector_names, ["http-nio-8080"])
        self.assertEqual(snapshot.request_count_delta, 50)
        self.assertEqual(snapshot.error_count_delta, 1)
        self.assertEqual(snapshot.processing_time_ms_delta, 600)
        self.assertEqual(snapshot.heap_used_peak_bytes, 7 * GIB // 2)
        self.assertEqual(len(snapshot.process_cpu_percent_samples), 1)
        self.assertAlmostEqual(snapshot.process_cpu_percent_samples[0], 140.0)

    def test_counter_reset_is_unknown_not_negative(self):
        with TemporaryDirectory() as directory:
            root = self.write_v2_dynamic_bundle(Path(directory))
            self.write(
                root,
                "samples/000001/net/snmp",
                "Tcp: InSegs OutSegs RetransSegs\nTcp: 1000 5 1\n",
            )

            snapshot = load_raw_snapshot(root)

        self.assertIsNone(snapshot.tcp_out_segs_delta)
        self.assertIsNone(snapshot.tcp_retrans_segs_delta)


if __name__ == "__main__":
    unittest.main()
