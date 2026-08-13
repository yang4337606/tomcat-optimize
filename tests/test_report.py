import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tomcat_analyze import main
from tomcat_diag.input import load_snapshot
from tomcat_diag.model import Finding, Snapshot
from tomcat_diag.report import render_json, render_text
from tomcat_diag.rules import evaluate


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = Snapshot(
            metadata={
                "pid": "123",
                "os_pretty_name": "Rocky Linux 9.7 (Blue Onyx)",
                "kernel_release": "5.14.0-test.el9.x86_64",
                "architecture": "x86_64",
                "tomcat_version": "11.0.24",
                "catalina_home": "/opt/private/customer-a/tomcat",
                "catalina_base": "/srv/tomcat/app",
                "sample_started_at": "2026-08-12T14:00:00+08:00",
                "sample_ended_at": "2026-08-12T14:01:00+08:00",
                "successful_samples": "12",
                "failed_samples": "0",
            }
        )
        self.findings = [
            Finding(
                id="OS-FD-001",
                component="OS",
                status="CONFIRMED",
                severity="HIGH",
                confidence="HIGH",
                title="FD password=secret123",
                evidence="peak 950 / 1000; jdbc:mysql://alice:hunter2@db/app",
                impact="new files may fail",
                recommendation="measure again Authorization: Bearer abc.def",
                validation="peak below 70%",
            ),
            Finding(
                id="TC-THREAD-001",
                component="Tomcat",
                status="UNKNOWN",
                severity="INFO",
                confidence="LOW",
                title="线程池",
                evidence="缺少运行数据",
                impact="无法判断",
                recommendation="采样",
                validation="复测",
            ),
        ]

    def test_text_and_json_contain_same_finding_ids(self):
        text_report = render_text(self.snapshot, self.findings)
        json_report = json.loads(render_json(self.snapshot, self.findings))

        text_ids = [finding.id for finding in self.findings if finding.id in text_report]
        json_ids = [finding["id"] for finding in json_report["findings"]]

        self.assertEqual(text_ids, json_ids)

    def test_reports_redact_secrets_and_show_read_only_banner(self):
        reports = (
            render_text(self.snapshot, self.findings),
            render_json(self.snapshot, self.findings),
        )

        for report in reports:
            self.assertNotIn("secret123", report)
            self.assertNotIn("hunter2", report)
            self.assertNotIn("abc.def", report)
            self.assertIn("READ-ONLY", report)
            self.assertIn("[REDACTED]", report)

    def test_unknown_is_counted_separately_from_ok(self):
        report = json.loads(render_json(self.snapshot, self.findings))

        self.assertEqual(report["summary"]["UNKNOWN"], 1)
        self.assertEqual(report["summary"]["OK"], 0)

    def test_text_target_includes_detected_tomcat_version(self):
        report = render_text(self.snapshot, self.findings)

        self.assertIn("tomcat_version: 11.0.24", report)
        self.assertIn("os_pretty_name: Rocky Linux 9.7 (Blue Onyx)", report)
        self.assertIn("kernel_release: 5.14.0-test.el9.x86_64", report)
        self.assertIn("architecture: x86_64", report)

    def test_reports_redact_source_paths_but_keep_safe_target_metadata(self):
        text_report = render_text(self.snapshot, self.findings)
        json_report = json.loads(render_json(self.snapshot, self.findings))

        for secret_path in (
            "/opt/private/customer-a/tomcat",
            "/srv/tomcat/app",
        ):
            self.assertNotIn(secret_path, text_report)
            self.assertNotIn(secret_path, json.dumps(json_report, ensure_ascii=False))
        self.assertEqual(json_report["target"]["catalina_home"], "[REDACTED]")
        self.assertEqual(json_report["target"]["catalina_base"], "[REDACTED]")
        self.assertIn("pid: 123", text_report)

    def test_analyzer_can_render_to_stdout_for_secure_shell_publication(self):
        with TemporaryDirectory() as directory:
            input_dir = Path(directory)
            (input_dir / "metadata.tsv").write_text(
                "catalina_home\t/opt/tomcat\n", encoding="utf-8"
            )
            output = StringIO()

            with redirect_stdout(output):
                exit_code = main(
                    ["--input-dir", str(input_dir), "--output", "-", "--format", "json"]
                )

        self.assertEqual(exit_code, 0)
        payload = json.loads(output.getvalue())
        self.assertIn("findings", payload)
        self.assertIn("READ-ONLY", payload["read_only"])

    def test_analyzer_filters_jvm_system_properties_without_echoing_unrelated_secrets(self):
        with TemporaryDirectory() as directory:
            server_xml = Path(directory) / "server.xml"
            server_xml.write_text(
                """<Server><Service name="Catalina">
                <Connector port="${http.port:-8080}"
                    maxConnections="${connection.limit}"
                    keystorePass="${tls.password}" />
                </Service></Server>""",
                encoding="utf-8",
            )
            stdin = StringIO(
                "123:\nhttp.port=18080\nconnection.limit=4096\n"
                "tls.password=top-secret\nunrelated.token=hidden\n"
            )
            output = StringIO()

            from unittest.mock import patch

            with patch("sys.stdin", stdin), redirect_stdout(output):
                exit_code = main(
                    ["--filter-system-properties", "--server-xml", str(server_xml)]
                )

        self.assertEqual(exit_code, 0)
        self.assertEqual(
            set(output.getvalue().splitlines()),
            {"connection.limit\t4096", "http.port\t18080"},
        )
        self.assertNotIn("top-secret", output.getvalue())
        self.assertNotIn("hidden", output.getvalue())

    def test_referenced_invalid_property_cannot_leak_to_text_or_json_report(self):
        secret = "supersecret"
        with TemporaryDirectory() as directory:
            input_dir = Path(directory)
            (input_dir / "metadata.tsv").write_text(
                "tomcat_version\t11.0.24\n", encoding="utf-8"
            )
            (input_dir / "server.xml").write_text(
                """<Server><Service name="Catalina">
                <Connector port="8080" maxConnections="${connection.limit}" />
                </Service></Server>""",
                encoding="utf-8",
            )
            # This models a hostile or accidentally sensitive value arriving
            # after collection; report rendering must remain safe on its own.
            (input_dir / "jvm_properties.tsv").write_text(
                f"connection.limit\t{secret}\n", encoding="utf-8"
            )

            snapshot = load_snapshot(input_dir)
            findings = evaluate(snapshot)
            reports = render_text(snapshot, findings), render_json(snapshot, findings)

        for report in reports:
            self.assertNotIn(secret, report)
            self.assertIn("invalid integer maxConnections", report)


if __name__ == "__main__":
    unittest.main()
