import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tomcat_analyze import main
from tomcat_diag.model import Finding, Snapshot
from tomcat_diag.report import render_json, render_text


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = Snapshot(
            metadata={
                "pid": "123",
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


if __name__ == "__main__":
    unittest.main()
