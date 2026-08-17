from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
import base64
import os
import threading
import unittest

from tomcat_analyze import main
from tomcat_diag.status import (
    fetch_status_xml,
    format_status_lines,
    format_status_tsv,
    parse_status_xml,
    read_password_file,
    validate_status_url,
)


FIXTURES = Path(__file__).parent / "fixtures"


class StatusTests(unittest.TestCase):
    def test_selects_most_saturated_connector_and_sums_request_counters(self):
        sample = parse_status_xml((FIXTURES / "status.xml").read_bytes())

        self.assertEqual(sample.connector_name, "https-jsse-nio-8443")
        self.assertEqual(sample.thread_busy, 95)
        self.assertEqual(
            format_status_tsv(sample),
            "https-jsse-nio-8443\t95\t100\t2000\t20\t200000\t500000000",
        )
        self.assertEqual(sample.thread_max, 100)
        self.assertEqual(sample.request_count, 2000)
        self.assertEqual(sample.error_count, 20)
        self.assertEqual(sample.processing_time_ms, 200000)

    def test_malformed_numeric_attributes_are_ignored_not_zeroed(self):
        sample = parse_status_xml(
            b'<status><connector name="bad"><threadInfo maxThreads="x" currentThreadsBusy="9" /></connector></status>'
        )

        self.assertIsNone(sample.thread_busy)
        self.assertIsNone(sample.thread_max)
        self.assertEqual(sample.warnings, ["connector bad has invalid thread metrics"])

    def test_oversized_numeric_attributes_are_ignored_without_bigint_conversion(self):
        oversized = b"9" * 10_000
        sample = parse_status_xml(
            b'<status><connector name="bad"><threadInfo maxThreads="'
            + oversized
            + b'" currentThreadsBusy="1" /></connector></status>'
        )

        self.assertIsNone(sample.thread_busy)
        self.assertIsNone(sample.thread_max)
        self.assertEqual(sample.warnings, ["connector bad has invalid thread metrics"])

    def test_negative_status_metrics_are_not_evidence(self):
        sample = parse_status_xml(
            b'<status><jvm><memory total="-1" free="-2" /></jvm>'
            b'<connector name="bad"><threadInfo maxThreads="10" currentThreadsBusy="-1" />'
            b'<requestInfo requestCount="-3" errorCount="-2" processingTime="-1" />'
            b'</connector></status>'
        )

        self.assertIsNone(sample.thread_busy)
        self.assertIsNone(sample.thread_max)
        self.assertIsNone(sample.request_count)
        self.assertIsNone(sample.error_count)
        self.assertIsNone(sample.processing_time_ms)
        self.assertIsNone(sample.heap_used_bytes)
        self.assertEqual(
            sample.warnings,
            [
                "status memory metrics are invalid",
                "connector bad has invalid thread metrics",
                "connector bad has invalid request metrics",
            ],
        )

    def test_busy_above_runtime_max_is_kept_as_saturation_evidence(self):
        sample = parse_status_xml(
            b'<status><connector name="dynamic"><threadInfo maxThreads="10" '
            b'currentThreadsBusy="11" /></connector></status>'
        )

        self.assertEqual((sample.thread_busy, sample.thread_max), (11, 10))
        self.assertEqual(sample.warnings, [])

    def test_line_record_preserves_leading_internal_and_trailing_empty_fields(self):
        leading_and_trailing = parse_status_xml(
            b'<status><connector name="no-threads"><requestInfo requestCount="123" errorCount="4" processingTime="567" /></connector></status>'
        )
        internal = parse_status_xml(
            b'<status><jvm><memory total="1000" free="100" /></jvm><connector name="http-nio-8080"><threadInfo maxThreads="10" currentThreadsBusy="5" /></connector></status>'
        )

        self.assertEqual(
            format_status_lines(leading_and_trailing).splitlines(),
            [
                "connector_name=",
                "thread_busy=",
                "thread_max=",
                "request_count=123",
                "error_count=4",
                "processing_time_ms=567",
                "heap_used_bytes=",
            ],
        )
        self.assertEqual(
            format_status_lines(internal).splitlines(),
            [
                "connector_name=http-nio-8080",
                "thread_busy=5",
                "thread_max=10",
                "request_count=",
                "error_count=",
                "processing_time_ms=",
                "heap_used_bytes=900",
            ],
        )

    def test_url_rejects_embedded_credentials_and_non_http_schemes(self):
        for url in (
            "http://alice:secret@127.0.0.1/manager/status?XML=true",
            "http://192.0.2.10/manager/status?XML=true",
            "file:///etc/passwd",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_status_url(url)

        self.assertEqual(
            validate_status_url("http://127.0.0.1:8080/manager/status?XML=true"),
            "http://127.0.0.1:8080/manager/status?XML=true",
        )

    def test_url_rejects_fragments_that_are_not_sent_to_the_server(self):
        with self.assertRaises(ValueError):
            validate_status_url("http://127.0.0.1:8080/status?XML=true#ignored")

    def test_password_file_is_trimmed_and_size_bounded(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "password"
            path.write_text("secret123\n", encoding="utf-8")
            os.chmod(path, 0o600)

            value = read_password_file(path)

        self.assertEqual(value, "secret123")

    def test_fetches_real_local_status_endpoint_with_password_file(self):
        expected_auth = "Basic " + base64.b64encode(b"monitor:secret123").decode("ascii")
        payload = (FIXTURES / "status.xml").read_bytes()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.headers.get("Authorization") != expected_auth:
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with TemporaryDirectory() as directory:
                password_file = Path(directory) / "password"
                password_file.write_text("secret123\n", encoding="utf-8")
                os.chmod(password_file, 0o600)

                sample = fetch_status_xml(
                    f"http://127.0.0.1:{server.server_port}/status?XML=true",
                    username="monitor",
                    password_file=password_file,
                )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.assertEqual(sample.thread_busy, 95)

    def test_authenticated_status_fetch_does_not_follow_redirects(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/redirected")
                self.end_headers()

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with TemporaryDirectory() as directory:
                password_file = Path(directory) / "password"
                password_file.write_text("secret123\n", encoding="utf-8")
                os.chmod(password_file, 0o600)
                with self.assertRaises(Exception):
                    fetch_status_xml(
                        f"http://127.0.0.1:{server.server_port}/status?XML=true",
                        username="monitor",
                        password_file=password_file,
                    )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_analyzer_status_mode_does_not_require_report_arguments(self):
        payload = (FIXTURES / "status.xml").read_bytes()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        output = StringIO()
        try:
            with redirect_stdout(output):
                exit_code = main(
                    [
                        "--fetch-status-url",
                        f"http://127.0.0.1:{server.server_port}/status?XML=true",
                    ]
                )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.assertEqual(exit_code, 0)
        self.assertEqual(
            output.getvalue().strip(),
            "https-jsse-nio-8443\t95\t100\t2000\t20\t200000\t500000000",
        )

    @unittest.skipUnless(os.name == "posix", "POSIX permission semantics")
    def test_password_file_rejects_group_or_other_access(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "password"
            path.write_text("secret123\n", encoding="utf-8")
            os.chmod(path, 0o644)

            with self.assertRaises(PermissionError):
                read_password_file(path)


if __name__ == "__main__":
    unittest.main()
