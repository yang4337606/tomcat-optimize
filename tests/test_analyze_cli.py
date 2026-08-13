from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import tarfile
import unittest

from tests.test_raw_input import RawBundleFixtureMixin
from tomcat_analyze import main


class AnalyzerRawInputCliTests(RawBundleFixtureMixin, unittest.TestCase):
    def invoke(self, arguments):
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(arguments)
        return code, stdout.getvalue(), stderr.getvalue()

    def make_archive(self, bundle_root: Path, archive_path: Path) -> Path:
        with tarfile.open(archive_path, "w:gz") as archive:
            archive.add(bundle_root, arcname="tomcat-facts-v1")
        return archive_path

    def test_raw_input_requires_output(self):
        with TemporaryDirectory() as directory:
            root = self.make_static_bundle(Path(directory) / "facts")

            code, _, error = self.invoke(["--input", str(root)])

        self.assertEqual(code, 2)
        self.assertIn("--input", error)
        self.assertIn("--output", error)

    def test_raw_and_legacy_inputs_are_mutually_exclusive(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            raw = self.make_static_bundle(base / "raw")
            legacy = base / "legacy"
            legacy.mkdir()

            code, _, error = self.invoke(
                [
                    "--input",
                    str(raw),
                    "--input-dir",
                    str(legacy),
                    "--output",
                    "-",
                ]
            )

        self.assertEqual(code, 2)
        self.assertIn("mutually exclusive", error)

    def test_directory_and_archive_render_identical_json(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            raw = self.make_static_bundle(base / "raw")
            archive = self.make_archive(raw, base / "facts.tar.gz")

            directory_result = self.invoke(
                ["--input", str(raw), "--output", "-", "--format", "json"]
            )
            archive_result = self.invoke(
                ["--input", str(archive), "--output", "-", "--format", "json"]
            )

        self.assertEqual(directory_result[0], 0)
        self.assertEqual(archive_result[0], 0)
        self.assertEqual(directory_result[1], archive_result[1])
        self.assertEqual(directory_result[2], "")
        self.assertEqual(archive_result[2], "")

    def test_invalid_archive_returns_safe_error(self):
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "private-secret.tar.gz"
            archive.write_bytes(b"not a gzip archive bundle-supersecret")

            code, output, error = self.invoke(
                ["--input", str(archive), "--output", "-"]
            )

        self.assertEqual(code, 2)
        self.assertEqual(output, "")
        self.assertIn("bundle", error.lower())
        self.assertNotIn("bundle-supersecret", error)
        self.assertNotIn("Traceback", error)

    def test_existing_report_is_not_overwritten(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            raw = self.make_static_bundle(base / "raw")
            report = base / "report.txt"
            report.write_text("preserve-me", encoding="utf-8")

            code, _, error = self.invoke(
                ["--input", str(raw), "--output", str(report)]
            )

            preserved = report.read_text(encoding="utf-8")

        self.assertEqual(code, 2)
        self.assertEqual(preserved, "preserve-me")
        self.assertIn("already exists", error)

    def test_raw_input_can_publish_a_new_private_report(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            raw = self.make_static_bundle(base / "raw")
            report = base / "report.txt"

            code, output, error = self.invoke(
                ["--input", str(raw), "--output", str(report)]
            )

            content = report.read_text(encoding="utf-8")

        self.assertEqual(code, 0)
        self.assertEqual(output, "")
        self.assertEqual(error, "")
        self.assertIn("Tomcat Performance Diagnosis", content)
        self.assertNotIn("bundle-supersecret", content)


if __name__ == "__main__":
    unittest.main()
