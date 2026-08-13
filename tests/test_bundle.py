from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import tarfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import tomcat_diag.bundle as bundle
from tomcat_diag.bundle import BundleError, open_bundle, validate_bundle_directory


MANIFEST = b"schema\ttomcat-facts-v1\ncollector_version\t1.0.0\n"


class BundleDirectoryTests(unittest.TestCase):
    def test_valid_directory_returns_manifest(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "manifest.tsv").write_bytes(MANIFEST)

            manifest = validate_bundle_directory(root)

            self.assertEqual(manifest["schema"], "tomcat-facts-v1")
            self.assertEqual(manifest["collector_version"], "1.0.0")

    def test_invalid_or_duplicate_manifest_keys_are_rejected(self):
        payloads = (
            b"collector_version\t1.0.0\n",
            b"schema\ttomcat-facts-v2\ncollector_version\t1.0.0\n",
            b"schema\ttomcat-facts-v1\nschema\ttomcat-facts-v1\ncollector_version\t1.0.0\n",
            b"schema\ttomcat-facts-v1\ncollector_version\t1.0.0\nbad key\tvalue\n",
        )
        for payload in payloads:
            with self.subTest(payload=payload), TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "manifest.tsv").write_bytes(payload)

                with self.assertRaises(BundleError):
                    validate_bundle_directory(root)

    @unittest.skipUnless(hasattr(os, "symlink"), "symbolic links unavailable")
    def test_directory_symlink_is_rejected_before_facts_are_read(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "facts"
            outside = Path(directory) / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "manifest.tsv").write_bytes(MANIFEST)
            (outside / "secret").write_text("do-not-read", encoding="utf-8")
            try:
                os.symlink(outside, root / "static", target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"symbolic links unavailable: {exc}")

            with self.assertRaises(BundleError):
                validate_bundle_directory(root)

    def test_directory_member_limit_is_enforced_without_eager_enumeration(self):
        class TooManyEntries:
            def __init__(self):
                self.index = 0

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return False

            def __iter__(self):
                return self

            def __next__(self):
                if self.index > bundle.MAX_MEMBER_COUNT:
                    raise AssertionError("scandir was exhausted past the member limit")
                self.index += 1
                return SimpleNamespace(
                    path=f"/virtual/fact-{self.index}",
                    stat=lambda **_kwargs: SimpleNamespace(
                        st_mode=0o100600,
                        st_size=0,
                    ),
                )

        with TemporaryDirectory() as directory:
            entries = TooManyEntries()
            with patch.object(bundle.os, "scandir", return_value=entries):
                with self.assertRaisesRegex(BundleError, "too many entries"):
                    validate_bundle_directory(Path(directory))

            self.assertEqual(entries.index, bundle.MAX_MEMBER_COUNT + 1)


class BundleArchiveTests(unittest.TestCase):
    def make_archive(self, directory: str, members) -> Path:
        archive_path = Path(directory) / "facts.tar.gz"
        with tarfile.open(archive_path, "w:gz") as archive:
            root = tarfile.TarInfo("tomcat-facts-v1")
            root.type = tarfile.DIRTYPE
            root.mode = 0o700
            archive.addfile(root)
            manifest = tarfile.TarInfo("tomcat-facts-v1/manifest.tsv")
            manifest.size = len(MANIFEST)
            manifest.mode = 0o600
            archive.addfile(manifest, BytesIO(MANIFEST))
            for member, payload in members:
                if payload is not None:
                    member.size = len(payload)
                    archive.addfile(member, BytesIO(payload))
                else:
                    archive.addfile(member)
        return archive_path

    def test_valid_archive_yields_root_and_removes_temporary_directory(self):
        with TemporaryDirectory() as directory:
            fact = tarfile.TarInfo("tomcat-facts-v1/static/host/uname.txt")
            archive = self.make_archive(directory, [(fact, b"6.8.0\n")])

            with open_bundle(archive) as root:
                extracted_parent = root.parent
                self.assertEqual(root.name, "tomcat-facts-v1")
                self.assertEqual(
                    (root / "static/host/uname.txt").read_text(encoding="utf-8"),
                    "6.8.0\n",
                )

            self.assertFalse(extracted_parent.exists())

    def test_archive_validation_does_not_eagerly_enumerate_all_headers(self):
        with TemporaryDirectory() as directory:
            fact = tarfile.TarInfo("tomcat-facts-v1/static/host/uname.txt")
            archive = self.make_archive(directory, [(fact, b"6.8.0\n")])

            with patch.object(
                tarfile.TarFile,
                "getmembers",
                side_effect=AssertionError("eager archive enumeration"),
            ):
                with open_bundle(archive) as root:
                    self.assertEqual(
                        (root / "static/host/uname.txt").read_bytes(),
                        b"6.8.0\n",
                    )

    def test_archive_rejects_path_escape_and_multiple_roots(self):
        names = (
            "../escape",
            "/absolute",
            "tomcat-facts-v1/../../escape",
            "tomcat-facts-v1\\escape",
            "another-root/fact",
        )
        for name in names:
            with self.subTest(name=name), TemporaryDirectory() as directory:
                member = tarfile.TarInfo(name)
                archive = self.make_archive(directory, [(member, b"bad")])

                with self.assertRaises(BundleError):
                    with open_bundle(archive):
                        self.fail("unsafe archive was opened")

    def test_archive_rejects_links_and_special_members(self):
        member_types = (
            tarfile.SYMTYPE,
            tarfile.LNKTYPE,
            tarfile.FIFOTYPE,
            tarfile.CHRTYPE,
            tarfile.BLKTYPE,
        )
        for member_type in member_types:
            with self.subTest(member_type=member_type), TemporaryDirectory() as directory:
                member = tarfile.TarInfo("tomcat-facts-v1/unsafe")
                member.type = member_type
                member.linkname = "../../outside"
                archive = self.make_archive(directory, [(member, None)])

                with self.assertRaises(BundleError):
                    with open_bundle(archive):
                        self.fail("unsafe archive was opened")

    def test_archive_rejects_duplicate_member_names(self):
        with TemporaryDirectory() as directory:
            first = tarfile.TarInfo("tomcat-facts-v1/static/value")
            second = tarfile.TarInfo("tomcat-facts-v1/static/value")
            archive = self.make_archive(
                directory, [(first, b"first"), (second, b"second")]
            )

            with self.assertRaises(BundleError):
                with open_bundle(archive):
                    self.fail("duplicate archive was opened")

    def test_archive_requires_an_explicit_directory_root(self):
        with TemporaryDirectory() as directory:
            archive_path = Path(directory) / "facts.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                manifest = tarfile.TarInfo("tomcat-facts-v1/manifest.tsv")
                manifest.size = len(MANIFEST)
                archive.addfile(manifest, BytesIO(MANIFEST))

            with self.assertRaises(BundleError):
                with open_bundle(archive_path):
                    self.fail("archive without a directory root was opened")

    def test_archive_enforces_compressed_member_count_and_expanded_limits(self):
        cases = (
            ("MAX_ARCHIVE_BYTES", 1, [("one", b"1")]),
            ("MAX_MEMBER_COUNT", 2, [("one", b"1")]),
            ("MAX_MEMBER_BYTES", 3, [("one", b"four")]),
            ("MAX_EXPANDED_BYTES", 5, [("one", b"123"), ("two", b"456")]),
        )
        for constant, limit, facts in cases:
            with self.subTest(constant=constant), TemporaryDirectory() as directory:
                members = [
                    (tarfile.TarInfo(f"tomcat-facts-v1/static/{name}"), payload)
                    for name, payload in facts
                ]
                archive = self.make_archive(directory, members)
                patched_limit = (
                    archive.stat().st_size - 1
                    if constant == "MAX_ARCHIVE_BYTES"
                    else limit
                )

                with patch.object(bundle, constant, patched_limit):
                    with self.assertRaises(BundleError):
                        with open_bundle(archive):
                            self.fail("oversized archive was opened")

    def test_archive_rejects_sparse_metadata(self):
        with TemporaryDirectory() as directory:
            member = tarfile.TarInfo("tomcat-facts-v1/static/sparse")
            member.pax_headers = {"GNU.sparse.map": "0,1"}
            archive = self.make_archive(directory, [(member, b"x")])

            with self.assertRaises(BundleError):
                with open_bundle(archive):
                    self.fail("sparse archive was opened")


if __name__ == "__main__":
    unittest.main()
