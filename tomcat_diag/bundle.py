"""Validate and open sensitive raw Tomcat diagnostic bundles."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import tempfile
from typing import Dict, Iterator, List, Tuple


SCHEMA_NAME = "tomcat-facts-v1"
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_MEMBER_COUNT = 10_000
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_EXPANDED_BYTES = 512 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
MAX_PATH_BYTES = 4096
MAX_COMPONENT_BYTES = 255

_MANIFEST_KEY = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")


class BundleError(ValueError):
    """The supplied bundle is malformed, unsafe, or unsupported."""


def _path_size(value: str) -> int:
    return len(value.encode("utf-8", errors="surrogatepass"))


def _validate_directory_tree(root: Path) -> None:
    """Reject links, special files, and oversized directory inputs."""

    try:
        root_info = root.lstat()
    except OSError as exc:
        raise BundleError("bundle directory is unavailable") from exc
    if not stat.S_ISDIR(root_info.st_mode) or root.is_symlink():
        raise BundleError("bundle input is not a real directory")

    pending = [root]
    count = 0
    expanded = 0
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    count += 1
                    if count > MAX_MEMBER_COUNT:
                        raise BundleError("bundle contains too many entries")
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        raise BundleError("bundle entry cannot be inspected") from exc
                    if stat.S_ISLNK(info.st_mode):
                        raise BundleError("bundle links are not allowed")
                    path = Path(entry.path)
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(path)
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        raise BundleError("bundle special files are not allowed")
                    if info.st_size < 0 or info.st_size > MAX_MEMBER_BYTES:
                        raise BundleError("bundle entry exceeds the size limit")
                    expanded += info.st_size
                    if expanded > MAX_EXPANDED_BYTES:
                        raise BundleError("bundle exceeds the expanded size limit")
        except BundleError:
            raise
        except OSError as exc:
            raise BundleError("bundle directory cannot be inspected") from exc


def read_manifest(root: Path) -> Dict[str, str]:
    """Read the small, unique-key v1 manifest."""

    path = Path(root) / "manifest.tsv"
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or path.is_symlink():
            raise BundleError("bundle manifest is not a regular file")
        if info.st_size > MAX_MANIFEST_BYTES:
            raise BundleError("bundle manifest exceeds the size limit")
        payload = path.read_text(encoding="utf-8", errors="strict")
    except BundleError:
        raise
    except (OSError, UnicodeError) as exc:
        raise BundleError("bundle manifest is unreadable") from exc

    values: Dict[str, str] = {}
    for line_number, line in enumerate(payload.splitlines(), 1):
        if not line or "\t" not in line:
            raise BundleError(f"invalid manifest line {line_number}")
        key, value = line.split("\t", 1)
        if not _MANIFEST_KEY.fullmatch(key) or key in values:
            raise BundleError(f"invalid or duplicate manifest key on line {line_number}")
        if not value or any(ord(character) < 32 for character in value) or "\t" in value:
            raise BundleError(f"invalid manifest value on line {line_number}")
        values[key] = value

    if values.get("schema") != SCHEMA_NAME:
        raise BundleError("unsupported bundle schema")
    if not values.get("collector_version"):
        raise BundleError("collector_version is required")
    return values


def validate_bundle_directory(root: Path) -> Dict[str, str]:
    """Validate an unpacked v1 bundle before any semantic parsing."""

    root = Path(root)
    _validate_directory_tree(root)
    return read_manifest(root)


def _safe_member_parts(member: tarfile.TarInfo) -> Tuple[str, ...]:
    name = member.name
    if (
        not name
        or "\x00" in name
        or "\\" in name
        or name.startswith("/")
        or _path_size(name) > MAX_PATH_BYTES
    ):
        raise BundleError("archive contains an unsafe member path")
    raw_parts = name.split("/")
    if any(part in {"", ".", ".."} for part in raw_parts):
        raise BundleError("archive contains an unsafe member path")
    if any(_path_size(part) > MAX_COMPONENT_BYTES for part in raw_parts):
        raise BundleError("archive member path is too long")
    parts = PurePosixPath(name).parts
    if not parts or parts[0] != SCHEMA_NAME:
        raise BundleError("archive must contain one tomcat-facts-v1 root")
    return tuple(parts)


def _validated_members(archive: tarfile.TarFile) -> List[Tuple[tarfile.TarInfo, Tuple[str, ...]]]:
    members: List[Tuple[tarfile.TarInfo, Tuple[str, ...]]] = []
    names = set()
    expanded = 0
    for member in archive:
        if len(members) >= MAX_MEMBER_COUNT:
            raise BundleError("archive contains too many members")
        parts = _safe_member_parts(member)
        normalized = "/".join(parts)
        if normalized in names:
            raise BundleError("archive contains duplicate members")
        names.add(normalized)
        sparse_headers = any(
            key.startswith("GNU.sparse.") or key.startswith("SCHILY.realsize")
            for key in member.pax_headers
        )
        if getattr(member, "sparse", None) or sparse_headers:
            raise BundleError("sparse archive members are not allowed")
        if not (member.isdir() or member.isreg()):
            raise BundleError("archive links and special members are not allowed")
        if member.isreg():
            if member.size < 0 or member.size > MAX_MEMBER_BYTES:
                raise BundleError("archive member exceeds the size limit")
            expanded += member.size
            if expanded > MAX_EXPANDED_BYTES:
                raise BundleError("archive exceeds the expanded size limit")
        members.append((member, parts))
    if not members:
        raise BundleError("archive is empty")
    root_members = [
        member for member, parts in members if parts == (SCHEMA_NAME,)
    ]
    if len(root_members) != 1 or not root_members[0].isdir():
        raise BundleError("archive must contain an explicit tomcat-facts-v1 root")
    return members


def _inside(root: Path, candidate: Path) -> bool:
    try:
        return os.path.commonpath((str(root), str(candidate))) == str(root)
    except ValueError:
        return False


def _extract_validated(
    archive: tarfile.TarFile,
    members: List[Tuple[tarfile.TarInfo, Tuple[str, ...]]],
    temporary_root: Path,
) -> Path:
    destination_root = temporary_root / SCHEMA_NAME
    resolved_temporary = temporary_root.resolve()
    written_total = 0

    for member, parts in members:
        destination = temporary_root.joinpath(*parts)
        resolved_destination = destination.resolve(strict=False)
        if not _inside(resolved_temporary, resolved_destination):
            raise BundleError("archive member escapes the extraction root")
        if member.isdir():
            try:
                destination.mkdir(mode=0o700, parents=True, exist_ok=True)
                if not destination.is_dir() or destination.is_symlink():
                    raise BundleError("archive directory conflicts with a file")
                os.chmod(destination, 0o700)
            except BundleError:
                raise
            except OSError as exc:
                raise BundleError("archive directory cannot be created") from exc
            continue

        try:
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                raise BundleError("archive member cannot be read")
            written = 0
            with source, destination.open("xb") as output:
                while True:
                    block = source.read(1024 * 1024)
                    if not block:
                        break
                    written += len(block)
                    written_total += len(block)
                    if written > member.size or written > MAX_MEMBER_BYTES:
                        raise BundleError("archive member exceeds its declared size")
                    if written_total > MAX_EXPANDED_BYTES:
                        raise BundleError("archive exceeds the expanded size limit")
                    output.write(block)
            if written != member.size:
                raise BundleError("archive member is truncated")
            os.chmod(destination, 0o600)
        except BundleError:
            raise
        except OSError as exc:
            raise BundleError("archive member cannot be extracted") from exc

    validate_bundle_directory(destination_root)
    return destination_root


@contextmanager
def open_bundle(path: Path) -> Iterator[Path]:
    """Yield a validated raw bundle root, cleaning archive extraction on exit."""

    source = Path(path)
    if source.is_dir() and not source.is_symlink():
        validate_bundle_directory(source)
        yield source.resolve()
        return

    try:
        info = source.lstat()
    except OSError as exc:
        raise BundleError("bundle input is unavailable") from exc
    if source.is_symlink() or not stat.S_ISREG(info.st_mode):
        raise BundleError("bundle input must be a regular archive or directory")
    if not (source.name.endswith(".tar.gz") or source.name.endswith(".tgz")):
        raise BundleError("bundle archive must use .tar.gz or .tgz")
    if info.st_size > MAX_ARCHIVE_BYTES:
        raise BundleError("bundle archive exceeds the compressed size limit")

    try:
        with tarfile.open(source, mode="r:gz") as archive:
            members = _validated_members(archive)
            with tempfile.TemporaryDirectory(prefix="tomcat-bundle-") as directory:
                temporary_root = Path(directory)
                os.chmod(temporary_root, 0o700)
                root = _extract_validated(archive, members, temporary_root)
                yield root
    except BundleError:
        raise
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise BundleError("bundle archive is unreadable") from exc
