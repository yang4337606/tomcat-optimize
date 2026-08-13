#!/usr/bin/env python3
"""Analyze a raw tomcat_collect.sh bundle without changing the source host."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import tempfile

from tomcat_diag.bundle import BundleError, open_bundle
from tomcat_diag.input import load_snapshot
from tomcat_diag.parsers import filter_referenced_system_properties
from tomcat_diag.raw_input import load_raw_snapshot
from tomcat_diag.report import render_json, render_text
from tomcat_diag.rules import evaluate
from tomcat_diag.status import fetch_status_xml, format_status_lines, format_status_tsv


def configure_stdout_utf8() -> None:
    """Keep machine-consumable output UTF-8 even under a legacy host locale."""

    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is None:
        return
    try:
        reconfigure(encoding="utf-8", errors="strict", newline="\n")
    except (OSError, ValueError):
        # In-memory and embedded streams may not support reconfiguration.
        pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze read-only Tomcat facts", allow_abbrev=False
    )
    parser.add_argument("--input", type=Path)
    parser.add_argument("--input-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--catalina-base", type=Path)
    parser.add_argument("--fetch-status-url")
    parser.add_argument("--status-lines", action="store_true")
    parser.add_argument("--status-user")
    parser.add_argument("--status-password-file", type=Path)
    parser.add_argument("--filter-system-properties", action="store_true")
    parser.add_argument("--server-xml", type=Path)
    return parser


def write_new_file(path: Path, content: str) -> None:
    """Publish a complete new report without overwriting an existing path."""

    parent = path.parent.resolve()
    if not parent.is_dir():
        raise FileNotFoundError(f"output directory does not exist: {parent}")
    fd, temporary = tempfile.mkstemp(prefix=".tomcat-diagnosis-", dir=parent)
    temporary_path = Path(temporary)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            os.chmod(temporary_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            fd = -1
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary_path, path)
        except FileExistsError as exc:
            raise FileExistsError(f"output already exists: {path}") from exc
        os.chmod(path, 0o600)
    finally:
        if fd >= 0:
            os.close(fd)
        temporary_path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    configure_stdout_utf8()
    args = build_parser().parse_args(argv)
    if args.filter_system_properties:
        if args.server_xml is None or not args.server_xml.is_file():
            print("error: --server-xml is required and must exist", file=sys.stderr)
            return 2
        try:
            payload = sys.stdin.read(4 * 1024 * 1024 + 1)
            if len(payload) > 4 * 1024 * 1024:
                raise ValueError("system properties input exceeds size limit")
            filtered = filter_referenced_system_properties(
                args.server_xml, payload
            )
        except Exception as exc:
            print(
                f"error: system properties could not be filtered: {type(exc).__name__}",
                file=sys.stderr,
            )
            return 2
        for key in sorted(filtered):
            print(f"{key}\t{filtered[key]}")
        return 0
    if args.fetch_status_url:
        try:
            sample = fetch_status_xml(
                args.fetch_status_url,
                username=args.status_user,
                password_file=args.status_password_file,
            )
        except Exception as exc:
            print(f"error: status metrics unavailable: {type(exc).__name__}", file=sys.stderr)
            return 2
        print(format_status_lines(sample) if args.status_lines else format_status_tsv(sample))
        return 0
    if args.input is not None and args.input_dir is not None:
        print("error: --input and --input-dir are mutually exclusive", file=sys.stderr)
        return 2
    if args.input is None and args.input_dir is None:
        print(
            "error: --input or --input-dir is required for report mode",
            file=sys.stderr,
        )
        return 2
    if args.output is None:
        print("error: --input/--input-dir and --output are required for report mode", file=sys.stderr)
        return 2

    if args.input is not None:
        try:
            with open_bundle(args.input) as bundle_root:
                snapshot = load_raw_snapshot(bundle_root)
                findings = evaluate(snapshot)
                content = (
                    render_json(snapshot, findings)
                    if args.format == "json"
                    else render_text(snapshot, findings)
                )
        except (BundleError, OSError, ValueError) as exc:
            print(
                f"error: bundle input could not be analyzed: {type(exc).__name__}",
                file=sys.stderr,
            )
            return 2
    else:
        if not args.input_dir.is_dir():
            print(f"error: input directory does not exist: {args.input_dir}", file=sys.stderr)
            return 2
        snapshot = load_snapshot(args.input_dir, args.catalina_base)
        findings = evaluate(snapshot)
        content = (
            render_json(snapshot, findings)
            if args.format == "json"
            else render_text(snapshot, findings)
        )
    if str(args.output) == "-":
        sys.stdout.write(content)
        return 0
    try:
        write_new_file(args.output, content)
    except (FileExistsError, FileNotFoundError, PermissionError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
