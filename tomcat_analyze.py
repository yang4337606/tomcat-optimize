#!/usr/bin/env python3
"""Analyze facts captured by tomcat_diagnose.sh without changing the host."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import tempfile

from tomcat_diag.input import load_snapshot
from tomcat_diag.report import render_json, render_text
from tomcat_diag.rules import evaluate
from tomcat_diag.status import fetch_status_xml, format_status_tsv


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
    parser = argparse.ArgumentParser(description="Analyze read-only Tomcat facts")
    parser.add_argument("--input-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--catalina-base", type=Path)
    parser.add_argument("--fetch-status-url")
    parser.add_argument("--status-user")
    parser.add_argument("--status-password-file", type=Path)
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
        print(format_status_tsv(sample))
        return 0
    if args.input_dir is None or args.output is None:
        print("error: --input-dir and --output are required for report mode", file=sys.stderr)
        return 2
    if not args.input_dir.is_dir():
        print(f"error: input directory does not exist: {args.input_dir}", file=sys.stderr)
        return 2
    snapshot = load_snapshot(args.input_dir, args.catalina_base)
    findings = evaluate(snapshot)
    content = render_json(snapshot, findings) if args.format == "json" else render_text(snapshot, findings)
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
