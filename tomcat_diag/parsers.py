"""Parsers for Tomcat configuration and JVM-style scalar values."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Mapping, Optional
import xml.etree.ElementTree as ET

from .model import Connector, Executor, TomcatConfig


_SIZE_RE = re.compile(r"^\s*(\d+)\s*([kmgt]?)b?\s*$", re.IGNORECASE)
_SIZE_MULTIPLIERS = {
    "": 1,
    "k": 1024,
    "m": 1024**2,
    "g": 1024**3,
    "t": 1024**4,
}


def parse_size(value: str) -> int:
    """Parse a non-negative byte quantity using JVM binary suffixes."""

    match = _SIZE_RE.fullmatch(value)
    if not match:
        raise ValueError(f"invalid size: {value!r}")
    amount, suffix = match.groups()
    return int(amount) * _SIZE_MULTIPLIERS[suffix.lower()]


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _optional_int(
    attributes: Mapping[str, str],
    name: str,
    context: str,
    warnings: List[str],
) -> Optional[int]:
    raw = attributes.get(name)
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except ValueError:
        warnings.append(f"{context}: invalid integer {name}={raw!r}")
        return None


def parse_server_xml(path: Path) -> TomcatConfig:
    """Parse performance-relevant Connector and Executor attributes.

    XML formatting, line wrapping, and namespaces do not affect parsing.
    A Connector referencing an Executor inherits that Executor's thread
    settings; a local ``maxThreads`` is not treated as effective in that case.
    """

    root = ET.parse(path).getroot()
    warnings: List[str] = []
    executors = {}

    for element in root.iter():
        if _local_name(element.tag) != "Executor":
            continue
        name = element.attrib.get("name", "").strip()
        if not name:
            warnings.append("Executor without a name was ignored")
            continue
        executors[name] = Executor(
            name=name,
            max_threads=_optional_int(
                element.attrib, "maxThreads", f"Executor {name}", warnings
            ),
            min_spare_threads=_optional_int(
                element.attrib, "minSpareThreads", f"Executor {name}", warnings
            ),
        )

    connectors = []
    for index, element in enumerate(root.iter(), start=1):
        if _local_name(element.tag) != "Connector":
            continue
        context = f"Connector {index}"
        executor_name = element.attrib.get("executor") or None
        local_max_threads = _optional_int(
            element.attrib, "maxThreads", context, warnings
        )
        local_min_spare = _optional_int(
            element.attrib, "minSpareThreads", context, warnings
        )

        effective_max_threads = local_max_threads
        effective_min_spare = local_min_spare
        max_threads_source = "connector" if local_max_threads is not None else "absent"
        if executor_name:
            referenced = executors.get(executor_name)
            if referenced is None:
                warnings.append(
                    f"{context}: referenced Executor {executor_name!r} was not found"
                )
                effective_max_threads = None
                effective_min_spare = None
                max_threads_source = f"missing-executor:{executor_name}"
            else:
                effective_max_threads = referenced.max_threads
                effective_min_spare = referenced.min_spare_threads
                max_threads_source = f"executor:{executor_name}"

        connectors.append(
            Connector(
                port=_optional_int(element.attrib, "port", context, warnings),
                protocol=element.attrib.get("protocol", "HTTP/1.1"),
                executor=executor_name,
                max_threads=local_max_threads,
                effective_max_threads=effective_max_threads,
                max_threads_source=max_threads_source,
                min_spare_threads=effective_min_spare,
                max_connections=_optional_int(
                    element.attrib, "maxConnections", context, warnings
                ),
                accept_count=_optional_int(
                    element.attrib, "acceptCount", context, warnings
                ),
                connection_timeout_ms=_optional_int(
                    element.attrib, "connectionTimeout", context, warnings
                ),
            )
        )

    return TomcatConfig(
        connectors=connectors,
        executors=executors,
        warnings=warnings,
    )
