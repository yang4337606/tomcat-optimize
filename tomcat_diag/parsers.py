"""Parsers for Tomcat configuration and JVM-style scalar values."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Tuple
import xml.etree.ElementTree as ET
import zipfile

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
    raw: Optional[str],
    name: str,
    context: str,
    warnings: List[str],
) -> Optional[int]:
    if raw is None or raw.strip() == "":
        return None
    try:
        return int(raw.strip())
    except ValueError:
        # The value may originate in a JVM system property. Never echo it: a
        # poorly named property is not proof that its value is non-sensitive.
        warnings.append(f"{context}: invalid integer {name} (value omitted)")
        return None


_PROPERTY_TOKEN_RE = re.compile(r"\$\{([A-Za-z0-9_.-]+)(?::-(.*?))?\}")
_VERSION_RE = re.compile(r"(?<!\d)(\d+)\.(\d+)(?:\.(\d+))?")
_ELEMENT_PERFORMANCE_ATTRIBUTES = {
    "Connector": {
        "protocol",
        "port",
        "executor",
        "maxThreads",
        "minSpareThreads",
        "maxConnections",
        "acceptCount",
        "connectionTimeout",
        "keepAliveTimeout",
        "maxKeepAliveRequests",
        "useVirtualThreads",
    },
    "Executor": {"name", "className", "maxThreads", "minSpareThreads"},
}
_INTEGER_ATTRIBUTES = {
    "port",
    "maxThreads",
    "minSpareThreads",
    "maxConnections",
    "acceptCount",
    "connectionTimeout",
    "keepAliveTimeout",
    "maxKeepAliveRequests",
}
_KNOWN_PROTOCOLS = {
    "HTTP/1.1",
    "AJP/1.3",
    "org.apache.coyote.http11.Http11NioProtocol",
    "org.apache.coyote.http11.Http11Nio2Protocol",
    "org.apache.coyote.http11.Http11AprProtocol",
    "org.apache.coyote.http11.Http11Protocol",
    "Http11NioProtocol",
    "Http11Nio2Protocol",
    "Http11AprProtocol",
    "Http11Protocol",
}
_SENSITIVE_PROPERTY_NAME_RE = re.compile(
    r"(?:password|passwd|secret|token|credential|keypass|keystorepass)",
    re.IGNORECASE,
)
_MAX_SERVER_INFO_BYTES = 64 * 1024
_MAX_SERVER_INFO_COMPRESSION_RATIO = 100


def detect_tomcat_version_from_jar(jar_path: Path) -> Optional[str]:
    """Read Tomcat's version resource directly from one catalina.jar."""

    jar_path = Path(jar_path)
    try:
        with zipfile.ZipFile(jar_path) as archive:
            info = archive.getinfo(
                "org/apache/catalina/util/ServerInfo.properties"
            )
            if (
                info.is_dir()
                or info.flag_bits & 0x1
                or info.file_size < 0
                or info.file_size > _MAX_SERVER_INFO_BYTES
                or (
                    info.file_size > 0
                    and (
                        info.compress_size <= 0
                        or info.file_size
                        > info.compress_size * _MAX_SERVER_INFO_COMPRESSION_RATIO
                    )
                )
            ):
                return None
            with archive.open(info) as source:
                raw = source.read(_MAX_SERVER_INFO_BYTES + 1)
            if len(raw) != info.file_size or len(raw) > _MAX_SERVER_INFO_BYTES:
                return None
            payload = raw.decode("latin-1", errors="replace")
    except (
        FileNotFoundError,
        KeyError,
        PermissionError,
        RuntimeError,
        OSError,
        zipfile.BadZipFile,
    ):
        return None
    for key in ("server.number", "server.info"):
        match = re.search(rf"^{re.escape(key)}\s*=\s*(.+)$", payload, re.MULTILINE)
        if not match:
            continue
        version = _VERSION_RE.search(match.group(1))
        if version:
            return ".".join(part for part in version.groups() if part is not None)
    return None


def detect_tomcat_version(catalina_home: Path) -> Optional[str]:
    """Read Tomcat's version without executing Java or Tomcat."""

    return detect_tomcat_version_from_jar(
        Path(catalina_home) / "lib" / "catalina.jar"
    )


def _version_line(version: Optional[str]) -> Optional[Tuple[int, int]]:
    if not version:
        return None
    match = _VERSION_RE.search(version)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def _version_tuple(version: Optional[str]) -> Optional[Tuple[int, int, int]]:
    if not version:
        return None
    match = _VERSION_RE.search(version)
    if not match:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch or 0)


def _supports_virtual_threads(version: Optional[str]) -> Optional[bool]:
    parsed = _version_tuple(version)
    if parsed is None:
        return None
    major, minor, patch = parsed
    if major == 8 and minor == 5:
        return patch >= 90
    if major == 9:
        return patch >= 76
    if major == 10 and minor == 1:
        return patch >= 10
    return major >= 11


def _optional_bool(
    raw: Optional[str], name: str, context: str, warnings: List[str]
) -> Optional[bool]:
    if raw is None or raw.strip() == "":
        return None
    normalized = raw.strip().lower()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    warnings.append(f"{context}: invalid boolean {name} (value omitted)")
    return None


def _referenced_config_property_targets(path: Path) -> Dict[str, set[str]]:
    root = ET.parse(path).getroot()
    result: Dict[str, set[str]] = {}
    for element in root.iter():
        element_name = _local_name(element.tag)
        for attribute in _ELEMENT_PERFORMANCE_ATTRIBUTES.get(element_name, set()):
            value = element.attrib.get(attribute, "")
            for match in _PROPERTY_TOKEN_RE.finditer(value):
                result.setdefault(match.group(1), set()).add(attribute)
    return result


def referenced_config_properties(path: Path) -> set[str]:
    """Return property names used by allowlisted performance attributes only."""

    return set(_referenced_config_property_targets(path))


def _safe_property_value(value: str, targets: set[str]) -> bool:
    """Validate one JVM property against every config attribute it feeds."""

    for target in targets:
        if target in _INTEGER_ATTRIBUTES:
            if re.fullmatch(r"[-+]?\d+", value) is None:
                return False
        elif target == "useVirtualThreads":
            if value.lower() not in {"true", "false"}:
                return False
        elif target == "protocol":
            if value not in _KNOWN_PROTOCOLS and re.fullmatch(
                r"(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*", value
            ) is None:
                return False
        elif target in {"executor", "name"}:
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value) is None:
                return False
        elif target == "className":
            if re.fullmatch(r"(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*", value) is None:
                return False
        else:
            return False
    return bool(targets)


def filter_referenced_system_properties(
    path: Path, payload: str
) -> Dict[str, str]:
    """Filter ``jcmd VM.system_properties`` to explicitly referenced safe keys."""

    targets = _referenced_config_property_targets(path)
    result: Dict[str, str] = {}
    for line in payload.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key in targets and not _SENSITIVE_PROPERTY_NAME_RE.search(key):
            value = value.strip()
            if _safe_property_value(value, targets[key]):
                result[key] = value
    return result


def _expand_properties(
    raw: str,
    properties: Mapping[str, str],
    context: str,
    name: str,
    warnings: List[str],
) -> tuple[Optional[str], str]:
    used: List[str] = []
    unresolved: List[str] = []

    def replace(match: re.Match[str]) -> str:
        property_name, default = match.groups()
        if property_name in properties:
            used.append(property_name)
            return properties[property_name]
        if default is not None:
            used.append(f"{property_name}(default)")
            return default
        unresolved.append(property_name)
        return match.group(0)

    resolved = _PROPERTY_TOKEN_RE.sub(replace, raw)
    if unresolved or "${" in resolved:
        label = unresolved[0] if len(unresolved) == 1 else ",".join(unresolved)
        warnings.append(f"{context}: unresolved property {label!r} for {name}")
        return None, f"unresolved-property:{label or 'expression'}"
    if len(used) == 1:
        item = used[0]
        if item.endswith("(default)"):
            return resolved, f"property-default:{item[:-9]}"
        return resolved, f"property:{item}"
    return resolved, "properties:" + ",".join(used)


def _resolve_attribute(
    attributes: Mapping[str, str],
    name: str,
    properties: Mapping[str, str],
    context: str,
    warnings: List[str],
) -> tuple[Optional[str], str]:
    raw = attributes.get(name)
    if raw is None:
        return None, "absent"
    value = raw.strip()
    if "${" not in value:
        return value, "connector"
    return _expand_properties(value, properties, context, name, warnings)


def _protocol_details(
    value: Optional[str], source: str, tomcat_version: Optional[str]
) -> tuple[str, str, str]:
    if source.startswith("unresolved-property"):
        return "UNRESOLVED", "UNKNOWN", "LOW"
    protocol = (value or "HTTP/1.1").strip()
    if protocol in {
        "org.apache.coyote.http11.Http11NioProtocol",
        "Http11NioProtocol",
    }:
        return protocol, "NIO", "HIGH"
    if protocol in {
        "org.apache.coyote.http11.Http11Nio2Protocol",
        "Http11Nio2Protocol",
    }:
        return protocol, "NIO2", "HIGH"
    if protocol in {
        "org.apache.coyote.http11.Http11AprProtocol",
        "Http11AprProtocol",
    }:
        return protocol, "APR", "HIGH"
    if protocol in {
        "org.apache.coyote.http11.Http11Protocol",
        "Http11Protocol",
    }:
        return protocol, "BIO", "HIGH"
    if protocol.upper() == "HTTP/1.1":
        line = _version_line(tomcat_version)
        if line is None:
            return protocol, "UNKNOWN_DEFAULT", "LOW"
        if line[0] < 10 or line == (10, 0):
            return protocol, "AUTO_NIO_APR", "LOW"
        return protocol, "NIO", "HIGH"
    if protocol.upper() == "AJP/1.3" or ".Ajp" in protocol:
        return protocol, "AJP", "MEDIUM"
    return protocol, "CUSTOM", "LOW"


def _default_max_connections(
    family: str, tomcat_version: Optional[str], max_threads: Optional[int]
) -> Optional[int]:
    line = _version_line(tomcat_version)
    if family == "BIO":
        return max_threads
    # Tomcat 8.0/8.5 auto-select NIO or APR, whose defaults differ. Tomcat 9
    # changed the standard maxConnections default to 8192 for all handlers.
    if family == "AUTO_NIO_APR" and line is not None:
        if line in {(8, 0), (8, 5)}:
            return None
        if line[0] >= 9:
            return 8 * 1024
    if family not in {"NIO", "NIO2", "APR"} or line is None:
        return None
    if line in {(8, 0), (8, 5)} and family in {"NIO", "NIO2"}:
        return 10_000
    if line[0] >= 8:
        return 8 * 1024
    return None


def parse_server_xml(
    path: Path,
    *,
    tomcat_version: Optional[str] = None,
    properties: Optional[Mapping[str, str]] = None,
) -> TomcatConfig:
    """Parse performance-relevant Connector and Executor attributes.

    XML formatting, line wrapping, and namespaces do not affect parsing.
    A Connector referencing an Executor inherits that Executor's thread
    settings; a local ``maxThreads`` is not treated as effective in that case.
    """

    root = ET.parse(path).getroot()
    warnings: List[str] = []
    executors: Dict[str, Executor] = {}
    safe_properties = dict(properties or {})

    for element in root.iter():
        if _local_name(element.tag) != "Executor":
            continue
        name_raw, name_source = _resolve_attribute(
            element.attrib, "name", safe_properties, "Executor definition", warnings
        )
        name = (name_raw or "").strip()
        if not name:
            warnings.append("Executor without a name was ignored")
            continue
        implementation_raw, implementation_source = _resolve_attribute(
            element.attrib,
            "className",
            safe_properties,
            "Executor definition",
            warnings,
        )
        if implementation_source == "absent":
            implementation = "org.apache.catalina.core.StandardThreadExecutor"
        elif implementation_raw is None:
            implementation = "UNRESOLVED"
        else:
            implementation = implementation_raw.strip()
        is_standard = implementation.endswith(".StandardThreadExecutor")
        is_virtual = implementation.endswith(".StandardVirtualThreadExecutor")
        executor_context = "Executor definition"
        raw_max, max_source = _resolve_attribute(
            element.attrib, "maxThreads", safe_properties, executor_context, warnings
        )
        raw_spare, spare_source = _resolve_attribute(
            element.attrib,
            "minSpareThreads",
            safe_properties,
            executor_context,
            warnings,
        )
        if is_standard or is_virtual:
            executors[name] = Executor(
                name=name,
                implementation=implementation,
                max_threads=_optional_int(
                    raw_max, "maxThreads", executor_context, warnings
                ),
                max_threads_source=(
                    "virtual-threads-unbounded"
                    if is_virtual
                    else "tomcat-default" if max_source == "absent" else max_source
                ),
                min_spare_threads=_optional_int(
                    raw_spare, "minSpareThreads", executor_context, warnings
                ),
                min_spare_threads_source=(
                    "not-applicable:virtual-threads"
                    if is_virtual
                    else "tomcat-default" if spare_source == "absent" else spare_source
                ),
                uses_virtual_threads=is_virtual,
            )
        else:
            warnings.append(
                "Executor definition uses a custom Executor or unresolved implementation; "
                "thread defaults are unknown"
            )
            executors[name] = Executor(
                name=name,
                implementation=implementation,
                max_threads=_optional_int(raw_max, "maxThreads", executor_context, warnings),
                max_threads_source=max_source,
                min_spare_threads=_optional_int(
                    raw_spare, "minSpareThreads", executor_context, warnings
                ),
                min_spare_threads_source=spare_source,
                uses_virtual_threads=None,
            )

    connectors = []
    for index, element in enumerate(root.iter(), start=1):
        if _local_name(element.tag) != "Connector":
            continue
        context = f"Connector {index}"
        executor_raw, executor_source = _resolve_attribute(
            element.attrib, "executor", safe_properties, context, warnings
        )
        executor_name = executor_raw or None
        use_virtual_raw, use_virtual_source = _resolve_attribute(
            element.attrib, "useVirtualThreads", safe_properties, context, warnings
        )
        requested_virtual_threads = _optional_bool(
            use_virtual_raw, "useVirtualThreads", context, warnings
        )
        use_virtual_threads: Optional[bool]
        executor_unresolved = executor_source.startswith("unresolved-property")
        if executor_unresolved:
            use_virtual_threads = None
            use_virtual_source = executor_source
        elif executor_name:
            use_virtual_threads = False
            use_virtual_source = "ignored:shared-executor"
        elif use_virtual_raw is None and use_virtual_source == "absent":
            use_virtual_threads = False
            use_virtual_source = "tomcat-default"
        elif requested_virtual_threads is not True:
            use_virtual_threads = requested_virtual_threads
        else:
            support = _supports_virtual_threads(tomcat_version)
            if support is True:
                use_virtual_threads = True
            else:
                use_virtual_threads = None
                reason = (
                    "version unknown"
                    if support is None
                    else f"not supported by Tomcat {tomcat_version}"
                )
                warnings.append(f"{context}: useVirtualThreads=true is {reason}")
        max_threads_raw, max_threads_source = _resolve_attribute(
            element.attrib, "maxThreads", safe_properties, context, warnings
        )
        min_spare_raw, min_spare_source = _resolve_attribute(
            element.attrib, "minSpareThreads", safe_properties, context, warnings
        )
        local_max_threads = _optional_int(
            max_threads_raw, "maxThreads", context, warnings
        )
        local_min_spare = _optional_int(
            min_spare_raw, "minSpareThreads", context, warnings
        )

        if max_threads_source == "absent":
            local_max_threads = 200
            max_threads_source = "tomcat-default"
        if min_spare_raw is None:
            local_min_spare = 10
            if min_spare_source == "absent":
                min_spare_source = "tomcat-default"

        effective_max_threads = local_max_threads
        effective_min_spare = local_min_spare
        if executor_unresolved:
            effective_max_threads = None
            effective_min_spare = None
            max_threads_source = executor_source
            min_spare_source = executor_source
        elif executor_name:
            referenced = executors.get(executor_name)
            if referenced is None:
                warnings.append(f"{context}: referenced Executor was not found")
                effective_max_threads = None
                effective_min_spare = None
                max_threads_source = f"missing-executor:{executor_source}"
                min_spare_source = f"missing-executor:{executor_source}"
            else:
                use_virtual_threads = referenced.uses_virtual_threads
                if referenced.uses_virtual_threads is True:
                    use_virtual_source = "shared-executor/virtual"
                elif referenced.uses_virtual_threads is None:
                    use_virtual_source = "shared-executor/custom-unverified"
                effective_max_threads = referenced.max_threads
                if referenced.max_threads_source == "tomcat-default":
                    effective_max_threads = 200
                effective_min_spare = referenced.min_spare_threads
                if referenced.min_spare_threads_source == "tomcat-default":
                    effective_min_spare = 25
                max_threads_source = (
                    f"shared-executor/{referenced.max_threads_source}"
                )
                min_spare_source = (
                    f"shared-executor/{referenced.min_spare_threads_source}"
                )

        if use_virtual_threads is True:
            effective_max_threads = None
            effective_min_spare = None
            max_threads_source = (
                max_threads_source
                if max_threads_source.startswith("shared-executor/")
                else "virtual-threads-unbounded"
            )
            min_spare_source = (
                min_spare_source
                if min_spare_source.startswith("shared-executor/")
                else "not-applicable:virtual-threads"
            )
        elif use_virtual_threads is None:
            effective_max_threads = None
            effective_min_spare = None

        protocol_raw, protocol_source = _resolve_attribute(
            element.attrib, "protocol", safe_properties, context, warnings
        )
        if protocol_source == "absent":
            protocol_source = "tomcat-default"
        elif protocol_source == "connector":
            protocol_source = "explicit"
        protocol, protocol_family, protocol_confidence = _protocol_details(
            protocol_raw, protocol_source, tomcat_version
        )
        max_connections_raw, max_connections_source = _resolve_attribute(
            element.attrib, "maxConnections", safe_properties, context, warnings
        )
        max_connections = _optional_int(
            max_connections_raw, "maxConnections", context, warnings
        )
        if max_connections_source == "absent":
            max_connections = _default_max_connections(
                protocol_family, tomcat_version, effective_max_threads
            )
            max_connections_source = (
                "tomcat-default" if max_connections is not None else "runtime-default-unverified"
            )
        accept_raw, accept_source = _resolve_attribute(
            element.attrib, "acceptCount", safe_properties, context, warnings
        )
        accept_count = _optional_int(accept_raw, "acceptCount", context, warnings)
        if accept_source == "absent":
            accept_count, accept_source = 100, "tomcat-default"
        timeout_raw, timeout_source = _resolve_attribute(
            element.attrib, "connectionTimeout", safe_properties, context, warnings
        )
        connection_timeout = _optional_int(
            timeout_raw, "connectionTimeout", context, warnings
        )
        if timeout_source == "absent":
            connection_timeout, timeout_source = 60_000, "tomcat-default"
        keepalive_raw, keepalive_source = _resolve_attribute(
            element.attrib, "keepAliveTimeout", safe_properties, context, warnings
        )
        keepalive_timeout = _optional_int(
            keepalive_raw, "keepAliveTimeout", context, warnings
        )
        if keepalive_source == "absent":
            keepalive_timeout = connection_timeout
            keepalive_source = "inherited:connectionTimeout"
        max_keepalive_raw, max_keepalive_source = _resolve_attribute(
            element.attrib, "maxKeepAliveRequests", safe_properties, context, warnings
        )
        max_keepalive = _optional_int(
            max_keepalive_raw, "maxKeepAliveRequests", context, warnings
        )
        if max_keepalive_source == "absent":
            max_keepalive, max_keepalive_source = 100, "tomcat-default"

        connectors.append(
            Connector(
                port=_optional_int(
                    _resolve_attribute(
                        element.attrib, "port", safe_properties, context, warnings
                    )[0],
                    "port",
                    context,
                    warnings,
                ),
                protocol=protocol,
                protocol_family=protocol_family,
                protocol_source=protocol_source,
                protocol_confidence=protocol_confidence,
                executor=executor_name,
                use_virtual_threads=use_virtual_threads,
                use_virtual_threads_source=use_virtual_source,
                max_threads=local_max_threads,
                effective_max_threads=effective_max_threads,
                max_threads_source=max_threads_source,
                min_spare_threads=effective_min_spare,
                min_spare_threads_source=min_spare_source,
                max_connections=max_connections,
                max_connections_source=max_connections_source,
                accept_count=accept_count,
                accept_count_source=accept_source,
                connection_timeout_ms=connection_timeout,
                connection_timeout_source=timeout_source,
                keep_alive_timeout_ms=keepalive_timeout,
                keep_alive_timeout_source=keepalive_source,
                max_keep_alive_requests=max_keepalive,
                max_keep_alive_requests_source=max_keepalive_source,
            )
        )

    return TomcatConfig(
        connectors=connectors,
        executors=executors,
        warnings=warnings,
    )
