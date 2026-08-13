#!/usr/bin/env bash
set -euo pipefail

if (($# != 2)); then
    printf 'usage: %s JDK_HOME DOWNLOAD_DIR\n' "$0" >&2
    exit 2
fi

JDK_HOME=$1
DOWNLOAD_DIR=$2
[[ -x "$JDK_HOME/bin/java" ]] || { printf 'invalid JDK_HOME: %s\n' "$JDK_HOME" >&2; exit 2; }
[[ -d "$DOWNLOAD_DIR" ]] || { printf 'invalid DOWNLOAD_DIR: %s\n' "$DOWNLOAD_DIR" >&2; exit 2; }
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
TEST_ROOT=$(mktemp -d /tmp/tomcat-real-matrix.XXXXXX)
CURRENT_HOME=""

cleanup() {
    if [[ -n "$CURRENT_HOME" && -x "$CURRENT_HOME/bin/shutdown.sh" ]]; then
        JAVA_HOME=$JDK_HOME CATALINA_HOME=$CURRENT_HOME CATALINA_BASE=$CURRENT_HOME \
            "$CURRENT_HOME/bin/shutdown.sh" >/dev/null 2>&1 || true
    fi
    case "$TEST_ROOT" in
        /tmp/tomcat-real-matrix.*) rm -rf -- "$TEST_ROOT" ;;
    esac
}
trap cleanup EXIT HUP INT TERM

tree_hash() {
    local root=$1 excluded=${2:-}
    find "$root" -type f -not -path '*/logs/*' -not -path '*/temp/*' \
        -not -path '*/work/*' ! -name "$excluded" -print0 | sort -z | xargs -0 sha256sum | sha256sum
}

wait_for_http() {
    local port=$1
    for _ in {1..60}; do
        if curl -fsS --max-time 2 "http://127.0.0.1:$port/" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.25
    done
    return 1
}

run_case() {
    local version=$1 port=$2 protocol=$3 sample_seconds=${4:-0}
    local archive="$DOWNLOAD_DIR/apache-tomcat-$version.tar.gz"
    local facts="$TEST_ROOT/facts-$version.tar.gz"
    local report="$TEST_ROOT/report-$version.txt" pid hash_before hash_after protocol_class
    tar -xzf "$archive" -C "$TEST_ROOT"
    CURRENT_HOME="$TEST_ROOT/apache-tomcat-$version"
    protocol_class=org.apache.coyote.http11.Http11NioProtocol
    [[ "$protocol" == NIO2 ]] && protocol_class=org.apache.coyote.http11.Http11Nio2Protocol
    cp "$CURRENT_HOME/conf/server.xml" "$CURRENT_HOME/conf/server.xml.original"
    python3 - "$CURRENT_HOME/conf/server.xml" "$port" "$protocol_class" <<'PY'
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
path = Path(sys.argv[1])
port = sys.argv[2]
protocol = sys.argv[3]
tree = ET.parse(path)
matches = [
    item for item in tree.getroot().iter()
    if item.tag.rsplit("}", 1)[-1] == "Connector"
    and item.attrib.get("port") == "8080"
]
if len(matches) != 1:
    raise SystemExit("HTTP Connector was not found")
matches[0].set("port", port)
matches[0].set("protocol", protocol)
tree.write(path, encoding="utf-8", xml_declaration=True)
PY
    chmod +x "$CURRENT_HOME/bin/"*.sh
    JAVA_HOME=$JDK_HOME CATALINA_HOME=$CURRENT_HOME CATALINA_BASE=$CURRENT_HOME \
        CATALINA_OPTS='-Xms64m -Xmx128m -Xss512k' \
        "$CURRENT_HOME/bin/startup.sh" >/dev/null
    pid=""
    for _ in {1..60}; do
        pid=$(pgrep -f -- "-Dcatalina.home=$CURRENT_HOME" | head -n 1 || true)
        [[ -n "$pid" ]] && break
        sleep 0.25
    done
    [[ -n "$pid" ]] || { tail -n 80 "$CURRENT_HOME/logs/catalina.out" >&2; return 1; }
    wait_for_http "$port" || { tail -n 80 "$CURRENT_HOME/logs/catalina.out" >&2; return 1; }
    hash_before=$(tree_hash "$CURRENT_HOME" "server.xml.original")
    local collect_args=(
        --catalina-home "$CURRENT_HOME"
        --catalina-base "$CURRENT_HOME"
        --pid "$pid"
        --output "$facts"
    )
    if ((sample_seconds > 0)); then
        collect_args+=(--sample "$sample_seconds")
    fi
    PATH="$JDK_HOME/bin:$PATH" \
        "$REPO_ROOT/tomcat_collect.sh" "${collect_args[@]}" >/dev/null
    hash_after=$(tree_hash "$CURRENT_HOME" "server.xml.original")
    [[ "$hash_before" == "$hash_after" ]] || {
        printf 'collection modified Tomcat %s files\n' "$version" >&2
        return 1
    }
    [[ $(stat -c '%a' "$facts") == 600 ]] || {
        printf 'raw bundle permissions are not private for Tomcat %s\n' "$version" >&2
        return 1
    }
    python3 "$REPO_ROOT/tomcat_analyze.py" \
        --input "$facts" --format text --output "$report"
    [[ $(stat -c '%a' "$report") == 600 ]] || {
        printf 'report permissions are not private for Tomcat %s\n' "$version" >&2
        return 1
    }
    grep -Fq "tomcat_version: $version" "$report"
    grep -Fq "protocol=$protocol" "$report"
    grep -Fq 'READ-ONLY' "$report"
    grep -Fq 'OS-THREAD-LIMIT-001' "$report"
    grep -Fq 'incomplete: 0' "$report"
    if ((sample_seconds > 0)); then
        grep -Fq 'collection_mode: dynamic' "$report"
        grep -Fq 'successful_samples: 3' "$report"
        grep -Fq 'failed_samples: 0' "$report"
    else
        grep -Fq 'collection_mode: static' "$report"
        grep -Fq 'successful_samples: 1' "$report"
    fi
    JAVA_HOME=$JDK_HOME CATALINA_HOME=$CURRENT_HOME CATALINA_BASE=$CURRENT_HOME \
        "$CURRENT_HOME/bin/shutdown.sh" >/dev/null 2>&1 || true
    for _ in {1..40}; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.25
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid"
        wait "$pid" 2>/dev/null || true
    fi
    printf 'PASS Tomcat %s protocol=%s pid=%s\n' "$version" "$protocol" "$pid"
    CURRENT_HOME=""
}

run_case 8.0.53 18080 NIO2
run_case 8.5.100 18085 NIO
run_case 9.0.120 18090 NIO
run_case 10.1.57 18101 NIO
run_case 11.0.24 18110 NIO2 10
printf 'real Tomcat matrix passed\n'
