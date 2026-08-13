#!/usr/bin/env bash
###############################################################################
# Tomcat performance diagnostics (read-only)
#
# Collects narrowly scoped Linux, cgroup, JVM, and Tomcat facts and produces
# evidence-backed recommendations. It never changes settings or restarts a
# service. Dynamic sampling is opt-in through --sample.
###############################################################################

set -uo pipefail
umask 077
export LC_ALL=C

VERSION="1.0.0-dev"
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
CATALINA_HOME_ARG=""
CATALINA_BASE_ARG=""
TARGET_PID=""
SAMPLE_SECONDS=0
OUTPUT=""
FORMAT="text"
STATUS_URL=""
STATUS_USER=""
STATUS_PASSWORD_FILE=""
WORK_DIR=""
INCOMPLETE=0

usage() {
    cat <<'EOF'
Tomcat Performance Diagnosis
READ-ONLY: no system, JVM, or Tomcat settings are changed

Usage:
  tomcat_diagnose.sh [options]

Options:
  --catalina-home PATH       Tomcat installation directory
  --catalina-base PATH       Tomcat instance directory
  --pid PID                  Target Tomcat JVM process
  --sample SECONDS           Sample for 10..300 seconds (default: static only)
  --output PATH              New report path (existing files are not overwritten)
  --format text|json         Report format (default: text)
  --status-url URL           Existing Manager Status XML URL (optional)
  --status-user USER         Manager user (optional)
  --status-password-file PATH
                             Mode-protected Manager password file (optional)
  --help                     Show this help
  --version                  Show version

The tool only observes the current system. It does not enable JMX/Manager,
modify sysctl, edit Tomcat/JVM files, restart services, or generate load.
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 2
}

warn_capability() {
    local message=$*
    if ! grep -Fqx -- "$message" "$WORK_DIR/capabilities_missing.txt" 2>/dev/null; then
        printf '%s\n' "$message" >> "$WORK_DIR/capabilities_missing.txt"
    fi
}

cleanup() {
    if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
        case "$WORK_DIR" in
            "${TMPDIR:-/tmp}"/tomcat-diagnose.*|/tmp/tomcat-diagnose.*)
                rm -rf -- "$WORK_DIR"
                ;;
        esac
    fi
}

on_signal() {
    cleanup
    trap - EXIT
    exit 130
}

trap cleanup EXIT
trap on_signal HUP INT TERM

require_value() {
    local option=$1
    shift
    (($# > 0)) || die "$option requires a value"
}

while (($# > 0)); do
    case "$1" in
        --catalina-home)
            (($# >= 2)) || die "$1 requires a value"
            CATALINA_HOME_ARG=$2
            shift 2
            ;;
        --catalina-base)
            (($# >= 2)) || die "$1 requires a value"
            CATALINA_BASE_ARG=$2
            shift 2
            ;;
        --pid)
            (($# >= 2)) || die "$1 requires a value"
            TARGET_PID=$2
            shift 2
            ;;
        --sample)
            (($# >= 2)) || die "$1 requires a value"
            SAMPLE_SECONDS=$2
            shift 2
            ;;
        --output)
            (($# >= 2)) || die "$1 requires a value"
            OUTPUT=$2
            shift 2
            ;;
        --format)
            (($# >= 2)) || die "$1 requires a value"
            FORMAT=$2
            shift 2
            ;;
        --status-url)
            (($# >= 2)) || die "$1 requires a value"
            STATUS_URL=$2
            shift 2
            ;;
        --status-user)
            (($# >= 2)) || die "$1 requires a value"
            STATUS_USER=$2
            shift 2
            ;;
        --status-password-file)
            (($# >= 2)) || die "$1 requires a value"
            STATUS_PASSWORD_FILE=$2
            shift 2
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        --version)
            printf 'tomcat_diagnose.sh %s\n' "$VERSION"
            exit 0
            ;;
        --)
            shift
            (($# == 0)) || die "unexpected positional arguments: $*"
            ;;
        -*|*)
            die "unknown argument: $1"
            ;;
    esac
done

[[ "$SAMPLE_SECONDS" =~ ^[0-9]+$ ]] || die "--sample must be an integer from 10 to 300"
if ((SAMPLE_SECONDS != 0 && (SAMPLE_SECONDS < 10 || SAMPLE_SECONDS > 300))); then
    die "--sample must be between 10 and 300 seconds"
fi
[[ "$TARGET_PID" =~ ^[0-9]*$ ]] || die "--pid must be a positive integer"
if [[ -n "$TARGET_PID" && "$TARGET_PID" == 0 ]]; then
    die "--pid must be a positive integer"
fi
[[ "$FORMAT" == "text" || "$FORMAT" == "json" ]] || die "--format must be text or json"
if [[ "$STATUS_URL" =~ ://[^/@:]+:[^/@]+@ ]]; then
    die "--status-url must not contain embedded credentials"
fi
if [[ -n "$STATUS_PASSWORD_FILE" && -z "$STATUS_URL" ]]; then
    die "--status-password-file requires --status-url"
fi
if [[ -n "$STATUS_USER" && -z "$STATUS_URL" ]]; then
    die "--status-user requires --status-url"
fi
if [[ -n "$STATUS_URL" && ( -n "$STATUS_USER" || -n "$STATUS_PASSWORD_FILE" ) ]]; then
    [[ -n "$STATUS_USER" && -n "$STATUS_PASSWORD_FILE" ]] || \
        die "--status-user and --status-password-file must be provided together"
fi
if [[ -n "$STATUS_PASSWORD_FILE" ]]; then
    [[ -f "$STATUS_PASSWORD_FILE" && -r "$STATUS_PASSWORD_FILE" ]] || \
        die "status password file is not a readable regular file"
fi

if [[ -z "$OUTPUT" ]]; then
    extension=txt
    [[ "$FORMAT" == "json" ]] && extension=json
    OUTPUT="$PWD/tomcat-diagnosis-$(date +%Y%m%d-%H%M%S).$extension"
fi
[[ ! -e "$OUTPUT" ]] || die "output already exists: $OUTPUT"
OUTPUT_PARENT=$(dirname "$OUTPUT")
[[ -d "$OUTPUT_PARENT" ]] || die "output directory does not exist: $OUTPUT_PARENT"

if [[ "${TOMCAT_DIAG_TESTING:-0}" == 1 ]]; then
    PROC_ROOT=${TOMCAT_DIAG_PROC_ROOT:-/proc}
    SYS_ROOT=${TOMCAT_DIAG_SYS_ROOT:-/sys}
    SAMPLE_INTERVAL=${TOMCAT_DIAG_SAMPLE_INTERVAL:-5}
else
    PROC_ROOT=/proc
    SYS_ROOT=/sys
    SAMPLE_INTERVAL=5
fi

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/tomcat-diagnose.XXXXXX") || die "cannot create private temporary directory"
chmod 700 "$WORK_DIR" 2>/dev/null || die "cannot secure temporary directory"
: > "$WORK_DIR/capabilities_missing.txt"

PYTHON_BIN=""
if [[ "${TOMCAT_DIAG_TESTING:-0}" == 1 && -n "${TOMCAT_DIAG_PYTHON:-}" ]]; then
    if [[ -x "$TOMCAT_DIAG_PYTHON" ]] && "$TOMCAT_DIAG_PYTHON" -c \
        'import sys; raise SystemExit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
        PYTHON_BIN=$TOMCAT_DIAG_PYTHON
    fi
elif command -v python3 >/dev/null 2>&1 && python3 -c \
    'import sys; raise SystemExit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
    PYTHON_BIN=$(command -v python3)
fi

select_probe() {
    local test_variable=$1 command_name=$2 configured=""
    if [[ "${TOMCAT_DIAG_TESTING:-0}" == 1 ]]; then
        configured=${!test_variable:-}
        [[ -n "$configured" && -x "$configured" ]] && printf '%s\n' "$configured"
        return 0
    fi
    command -v "$command_name" 2>/dev/null || true
}

TIMEOUT_BIN=$(command -v timeout 2>/dev/null || true)
SS_BIN=$(select_probe TOMCAT_DIAG_SS ss)
JCMD_BIN=$(select_probe TOMCAT_DIAG_JCMD jcmd)
JSTAT_BIN=$(select_probe TOMCAT_DIAG_JSTAT jstat)

run_bounded() {
    local seconds=$1
    shift
    [[ -n "$TIMEOUT_BIN" ]] || return 127
    "$TIMEOUT_BIN" "$seconds" "$@"
}

canonical_directory() {
    local path=$1
    [[ -d "$path" ]] || return 1
    (cd "$path" 2>/dev/null && pwd -P)
}

read_cmdline_lines() {
    local pid=$1 cmdline
    cmdline="$PROC_ROOT/$pid/cmdline"
    [[ -r "$cmdline" ]] || return 1
    tr '\0' '\n' < "$cmdline"
}

cmdline_property() {
    local pid=$1 property=$2 argument
    while IFS= read -r argument; do
        case "$argument" in
            "-D$property="*)
                printf '%s\n' "${argument#*=}"
                return 0
                ;;
        esac
    done < <(read_cmdline_lines "$pid" 2>/dev/null)
    return 1
}

is_tomcat_pid() {
    local pid=$1 argument
    [[ -r "$PROC_ROOT/$pid/cmdline" ]] || return 1
    while IFS= read -r argument; do
        [[ "$argument" == org.apache.catalina.startup.Bootstrap ]] && return 0
    done < <(read_cmdline_lines "$pid" 2>/dev/null)
    return 1
}

path_matches() {
    local expected=$1 actual=$2 expected_real actual_real
    expected_real=$(canonical_directory "$expected" 2>/dev/null || printf '%s' "$expected")
    actual_real=$(canonical_directory "$actual" 2>/dev/null || printf '%s' "$actual")
    [[ "$expected_real" == "$actual_real" ]]
}

pid_matches_requested_instance() {
    local pid=$1 pid_home pid_base
    is_tomcat_pid "$pid" || return 1
    pid_home=$(cmdline_property "$pid" catalina.home 2>/dev/null || true)
    pid_base=$(cmdline_property "$pid" catalina.base 2>/dev/null || true)
    if [[ -n "$CATALINA_HOME_ARG" && -n "$pid_home" ]]; then
        path_matches "$CATALINA_HOME_ARG" "$pid_home" || return 1
    fi
    if [[ -n "$CATALINA_BASE_ARG" && -n "$pid_base" ]]; then
        path_matches "$CATALINA_BASE_ARG" "$pid_base" || return 1
    fi
    return 0
}

discover_matching_pids() {
    local directory pid
    for directory in "$PROC_ROOT"/[0-9]*; do
        [[ -d "$directory" ]] || continue
        pid=${directory##*/}
        pid_matches_requested_instance "$pid" && printf '%s\n' "$pid"
    done
}

if [[ -n "$TARGET_PID" ]]; then
    [[ -d "$PROC_ROOT/$TARGET_PID" ]] || die "PID $TARGET_PID does not exist"
    pid_matches_requested_instance "$TARGET_PID" || die "PID $TARGET_PID does not contain the Tomcat Bootstrap main class or does not match the requested instance"
else
    mapfile -t MATCHING_PIDS < <(discover_matching_pids)
    if ((${#MATCHING_PIDS[@]} == 1)); then
        TARGET_PID=${MATCHING_PIDS[0]}
    elif ((${#MATCHING_PIDS[@]} > 1)); then
        die "multiple Tomcat processes match; specify --pid or --catalina-base"
    fi
fi

if [[ -z "$CATALINA_HOME_ARG" && -n "$TARGET_PID" ]]; then
    CATALINA_HOME_ARG=$(cmdline_property "$TARGET_PID" catalina.home 2>/dev/null || true)
fi
if [[ -z "$CATALINA_BASE_ARG" && -n "$TARGET_PID" ]]; then
    CATALINA_BASE_ARG=$(cmdline_property "$TARGET_PID" catalina.base 2>/dev/null || true)
fi
CATALINA_HOME_ARG=${CATALINA_HOME_ARG:-${CATALINA_HOME:-}}
CATALINA_BASE_ARG=${CATALINA_BASE_ARG:-${CATALINA_BASE:-}}

if [[ -z "$CATALINA_HOME_ARG" ]]; then
    for candidate in /opt/tomcat /usr/local/tomcat /usr/share/tomcat; do
        if [[ -f "$candidate/bin/catalina.sh" ]]; then
            CATALINA_HOME_ARG=$candidate
            break
        fi
    done
fi
[[ -n "$CATALINA_HOME_ARG" ]] || die "cannot determine CATALINA_HOME; use --catalina-home"
CATALINA_HOME_REAL=$(canonical_directory "$CATALINA_HOME_ARG") || die "CATALINA_HOME is not a readable directory: $CATALINA_HOME_ARG"
[[ -f "$CATALINA_HOME_REAL/bin/catalina.sh" ]] || die "CATALINA_HOME does not contain bin/catalina.sh: $CATALINA_HOME_REAL"

if [[ -z "$CATALINA_BASE_ARG" ]]; then
    CATALINA_BASE_ARG=$CATALINA_HOME_REAL
fi
CATALINA_BASE_REAL=$(canonical_directory "$CATALINA_BASE_ARG") || die "CATALINA_BASE is not a readable directory: $CATALINA_BASE_ARG"
[[ -f "$CATALINA_BASE_REAL/conf/server.xml" ]] || die "CATALINA_BASE does not contain conf/server.xml: $CATALINA_BASE_REAL"

if [[ -n "$TARGET_PID" ]]; then
    pid_home=$(cmdline_property "$TARGET_PID" catalina.home 2>/dev/null || true)
    pid_base=$(cmdline_property "$TARGET_PID" catalina.base 2>/dev/null || true)
    if [[ -z "$pid_home" && -z "$pid_base" ]]; then
        die "cannot verify PID belongs to the requested Tomcat instance: catalina.home/base are absent"
    fi
    [[ -z "$pid_home" ]] || path_matches "$CATALINA_HOME_REAL" "$pid_home" || die "PID catalina.home does not match --catalina-home"
    [[ -z "$pid_base" ]] || path_matches "$CATALINA_BASE_REAL" "$pid_base" || die "PID catalina.base does not match --catalina-base"
elif ((SAMPLE_SECONDS > 0)); then
    die "--sample requires a running Tomcat process or explicit --pid"
fi

metadata() {
    printf '%s\t%s\n' "$1" "$2" >> "$WORK_DIR/metadata.tsv"
}

: > "$WORK_DIR/metadata.tsv"
metadata tool_version "$VERSION"
metadata catalina_home "$CATALINA_HOME_REAL"
metadata catalina_base "$CATALINA_BASE_REAL"
metadata pid "${TARGET_PID:-not-running}"
metadata collection_mode "$([[ "$SAMPLE_SECONDS" == 0 ]] && printf static || printf sampled)"
metadata sample_duration_seconds "$SAMPLE_SECONDS"
metadata collected_at "$(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z')"

OS_PRETTY_NAME=""
if [[ -r /etc/os-release ]]; then
    OS_PRETTY_NAME=$(awk -F= '$1 == "PRETTY_NAME" {
        value=substr($0, index($0, "=") + 1)
        if (value ~ /^".*"$/) value=substr(value, 2, length(value) - 2)
        print value
        exit
    }' /etc/os-release 2>/dev/null || true)
fi
[[ -n "$OS_PRETTY_NAME" ]] && metadata os_pretty_name "$OS_PRETTY_NAME"
KERNEL_RELEASE=$(uname -r 2>/dev/null || true)
[[ -n "$KERNEL_RELEASE" ]] && metadata kernel_release "$KERNEL_RELEASE"
ARCHITECTURE=$(uname -m 2>/dev/null || true)
[[ -n "$ARCHITECTURE" ]] && metadata architecture "$ARCHITECTURE"

if [[ -r "$CATALINA_HOME_REAL/lib/catalina.jar" && -n "$PYTHON_BIN" ]]; then
    TOMCAT_VERSION=$("$PYTHON_BIN" -c '
import pathlib, re, sys, zipfile
try:
    with zipfile.ZipFile(pathlib.Path(sys.argv[1])) as archive:
        data = archive.read("org/apache/catalina/util/ServerInfo.properties").decode("latin-1", "replace")
except Exception:
    raise SystemExit(0)
for key in ("server.number", "server.info"):
    match = re.search(r"^" + re.escape(key) + r"\s*=\s*(.+)$", data, re.MULTILINE)
    if match:
        version = re.search(r"(?<!\d)(\d+\.\d+(?:\.\d+)?)", match.group(1))
        if version:
            print(version.group(1))
            break
' "$CATALINA_HOME_REAL/lib/catalina.jar" 2>/dev/null || true)
    [[ -z "$TOMCAT_VERSION" ]] || metadata tomcat_version "$TOMCAT_VERSION"
fi

HOST_CPU_COUNT=$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)
if [[ -z "$HOST_CPU_COUNT" && -r "$PROC_ROOT/cpuinfo" ]]; then
    HOST_CPU_COUNT=$(grep -c '^processor' "$PROC_ROOT/cpuinfo" 2>/dev/null || true)
fi
[[ "$HOST_CPU_COUNT" =~ ^[0-9]+$ ]] || HOST_CPU_COUNT=""
[[ -n "$HOST_CPU_COUNT" ]] && metadata host_cpu_count "$HOST_CPU_COUNT"

HOST_MEMORY_KB=""
if [[ -r "$PROC_ROOT/meminfo" ]]; then
    HOST_MEMORY_KB=$(awk '$1 == "MemTotal:" {print $2; exit}' "$PROC_ROOT/meminfo")
fi
if [[ "$HOST_MEMORY_KB" =~ ^[0-9]+$ ]]; then
    metadata host_memory_bytes "$((HOST_MEMORY_KB * 1024))"
fi
if [[ -n "$TARGET_PID" && -r "$PROC_ROOT/$TARGET_PID/status" ]]; then
    CPU_ALLOWED_LIST=$(awk '$1 == "Cpus_allowed_list:" {print $2; exit}' "$PROC_ROOT/$TARGET_PID/status")
    [[ -n "$CPU_ALLOWED_LIST" ]] && metadata cpu_allowed_list "$CPU_ALLOWED_LIST"
fi

extract_safe_jvm_flags() {
    local pid=$1 argument
    : > "$WORK_DIR/jvm_flags.txt"
    while IFS= read -r argument; do
        case "$argument" in
            -Xms[0-9]*|-Xmx[0-9]*|-Xss[0-9]*|-XX:MaxDirectMemorySize=[0-9]*|-XX:InitialHeapSize=[0-9]*|-XX:MaxHeapSize=[0-9]*|-XX:ThreadStackSize=[0-9]*|-XX:+Use*GC|-XX:-Use*GC)
                printf '%s\n' "$argument" >> "$WORK_DIR/jvm_flags.txt"
                ;;
        esac
    done < <(read_cmdline_lines "$pid" 2>/dev/null)
}

if [[ -n "$TARGET_PID" ]]; then
    if [[ -r "$PROC_ROOT/$TARGET_PID/limits" ]]; then
        cp -- "$PROC_ROOT/$TARGET_PID/limits" "$WORK_DIR/limits.txt" 2>/dev/null || warn_capability "process limits could not be read"
    else
        warn_capability "process limits are unavailable"
    fi
    extract_safe_jvm_flags "$TARGET_PID"
    if [[ -n "$JCMD_BIN" && -n "$TIMEOUT_BIN" ]]; then
        if run_bounded 3 "$JCMD_BIN" "$TARGET_PID" VM.flags > "$WORK_DIR/jcmd.flags.raw" 2>/dev/null; then
            grep -Eo -- '-Xms[0-9]+[kKmMgGtT]?|-Xmx[0-9]+[kKmMgGtT]?|-Xss[0-9]+[kKmMgGtT]?|-XX:(InitialHeapSize|MaxHeapSize|ThreadStackSize|MaxDirectMemorySize)=[0-9]+|-XX:[+-]Use[A-Za-z0-9]+GC' \
                "$WORK_DIR/jcmd.flags.raw" >> "$WORK_DIR/jvm_flags.txt" 2>/dev/null || true
            rm -f -- "$WORK_DIR/jcmd.flags.raw"
        else
            rm -f -- "$WORK_DIR/jcmd.flags.raw"
            warn_capability "jcmd VM.flags is unavailable for the target JVM"
        fi
        if run_bounded 3 "$JCMD_BIN" "$TARGET_PID" GC.heap_info > "$WORK_DIR/jcmd.heap_info.txt" 2>/dev/null; then
            chmod 600 "$WORK_DIR/jcmd.heap_info.txt" 2>/dev/null || true
        else
            rm -f -- "$WORK_DIR/jcmd.heap_info.txt"
            warn_capability "jcmd GC.heap_info is unavailable for the target JVM"
        fi
        if run_bounded 3 "$JCMD_BIN" "$TARGET_PID" VM.system_properties > "$WORK_DIR/jcmd.system_properties.raw" 2>/dev/null; then
            if ! "$PYTHON_BIN" "$SCRIPT_DIR/tomcat_analyze.py" \
                --filter-system-properties \
                --server-xml "$CATALINA_BASE_REAL/conf/server.xml" \
                < "$WORK_DIR/jcmd.system_properties.raw" \
                > "$WORK_DIR/jvm_properties.tsv"; then
                rm -f -- "$WORK_DIR/jvm_properties.tsv"
                warn_capability "referenced JVM system properties could not be filtered"
            fi
            rm -f -- "$WORK_DIR/jcmd.system_properties.raw"
        else
            rm -f -- "$WORK_DIR/jcmd.system_properties.raw"
            warn_capability "jcmd VM.system_properties is unavailable; unresolved Tomcat placeholders remain unknown"
        fi
    else
        warn_capability "jcmd or timeout is unavailable; JVM runtime flags/heap details are limited"
    fi
else
    warn_capability "Tomcat process is not running; runtime process, JVM, and socket metrics are unavailable"
fi

sysctl_fact() {
    local name=$1 relative=$2 value
    if [[ -r "$PROC_ROOT/sys/$relative" ]]; then
        value=$(tr -d '\r\n' < "$PROC_ROOT/sys/$relative")
        [[ "$value" =~ ^[0-9]+$ ]] && printf '%s\t%s\n' "$name" "$value" >> "$WORK_DIR/sysctl.tsv"
    fi
}

: > "$WORK_DIR/sysctl.tsv"
sysctl_fact net.core.somaxconn net/core/somaxconn
sysctl_fact net.ipv4.tcp_max_syn_backlog net/ipv4/tcp_max_syn_backlog
sysctl_fact net.netfilter.nf_conntrack_max net/netfilter/nf_conntrack_max
sysctl_fact fs.file-max fs/file-max
sysctl_fact vm.swappiness vm/swappiness

CGROUP_DIR=""
CGroup_V2_ROOT="$SYS_ROOT/fs/cgroup"
CGroup_V1_CPU_DIR=""
CGroup_V1_MEMORY_DIR=""
CGroup_V1_PIDS_DIR=""
CGroup_V1_PIDS_ROOT=""
resolve_cgroup_v2() {
    local pid=$1 relative
    [[ -r "$PROC_ROOT/$pid/cgroup" ]] || return 1
    relative=$(awk -F: '$1 == "0" && $2 == "" {print $3; exit}' "$PROC_ROOT/$pid/cgroup")
    [[ -n "$relative" ]] || return 1
    CGROUP_DIR="$SYS_ROOT/fs/cgroup$relative"
    [[ -d "$CGROUP_DIR" ]]
}

resolve_cgroup_v1() {
    local pid=$1 controllers relative candidate
    [[ -r "$PROC_ROOT/$pid/cgroup" ]] || return 1
    while IFS=: read -r _ controllers relative; do
        case ",$controllers," in
            *,cpu,*)
                if [[ -z "$CGroup_V1_CPU_DIR" ]]; then
                    for candidate in \
                        "$SYS_ROOT/fs/cgroup/$controllers$relative" \
                        "$SYS_ROOT/fs/cgroup/cpu,cpuacct$relative" \
                        "$SYS_ROOT/fs/cgroup/cpuacct,cpu$relative" \
                        "$SYS_ROOT/fs/cgroup/cpu$relative"; do
                        if [[ -d "$candidate" ]]; then
                            CGroup_V1_CPU_DIR=$candidate
                            break
                        fi
                    done
                fi
                ;;
        esac
        case ",$controllers," in
            *,memory,*)
                for candidate in \
                    "$SYS_ROOT/fs/cgroup/$controllers$relative" \
                    "$SYS_ROOT/fs/cgroup/memory$relative"; do
                    if [[ -d "$candidate" ]]; then
                        CGroup_V1_MEMORY_DIR=$candidate
                        break
                    fi
                done
                ;;
        esac
        case ",$controllers," in
            *,pids,*)
                for candidate in \
                    "$SYS_ROOT/fs/cgroup/$controllers$relative" \
                    "$SYS_ROOT/fs/cgroup/pids$relative"; do
                    if [[ -d "$candidate" ]]; then
                        CGroup_V1_PIDS_DIR=$candidate
                        CGroup_V1_PIDS_ROOT=${candidate%"$relative"}
                        break
                    fi
                done
                ;;
        esac
    done < "$PROC_ROOT/$pid/cgroup"
    [[ -d "$CGroup_V1_CPU_DIR" || -d "$CGroup_V1_MEMORY_DIR" || -d "$CGroup_V1_PIDS_DIR" ]]
}

append_cgroup_v1_ancestor_limits() {
    local leaf=$1 controller=$2 current parent filename
    current=$leaf
    case "$controller" in
        cpu)
            while [[ "$current" == "$SYS_ROOT/fs/cgroup"/* ]]; do
                if [[ -r "$current/cpu.cfs_quota_us" && -r "$current/cpu.cfs_period_us" ]]; then
                    printf '%s %s\n' \
                        "$(tr -d '\r\n' < "$current/cpu.cfs_quota_us")" \
                        "$(tr -d '\r\n' < "$current/cpu.cfs_period_us")" \
                        >> "$WORK_DIR/cgroup.cpu.limits.tsv"
                fi
                parent=${current%/*}
                [[ "$parent" != "$current" ]] || break
                current=$parent
            done
            ;;
        memory)
            filename=memory.limit_in_bytes
            while [[ "$current" == "$SYS_ROOT/fs/cgroup"/* ]]; do
                if [[ -r "$current/$filename" ]]; then
                    tr -d '\r' < "$current/$filename" >> "$WORK_DIR/cgroup.memory.limits.tsv"
                fi
                parent=${current%/*}
                [[ "$parent" != "$current" ]] || break
                current=$parent
            done
            ;;
        pids)
            filename=pids.max
            while [[ "$current" == "$SYS_ROOT/fs/cgroup"/* ]]; do
                if [[ -r "$current/$filename" ]]; then
                    tr -d '\r' < "$current/$filename" >> "$WORK_DIR/cgroup.pids.limits.tsv"
                fi
                parent=${current%/*}
                [[ "$parent" != "$current" ]] || break
                current=$parent
            done
            ;;
    esac
}

append_cgroup_v2_ancestor_limits() {
    local leaf=$1 current parent
    current=$leaf
    while [[ "$current" == "$SYS_ROOT/fs/cgroup"/* || "$current" == "$SYS_ROOT/fs/cgroup" ]]; do
        if [[ -r "$current/cpu.max" ]]; then
            tr -d '\r' < "$current/cpu.max" >> "$WORK_DIR/cgroup.cpu.limits.tsv"
        fi
        if [[ -r "$current/memory.max" ]]; then
            tr -d '\r' < "$current/memory.max" >> "$WORK_DIR/cgroup.memory.limits.tsv"
        fi
        if [[ -r "$current/pids.max" ]]; then
            tr -d '\r' < "$current/pids.max" >> "$WORK_DIR/cgroup.pids.limits.tsv"
        fi
        [[ "$current" != "$SYS_ROOT/fs/cgroup" ]] || break
        parent=${current%/*}
        [[ "$parent" != "$current" ]] || break
        current=$parent
    done
}

if [[ -n "$TARGET_PID" ]] && resolve_cgroup_v2 "$TARGET_PID"; then
    : > "$WORK_DIR/cgroup.cpu.limits.tsv"
    : > "$WORK_DIR/cgroup.memory.limits.tsv"
    : > "$WORK_DIR/cgroup.pids.limits.tsv"
    append_cgroup_v2_ancestor_limits "$CGROUP_DIR"
elif [[ -n "$TARGET_PID" ]] && resolve_cgroup_v1 "$TARGET_PID"; then
    : > "$WORK_DIR/cgroup.cpu.limits.tsv"
    : > "$WORK_DIR/cgroup.memory.limits.tsv"
    : > "$WORK_DIR/cgroup.pids.limits.tsv"
    [[ -z "$CGroup_V1_CPU_DIR" ]] || append_cgroup_v1_ancestor_limits "$CGroup_V1_CPU_DIR" cpu
    [[ -z "$CGroup_V1_MEMORY_DIR" ]] || append_cgroup_v1_ancestor_limits "$CGroup_V1_MEMORY_DIR" memory
    [[ -z "$CGroup_V1_PIDS_DIR" ]] || append_cgroup_v1_ancestor_limits "$CGroup_V1_PIDS_DIR" pids
else
    warn_capability "cgroup limits are unavailable; host resources will be used when possible"
fi

read_status_kb() {
    local name=$1 file=$2
    [[ -r "$file" ]] || return 0
    awk -v key="$name:" '$1 == key {print $2; exit}' "$file"
}

read_process_stat_values() {
    local file=$1 line rest
    [[ -r "$file" ]] || return 0
    IFS= read -r line < "$file" || return 0
    rest=${line##*) }
    awk '{print $10 "\t" ($12 + $13)}' <<< "$rest"
}

read_process_starttime() {
    local file=$1 line rest
    [[ -r "$file" ]] || return 0
    IFS= read -r line < "$file" || return 0
    rest=${line##*) }
    awk '{print $20}' <<< "$rest"
}

read_system_ticks() {
    [[ -r "$PROC_ROOT/stat" ]] || return 0
    awk '$1 == "cpu" {sum=0; for (i=2; i<=NF; i++) sum += $i; print sum; exit}' "$PROC_ROOT/stat"
}

read_process_io() {
    local file=$1 key
    [[ -r "$file" ]] || { printf '\t\n'; return; }
    for key in read_bytes write_bytes; do
        awk -v key="$key:" '$1 == key {print $2; exit}' "$file"
    done | paste -sd '\t' -
}

read_psi_total() {
    local file=$1 kind=$2
    [[ -r "$file" ]] || return 0
    awk -v kind="$kind" '$1 == kind {for (i=2; i<=NF; i++) if ($i ~ /^total=/) {sub(/^total=/, "", $i); print $i; exit}}' "$file"
}

read_protocol_counter() {
    local file=$1 section=$2 key=$3
    [[ -r "$file" ]] || return 0
    awk -v section="$section:" -v key="$key" '
        $1 == section && !found {
            for (i=2; i<=NF; i++) field_number[$i]=i
            found=1
            next
        }
        $1 == section && found {
            if (key in field_number) print $field_number[key]
            exit
        }
    ' "$file"
}

read_cgroup_key() {
    local file=$1 key=$2
    [[ -r "$file" ]] || return 0
    awk -v key="$key" '$1 == key {print $2; exit}' "$file"
}

collect_cgroup_pids_hierarchy() {
    local leaf=$1 root=$2 mode=$3 current parent current_value max_value
    local best_current="" best_limit="" local_events="" hierarchical_events="" better
    [[ -n "$leaf" && -n "$root" && -d "$leaf" && -d "$root" ]] || return 0
    if [[ "$mode" == v2 ]]; then
        hierarchical_events=$(read_cgroup_key "$leaf/pids.events" max)
        local_events=$(read_cgroup_key "$leaf/pids.events.local" max)
    else
        # cgroup v1 pids.events counts failures originating in this cgroup,
        # including failures caused by an ancestor limit.
        local_events=$(read_cgroup_key "$leaf/pids.events" max)
    fi
    [[ "$local_events" =~ ^[0-9]+$ ]] || local_events=""
    [[ "$hierarchical_events" =~ ^[0-9]+$ ]] || hierarchical_events=""
    current=$leaf
    while [[ "$current" == "$root" || "$current" == "$root"/* ]]; do
        current_value=""; max_value=""
        [[ -r "$current/pids.current" ]] && current_value=$(tr -d '\r\n' < "$current/pids.current")
        [[ -r "$current/pids.max" ]] && max_value=$(tr -d '\r\n' < "$current/pids.max")
        if [[ "$current_value" =~ ^[0-9]+$ && "$max_value" =~ ^[0-9]+$ && "$max_value" -gt 0 ]]; then
            better=0
            if [[ -z "$best_limit" ]]; then
                better=1
            elif awk -v current="$current_value" -v limit="$max_value" \
                -v best_current="$best_current" -v best_limit="$best_limit" \
                'BEGIN {exit !((current / limit) > (best_current / best_limit))}'; then
                better=1
            fi
            if ((better)); then
                best_current=$current_value
                best_limit=$max_value
            fi
        fi
        [[ "$current" != "$root" ]] || break
        parent=${current%/*}
        [[ "$parent" != "$current" ]] || break
        current=$parent
    done
    printf 'current=%s\nlimit=%s\nlocal_events=%s\nhierarchical_events=%s\n' \
        "$best_current" "$best_limit" "$local_events" "$hierarchical_events"
}

count_fd() {
    local path=$1
    [[ -d "$path" ]] || return 0
    find "$path" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' '
}

count_pid_connections() {
    local pid=$1
    [[ -n "$SS_BIN" && -n "$TIMEOUT_BIN" ]] || return 0
    run_bounded 3 "$SS_BIN" -Htanp 2>/dev/null | \
        awk -v marker="pid=$pid," 'index($0, marker) {count++} END {if (count) print count}'
}

collect_jstat_values() {
    local pid=$1 output
    [[ -n "$pid" && -n "$JSTAT_BIN" && -n "$TIMEOUT_BIN" ]] || return 0
    if ! output=$(run_bounded 3 "$JSTAT_BIN" -gcutil "$pid" 2>/dev/null); then
        warn_capability "jstat GC metrics are unavailable for the target JVM"
        return 0
    fi
    awk '
        NR == 1 {
            for (i=1; i<=NF; i++) column[$i]=i
            next
        }
        NF && ("YGC" in column) && ("FGC" in column) && ("GCT" in column) {
            ygc=$column["YGC"]
            fgc=$column["FGC"]
            gct=$column["GCT"]
            if (ygc ~ /^[0-9]+$/ && fgc ~ /^[0-9]+$/ && gct ~ /^[0-9.]+$/) {
                valid=sprintf("%s\t%s\t%.0f", ygc, fgc, gct * 1000)
            }
        }
        END {if (valid != "") print valid}
    ' <<< "$output"
}

collect_status_values() {
    local args
    [[ -n "$STATUS_URL" && -n "$PYTHON_BIN" && -n "$TIMEOUT_BIN" ]] || return 0
    args=("$SCRIPT_DIR/tomcat_analyze.py" --fetch-status-url "$STATUS_URL" --status-lines)
    if [[ -n "$STATUS_USER" ]]; then
        args+=(--status-user "$STATUS_USER" --status-password-file "$STATUS_PASSWORD_FILE")
    fi
    if ! run_bounded 4 "$PYTHON_BIN" "${args[@]}" 2>/dev/null; then
        warn_capability "Tomcat Manager Status XML could not be sampled"
        return 0
    fi
}

pressure_path() {
    local resource=$1
    if [[ -n "$CGROUP_DIR" && -r "$CGROUP_DIR/$resource.pressure" ]]; then
        printf '%s\n' "$CGROUP_DIR/$resource.pressure"
    else
        printf '%s\n' "$PROC_ROOT/pressure/$resource"
    fi
}

write_samples_header() {
    printf '%s\n' \
        $'epoch\tfd_count\trss_kb\tmem_available_kb\tswap_kb\tprocess_threads\tmajflt\tproc_ticks\tsystem_ticks\tread_bytes\twrite_bytes\tcpu_psi_some_total\tmemory_psi_some_total\tmemory_psi_full_total\tio_psi_some_total\tio_psi_full_total\tconntrack_count\ttcp_out_segs\ttcp_retrans_segs\tlisten_overflows\tlisten_drops\tcgroup_throttled_usec\tcgroup_oom\tcgroup_oom_kill\tcgroup_pids_current\tcgroup_pids_constrained_current\tcgroup_pids_constrained_limit\tcgroup_pids_local_events_max\tcgroup_pids_hierarchical_events_max\theap_used_bytes\tygc\tfgc\tgct_ms\tactive_connections\tconnector_name\tthread_busy\tthread_max\trequest_count\terror_count\tprocessing_time_ms' \
        > "$WORK_DIR/samples.tsv"
}

collect_sample() {
    local epoch fd_count rss_kb mem_available_kb swap_kb process_threads majflt proc_ticks system_ticks
    local read_bytes write_bytes cpu_psi memory_psi_some memory_psi_full io_psi_some io_psi_full
    local conntrack tcp_out tcp_retrans listen_overflows listen_drops throttled_usec cgroup_oom cgroup_oom_kill cgroup_pids_current cgroup_pids_constrained_current cgroup_pids_constrained_limit cgroup_pids_local_events cgroup_pids_hierarchical_events active_connections
    local ygc fgc gct_ms connector_name thread_busy thread_max request_count error_count processing_time_ms heap_used_bytes status_line status_key status_value
    local pids_line pids_key pids_value
    epoch=$(date +%s)
    fd_count=""; rss_kb=""; swap_kb=""; process_threads=""; majflt=""; proc_ticks=""; read_bytes=""; write_bytes=""; active_connections=""
    if [[ -n "$TARGET_PID" ]]; then
        [[ -d "$PROC_ROOT/$TARGET_PID" ]] || return 3
        current_starttime=$(read_process_starttime "$PROC_ROOT/$TARGET_PID/stat")
        if [[ -n "$TARGET_STARTTIME" && "$current_starttime" != "$TARGET_STARTTIME" ]]; then
            return 3
        fi
        fd_count=$(count_fd "$PROC_ROOT/$TARGET_PID/fd")
        rss_kb=$(read_status_kb VmRSS "$PROC_ROOT/$TARGET_PID/status")
        swap_kb=$(read_status_kb VmSwap "$PROC_ROOT/$TARGET_PID/status")
        process_threads=$(read_status_kb Threads "$PROC_ROOT/$TARGET_PID/status")
        IFS=$'\t' read -r majflt proc_ticks < <(read_process_stat_values "$PROC_ROOT/$TARGET_PID/stat")
        IFS=$'\t' read -r read_bytes write_bytes < <(read_process_io "$PROC_ROOT/$TARGET_PID/io")
        active_connections=$(count_pid_connections "$TARGET_PID")
    fi
    mem_available_kb=$(read_status_kb MemAvailable "$PROC_ROOT/meminfo")
    system_ticks=$(read_system_ticks)
    cpu_psi=$(read_psi_total "$(pressure_path cpu)" some)
    memory_psi_some=$(read_psi_total "$(pressure_path memory)" some)
    memory_psi_full=$(read_psi_total "$(pressure_path memory)" full)
    io_psi_some=$(read_psi_total "$(pressure_path io)" some)
    io_psi_full=$(read_psi_total "$(pressure_path io)" full)
    conntrack=""
    [[ -r "$PROC_ROOT/sys/net/netfilter/nf_conntrack_count" ]] && conntrack=$(tr -d '\r\n' < "$PROC_ROOT/sys/net/netfilter/nf_conntrack_count")
    tcp_out=$(read_protocol_counter "$PROC_ROOT/net/snmp" Tcp OutSegs)
    tcp_retrans=$(read_protocol_counter "$PROC_ROOT/net/snmp" Tcp RetransSegs)
    listen_overflows=$(read_protocol_counter "$PROC_ROOT/net/netstat" TcpExt ListenOverflows)
    listen_drops=$(read_protocol_counter "$PROC_ROOT/net/netstat" TcpExt ListenDrops)
    throttled_usec=""; cgroup_oom=""; cgroup_oom_kill=""; cgroup_pids_current=""; cgroup_pids_constrained_current=""; cgroup_pids_constrained_limit=""; cgroup_pids_local_events=""; cgroup_pids_hierarchical_events=""
    if [[ -n "$CGROUP_DIR" ]]; then
        throttled_usec=$(read_cgroup_key "$CGROUP_DIR/cpu.stat" throttled_usec)
        cgroup_oom=$(read_cgroup_key "$CGROUP_DIR/memory.events" oom)
        cgroup_oom_kill=$(read_cgroup_key "$CGROUP_DIR/memory.events" oom_kill)
        [[ -r "$CGROUP_DIR/pids.current" ]] && cgroup_pids_current=$(tr -d '\r\n' < "$CGROUP_DIR/pids.current")
        while IFS= read -r pids_line; do
            [[ "$pids_line" == *=* ]] || continue
            pids_key=${pids_line%%=*}
            pids_value=${pids_line#*=}
            case "$pids_key" in
                current) cgroup_pids_constrained_current=$pids_value ;;
                limit) cgroup_pids_constrained_limit=$pids_value ;;
                local_events) cgroup_pids_local_events=$pids_value ;;
                hierarchical_events) cgroup_pids_hierarchical_events=$pids_value ;;
            esac
        done < <(collect_cgroup_pids_hierarchy "$CGROUP_DIR" "$CGroup_V2_ROOT" v2)
    elif [[ -n "$CGroup_V1_PIDS_DIR" ]]; then
        [[ -r "$CGroup_V1_PIDS_DIR/pids.current" ]] && cgroup_pids_current=$(tr -d '\r\n' < "$CGroup_V1_PIDS_DIR/pids.current")
        while IFS= read -r pids_line; do
            [[ "$pids_line" == *=* ]] || continue
            pids_key=${pids_line%%=*}
            pids_value=${pids_line#*=}
            case "$pids_key" in
                current) cgroup_pids_constrained_current=$pids_value ;;
                limit) cgroup_pids_constrained_limit=$pids_value ;;
                local_events) cgroup_pids_local_events=$pids_value ;;
                hierarchical_events) cgroup_pids_hierarchical_events=$pids_value ;;
            esac
        done < <(collect_cgroup_pids_hierarchy "$CGroup_V1_PIDS_DIR" "$CGroup_V1_PIDS_ROOT" v1)
    fi
    ygc=""; fgc=""; gct_ms=""
    IFS=$'\t' read -r ygc fgc gct_ms < <(collect_jstat_values "$TARGET_PID")
    connector_name=""; thread_busy=""; thread_max=""; request_count=""; error_count=""; processing_time_ms=""; heap_used_bytes=""
    while IFS= read -r status_line; do
        [[ "$status_line" == *=* ]] || continue
        status_key=${status_line%%=*}
        status_value=${status_line#*=}
        case "$status_key" in
            connector_name) connector_name=$status_value ;;
            thread_busy) thread_busy=$status_value ;;
            thread_max) thread_max=$status_value ;;
            request_count) request_count=$status_value ;;
            error_count) error_count=$status_value ;;
            processing_time_ms) processing_time_ms=$status_value ;;
            heap_used_bytes) heap_used_bytes=$status_value ;;
        esac
    done < <(collect_status_values)
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$epoch" "$fd_count" "$rss_kb" "$mem_available_kb" "$swap_kb" "$process_threads" "$majflt" "$proc_ticks" "$system_ticks" \
        "$read_bytes" "$write_bytes" "$cpu_psi" "$memory_psi_some" "$memory_psi_full" "$io_psi_some" "$io_psi_full" \
        "$conntrack" "$tcp_out" "$tcp_retrans" "$listen_overflows" "$listen_drops" "$throttled_usec" "$cgroup_oom" "$cgroup_oom_kill" "$cgroup_pids_current" "$cgroup_pids_constrained_current" "$cgroup_pids_constrained_limit" "$cgroup_pids_local_events" "$cgroup_pids_hierarchical_events" \
        "$heap_used_bytes" "$ygc" "$fgc" "$gct_ms" "$active_connections" "$connector_name" "$thread_busy" "$thread_max" "$request_count" "$error_count" "$processing_time_ms" >> "$WORK_DIR/samples.tsv"
}

write_samples_header
TARGET_STARTTIME=""
if [[ -n "$TARGET_PID" ]]; then
    TARGET_STARTTIME=$(read_process_starttime "$PROC_ROOT/$TARGET_PID/stat")
fi
SAMPLE_START=$(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z')
metadata sample_started_at "$SAMPLE_START"
successful_samples=0
failed_samples=0
elapsed=0
if collect_sample; then
    successful_samples=$((successful_samples + 1))
    if [[ "${TOMCAT_DIAG_TESTING:-0}" == 1 && -n "${TOMCAT_DIAG_SAMPLE_MARKER:-}" ]]; then
        : > "$TOMCAT_DIAG_SAMPLE_MARKER"
    fi
else
    failed_samples=$((failed_samples + 1))
    INCOMPLETE=1
fi

if ((SAMPLE_SECONDS > 0)); then
    while ((elapsed < SAMPLE_SECONDS)); do
        sleep "$SAMPLE_INTERVAL"
        elapsed=$((elapsed + 5))
        if collect_sample; then
            successful_samples=$((successful_samples + 1))
        else
            failed_samples=$((failed_samples + 1))
            INCOMPLETE=1
            break
        fi
    done
fi
metadata sample_duration_seconds "$elapsed"
metadata sample_ended_at "$(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z')"
metadata successful_samples "$successful_samples"
metadata failed_samples "$failed_samples"
metadata incomplete "$INCOMPLETE"

write_fallback_report() {
    if ! (set -o noclobber; : > "$OUTPUT") 2>/dev/null; then
        die "output already exists: $OUTPUT"
    fi
    chmod 600 "$OUTPUT" 2>/dev/null || true
    {
        printf 'Tomcat Performance Diagnosis - INCOMPLETE\n'
        printf 'READ-ONLY: no system, JVM, or Tomcat settings were changed\n\n'
        printf 'Python 3.8+ is unavailable; full XML and diagnostic rule analysis was not executed.\n'
        printf 'CATALINA_HOME: %s\n' "$CATALINA_HOME_REAL"
        printf 'CATALINA_BASE: %s\n' "$CATALINA_BASE_REAL"
        printf 'PID: %s\n' "${TARGET_PID:-not-running}"
        [[ -z "$OS_PRETTY_NAME" ]] || printf 'OS: %s\n' "$OS_PRETTY_NAME"
        [[ -z "$KERNEL_RELEASE" ]] || printf 'Kernel: %s\n' "$KERNEL_RELEASE"
        [[ -z "$ARCHITECTURE" ]] || printf 'Architecture: %s\n' "$ARCHITECTURE"
        printf '\nInstall Python 3.8+ and run again for evidence-based recommendations.\n\n'
        printf 'READ-ONLY: no system, JVM, or Tomcat settings were changed\n'
    } > "$OUTPUT"
}

publish_analyzer_report() {
    local output_directory output_name temporary_output
    output_directory=$(cd "$(dirname "$OUTPUT")" && pwd -P) || return 1
    output_name=$(basename "$OUTPUT")
    temporary_output=$(mktemp "$output_directory/.${output_name}.tmp.XXXXXX") || return 1
    chmod 600 "$temporary_output" 2>/dev/null || {
        rm -f -- "$temporary_output"
        return 1
    }
    if ! "$PYTHON_BIN" \
        "$SCRIPT_DIR/tomcat_analyze.py" \
        --input-dir "$WORK_DIR" \
        --output - \
        --format "$FORMAT" \
        --catalina-base "$CATALINA_BASE_REAL" > "$temporary_output"; then
        rm -f -- "$temporary_output"
        return 1
    fi
    if ! (set -o noclobber; ln -- "$temporary_output" "$OUTPUT") 2>/dev/null; then
        rm -f -- "$temporary_output"
        die "output already exists: $OUTPUT"
    fi
    rm -f -- "$temporary_output"
    chmod 600 "$OUTPUT" 2>/dev/null || true
}

if [[ -n "$PYTHON_BIN" ]]; then
    if ! publish_analyzer_report; then
        exit 2
    fi
else
    write_fallback_report
fi

chmod 600 "$OUTPUT" 2>/dev/null || true
printf 'Report: %s\n' "$OUTPUT"
if ((INCOMPLETE)); then
    exit 3
fi
exit 0
