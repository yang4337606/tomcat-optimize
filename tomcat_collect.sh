#!/usr/bin/env bash
###############################################################################
# Raw Tomcat fact collector (read-only, Bash-only)
###############################################################################

set -uo pipefail
umask 077
export LC_ALL=C

VERSION="1.0.0"
SCHEMA="tomcat-facts-v1"
CATALINA_HOME_ARG=""
CATALINA_BASE_ARG=""
TARGET_PID=""
SAMPLE_SECONDS=0
OUTPUT=""
OUTPUT_DIR=""
STATUS_URL=""
STATUS_USER=""
STATUS_PASSWORD_FILE=""
STATUS_CURL_CONFIG=""
WORK_DIR=""
FACT_ROOT=""
INCOMPLETE=0
SUCCESSFUL_SAMPLES=0
FAILED_SAMPLES=0
SAMPLE_INTERVAL=5
MAX_FACT_BYTES=$((64 * 1024 * 1024))
MAX_BUNDLE_ARCHIVE_BYTES=$((128 * 1024 * 1024))
MAX_BUNDLE_MEMBER_COUNT=10000
MAX_BUNDLE_EXPANDED_BYTES=$((512 * 1024 * 1024))

if ((BASH_VERSINFO[0] < 4)); then
    printf 'error: Bash 4 or newer is required\n' >&2
    exit 2
fi

usage() {
    cat <<'EOF'
Tomcat Raw Fact Collection
READ-ONLY: no system, JVM, or Tomcat settings are changed

Usage:
  tomcat_collect.sh [options]

Options:
  --catalina-home PATH       Tomcat installation directory
  --catalina-base PATH       Tomcat instance directory
  --pid PID                  Target Tomcat JVM process
  --sample SECONDS           Sample for 10..300 seconds (default: static only)
  --output PATH.tar.gz       New private archive (existing files are preserved)
  --output-dir PATH          New private raw-facts directory
  --status-url URL           Existing Manager Status XML URL (optional)
  --status-user USER         Manager user (optional)
  --status-password-file PATH
                             Private Manager password file (optional)
  --help                     Show this help
  --version                  Show version

The raw bundle is sensitive: it may contain server.xml, JVM properties,
credentials, tokens, internal paths, or JDBC URLs. Transfer and store it securely.
The collector never invokes Python and never calculates recommendations.
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 2
}

cleanup() {
    if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
        case "$WORK_DIR" in
            */.tomcat-collect.*|/tmp/tomcat-collect.*)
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
        --output-dir)
            (($# >= 2)) || die "$1 requires a value"
            OUTPUT_DIR=$2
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
            printf 'tomcat_collect.sh %s\n' "$VERSION"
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
[[ "$TARGET_PID" != 0 ]] || die "--pid must be a positive integer"
[[ -z "$OUTPUT" || -z "$OUTPUT_DIR" ]] || die "--output and --output-dir are mutually exclusive"
case "$STATUS_URL" in
    *$'\t'*|*$'\r'*|*$'\n'*) die "--status-url must not contain control characters" ;;
esac
if [[ -n "$STATUS_URL" ]]; then
    status_authority=${STATUS_URL#*://}
    status_authority=${status_authority%%[/?#]*}
    [[ "$status_authority" != *@* ]] || \
        die "--status-url must not contain embedded credentials"
    case "$STATUS_URL" in
        http://localhost[:/]*|http://127.0.0.1[:/]*|http://\[::1\][:/]*|https://*) ;;
        http://*) die "plain HTTP status URLs are restricted to loopback hosts" ;;
        *) die "--status-url must use http or https" ;;
    esac
    [[ "$STATUS_URL" != *#* ]] || die "--status-url must not contain a fragment"
fi
unset status_authority
if [[ -n "$STATUS_PASSWORD_FILE" || -n "$STATUS_USER" ]]; then
    [[ -n "$STATUS_URL" ]] || die "Manager credentials require --status-url"
    [[ -n "$STATUS_PASSWORD_FILE" && -n "$STATUS_USER" ]] || \
        die "--status-user and --status-password-file must be provided together"
fi
case "$STATUS_USER" in
    *$'\t'*|*$'\r'*|*$'\n'*) die "--status-user must not contain control characters" ;;
esac

if [[ -z "$OUTPUT" && -z "$OUTPUT_DIR" ]]; then
    OUTPUT="$PWD/tomcat-facts-$(date +%Y%m%d-%H%M%S).tar.gz"
fi
if [[ -n "$OUTPUT" ]]; then
    case "$OUTPUT" in
        *.tar.gz|*.tgz) ;;
        *) die "--output must end in .tar.gz or .tgz" ;;
    esac
    [[ ! -e "$OUTPUT" ]] || die "output already exists: $OUTPUT"
    OUTPUT_PARENT=$(dirname -- "$OUTPUT")
else
    [[ ! -e "$OUTPUT_DIR" ]] || die "output already exists: $OUTPUT_DIR"
    OUTPUT_PARENT=$(dirname -- "$OUTPUT_DIR")
fi
if [[ "${TOMCAT_COLLECT_TESTING:-0}" == 1 && -n "${TOMCAT_COLLECT_MAX_FACT_BYTES:-}" ]]; then
    [[ "$TOMCAT_COLLECT_MAX_FACT_BYTES" =~ ^[1-9][0-9]*$ ]] || \
        die "test fact size limit must be a positive integer"
    MAX_FACT_BYTES=$TOMCAT_COLLECT_MAX_FACT_BYTES
fi
if [[ "${TOMCAT_COLLECT_TESTING:-0}" == 1 ]]; then
    if [[ -n "${TOMCAT_COLLECT_MAX_BUNDLE_ARCHIVE_BYTES:-}" ]]; then
        [[ "$TOMCAT_COLLECT_MAX_BUNDLE_ARCHIVE_BYTES" =~ ^[1-9][0-9]*$ ]] || \
            die "test archive size limit must be a positive integer"
        MAX_BUNDLE_ARCHIVE_BYTES=$TOMCAT_COLLECT_MAX_BUNDLE_ARCHIVE_BYTES
    fi
    if [[ -n "${TOMCAT_COLLECT_MAX_BUNDLE_MEMBER_COUNT:-}" ]]; then
        [[ "$TOMCAT_COLLECT_MAX_BUNDLE_MEMBER_COUNT" =~ ^[1-9][0-9]*$ ]] || \
            die "test member count limit must be a positive integer"
        MAX_BUNDLE_MEMBER_COUNT=$TOMCAT_COLLECT_MAX_BUNDLE_MEMBER_COUNT
    fi
    if [[ -n "${TOMCAT_COLLECT_MAX_BUNDLE_EXPANDED_BYTES:-}" ]]; then
        [[ "$TOMCAT_COLLECT_MAX_BUNDLE_EXPANDED_BYTES" =~ ^[1-9][0-9]*$ ]] || \
            die "test expanded size limit must be a positive integer"
        MAX_BUNDLE_EXPANDED_BYTES=$TOMCAT_COLLECT_MAX_BUNDLE_EXPANDED_BYTES
    fi
fi
[[ -d "$OUTPUT_PARENT" ]] || die "output parent does not exist: $OUTPUT_PARENT"
OUTPUT_PARENT=$(cd "$OUTPUT_PARENT" 2>/dev/null && pwd -P) || die "output parent is unavailable"

if [[ "${TOMCAT_COLLECT_TESTING:-0}" == 1 ]]; then
    PROC_ROOT=${TOMCAT_COLLECT_PROC_ROOT:-/proc}
    SYS_ROOT=${TOMCAT_COLLECT_SYS_ROOT:-/sys}
    ETC_ROOT=${TOMCAT_COLLECT_ETC_ROOT:-/etc}
    SAMPLE_INTERVAL=${TOMCAT_COLLECT_SAMPLE_INTERVAL:-5}
else
    PROC_ROOT=/proc
    SYS_ROOT=/sys
    ETC_ROOT=/etc
fi

canonical_directory() {
    local path=$1
    [[ -d "$path" ]] || return 1
    (cd "$path" 2>/dev/null && pwd -P)
}

read_cmdline_lines() {
    local pid=$1
    [[ -r "$PROC_ROOT/$pid/cmdline" ]] || return 1
    tr '\0' '\n' < "$PROC_ROOT/$pid/cmdline"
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

read_process_starttime() {
    local file=$1 line rest value
    [[ -r "$file" ]] || return 1
    IFS= read -r line < "$file" || return 1
    [[ "$line" == *") "* ]] || return 1
    rest=${line##*) }
    value=$(awk '{print $20}' <<< "$rest")
    [[ "$value" =~ ^[0-9]+$ ]] || return 1
    printf '%s\n' "$value"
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
    pid_matches_requested_instance "$TARGET_PID" || \
        die "PID $TARGET_PID does not contain the Tomcat Bootstrap main class or does not match the requested instance"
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
[[ -n "$CATALINA_HOME_ARG" ]] || die "cannot determine CATALINA_HOME; use --catalina-home"
CATALINA_HOME_REAL=$(canonical_directory "$CATALINA_HOME_ARG") || \
    die "CATALINA_HOME is not a readable directory: $CATALINA_HOME_ARG"
[[ -f "$CATALINA_HOME_REAL/bin/catalina.sh" ]] || \
    die "CATALINA_HOME does not contain bin/catalina.sh: $CATALINA_HOME_REAL"
CATALINA_BASE_ARG=${CATALINA_BASE_ARG:-$CATALINA_HOME_REAL}
CATALINA_BASE_REAL=$(canonical_directory "$CATALINA_BASE_ARG") || \
    die "CATALINA_BASE is not a readable directory: $CATALINA_BASE_ARG"
[[ -f "$CATALINA_BASE_REAL/conf/server.xml" ]] || \
    die "CATALINA_BASE does not contain conf/server.xml: $CATALINA_BASE_REAL"

if [[ -n "$TARGET_PID" ]]; then
    pid_home=$(cmdline_property "$TARGET_PID" catalina.home 2>/dev/null || true)
    pid_base=$(cmdline_property "$TARGET_PID" catalina.base 2>/dev/null || true)
    if [[ -z "$pid_home" && -z "$pid_base" ]]; then
        die "cannot verify PID belongs to the requested Tomcat instance: catalina.home/base are absent"
    fi
    [[ -z "$pid_home" ]] || path_matches "$CATALINA_HOME_REAL" "$pid_home" || \
        die "PID catalina.home does not match --catalina-home"
    [[ -z "$pid_base" ]] || path_matches "$CATALINA_BASE_REAL" "$pid_base" || \
        die "PID catalina.base does not match --catalina-base"
elif ((SAMPLE_SECONDS > 0)); then
    die "--sample requires a running Tomcat process"
fi

TARGET_STARTTIME=""
if [[ -n "$TARGET_PID" ]]; then
    TARGET_STARTTIME=$(read_process_starttime "$PROC_ROOT/$TARGET_PID/stat" 2>/dev/null || true)
    [[ -n "$TARGET_STARTTIME" ]] || \
        die "cannot read target PID start time; refusing an unverified process snapshot"
fi

WORK_DIR=$(mktemp -d "$OUTPUT_PARENT/.tomcat-collect.XXXXXX") || die "cannot create staging directory"
chmod 700 "$WORK_DIR" 2>/dev/null || die "cannot secure staging directory"
FACT_ROOT="$WORK_DIR/$SCHEMA"
mkdir -p "$FACT_ROOT/static/host" "$FACT_ROOT/static/target" \
    "$FACT_ROOT/static/tomcat" "$FACT_ROOT/static/jvm" "$FACT_ROOT/static/sysctl" \
    "$FACT_ROOT/static/cgroup" "$FACT_ROOT/samples"
: > "$FACT_ROOT/capabilities_missing.txt"
: > "$FACT_ROOT/probe-status.tsv"
chmod 600 "$FACT_ROOT/capabilities_missing.txt" "$FACT_ROOT/probe-status.tsv"

record_probe_status() {
    local name=$1 status=$2
    printf '%s\t%s\n' "$name" "$status" >> "$FACT_ROOT/probe-status.tsv"
}

record_capability() {
    local message=$*
    if ! grep -Fqx -- "$message" "$FACT_ROOT/capabilities_missing.txt" 2>/dev/null; then
        printf '%s\n' "$message" >> "$FACT_ROOT/capabilities_missing.txt"
    fi
}

copy_fact() {
    local probe=$1 source=$2 relative=$3 required=${4:-0} destination temporary size
    destination="$FACT_ROOT/$relative"
    mkdir -p "$(dirname -- "$destination")"
    temporary="$destination.tmp.$$"
    if [[ -f "$source" && -r "$source" ]]; then
        if ! head -c "$((MAX_FACT_BYTES + 1))" -- "$source" > "$temporary" 2>/dev/null; then
            rm -f -- "$temporary"
        else
            size=$(wc -c < "$temporary" 2>/dev/null || true)
            if [[ ! "$size" =~ ^[0-9]+$ ]] || ((size > MAX_FACT_BYTES)); then
                rm -f -- "$temporary"
                record_probe_status "$probe" oversized
                record_capability "$probe exceeded the output size limit"
                ((required == 0)) || return 1
                return 0
            fi
            chmod 600 "$temporary" 2>/dev/null || true
            mv -- "$temporary" "$destination"
            record_probe_status "$probe" ok
            return 0
        fi
    fi
    rm -f -- "$temporary" "$destination"
    record_probe_status "$probe" unavailable
    record_capability "$probe is unavailable"
    ((required == 0)) || return 1
    return 0
}

select_probe() {
    local variable=$1 command_name=$2 configured=""
    if [[ "${TOMCAT_COLLECT_TESTING:-0}" == 1 ]]; then
        configured=${!variable:-}
        [[ -n "$configured" && -x "$configured" ]] && printf '%s\n' "$configured"
        return 0
    fi
    command -v "$command_name" 2>/dev/null || true
}

TIMEOUT_BIN=$(command -v timeout 2>/dev/null || true)
JCMD_BIN=$(select_probe TOMCAT_COLLECT_JCMD jcmd)
JSTAT_BIN=$(select_probe TOMCAT_COLLECT_JSTAT jstat)
SS_BIN=$(select_probe TOMCAT_COLLECT_SS ss)
CURL_BIN=$(select_probe TOMCAT_COLLECT_CURL curl)

if [[ -n "$TARGET_PID" && -z "$JSTAT_BIN" ]]; then
    record_capability "jstat is unavailable; GC runtime samples cannot be collected"
fi
if [[ -n "$TARGET_PID" && -z "$SS_BIN" ]]; then
    record_capability "ss is unavailable; target connection samples cannot be collected"
fi

escape_curl_config_value() {
    local value=$1
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    printf '%s' "$value"
}

prepare_status_curl_config() {
    local password size mode
    [[ -n "$STATUS_URL" ]] || return 0
    [[ -n "$CURL_BIN" ]] || {
        record_capability "curl is unavailable; Manager Status XML cannot be sampled"
        return 0
    }
    STATUS_CURL_CONFIG="$WORK_DIR/.manager-curl.conf"
    : > "$STATUS_CURL_CONFIG"
    chmod 600 "$STATUS_CURL_CONFIG" 2>/dev/null || die "cannot secure Manager curl configuration"
    if [[ -n "$STATUS_USER" ]]; then
        [[ -f "$STATUS_PASSWORD_FILE" && -r "$STATUS_PASSWORD_FILE" && ! -L "$STATUS_PASSWORD_FILE" ]] || \
            die "status password file must be a readable regular file"
        size=$(wc -c < "$STATUS_PASSWORD_FILE" 2>/dev/null || printf '%s' 0)
        [[ "$size" =~ ^[0-9]+$ ]] || die "status password file size is unavailable"
        ((size > 0 && size <= 4096)) || die "status password file must contain 1..4096 bytes"
        mode=$(stat -c '%a' "$STATUS_PASSWORD_FILE" 2>/dev/null || true)
        if [[ "$mode" =~ ^[0-7]+$ ]] && ((8#$mode & 077)); then
            die "status password file must not be accessible by group or others"
        fi
        IFS= read -r password < "$STATUS_PASSWORD_FILE" || true
        [[ -n "$password" ]] || die "status password file is empty"
        if [[ "$password" == *$'\t'* || "$password" == *$'\r'* || "$password" == *$'\n'* ]]; then
            die "status password must not contain control characters"
        fi
        if (( $(printf '%s' "$password" | wc -c) != size )); then
            die "status password must be a single line without a trailing newline"
        fi
        printf 'user = "%s:%s"\n' \
            "$(escape_curl_config_value "$STATUS_USER")" \
            "$(escape_curl_config_value "$password")" \
            > "$STATUS_CURL_CONFIG"
        unset password
    fi
}

capture_command() {
    local probe=$1 relative=$2 maximum=$3 seconds=$4
    shift 4
    local destination temporary size
    local -a pipeline_status
    destination="$FACT_ROOT/$relative"
    mkdir -p "$(dirname -- "$destination")"
    temporary="$destination.tmp.$$"
    if [[ -z "$TIMEOUT_BIN" ]]; then
        record_probe_status "$probe" unavailable
        record_capability "$probe is unavailable because timeout is missing"
        return 1
    fi
    "$TIMEOUT_BIN" "$seconds" "$@" 2>/dev/null | \
        head -c "$((maximum + 1))" > "$temporary"
    pipeline_status=("${PIPESTATUS[@]}")
    size=$(wc -c < "$temporary" 2>/dev/null || printf '%s' 0)
    if [[ ! "$size" =~ ^[0-9]+$ ]] || ((size > maximum)); then
        rm -f -- "$temporary"
        record_probe_status "$probe" oversized
        record_capability "$probe exceeded the output size limit"
        return 1
    fi
    if ((pipeline_status[0] != 0 || pipeline_status[1] != 0)); then
        rm -f -- "$temporary"
        record_probe_status "$probe" failed
        record_capability "$probe failed or timed out"
        return 1
    fi
    chmod 600 "$temporary" 2>/dev/null || true
    mv -- "$temporary" "$destination"
    record_probe_status "$probe" ok
    return 0
}

capture_text_command() {
    local probe=$1 relative=$2 maximum=$3
    shift 3
    capture_command "$probe" "$relative" "$maximum" 3 "$@"
}

capture_pipeline_command() {
    local probe=$1 relative=$2 maximum=$3 seconds=$4 marker=$5
    shift 5
    local destination temporary size
    local -a pipeline_status
    destination="$FACT_ROOT/$relative"
    mkdir -p "$(dirname -- "$destination")"
    temporary="$destination.tmp.$$"
    if [[ -z "$TIMEOUT_BIN" ]]; then
        record_probe_status "$probe" unavailable
        record_capability "$probe is unavailable because timeout is missing"
        return 1
    fi
    "$TIMEOUT_BIN" "$seconds" "$@" 2>/dev/null | \
        awk -v marker="$marker" 'index($0, marker)' | \
        head -c "$((maximum + 1))" > "$temporary"
    pipeline_status=("${PIPESTATUS[@]}")
    size=$(wc -c < "$temporary" 2>/dev/null || printf '%s' 0)
    if [[ ! "$size" =~ ^[0-9]+$ ]] || ((size > maximum)); then
        rm -f -- "$temporary"
        record_probe_status "$probe" oversized
        record_capability "$probe exceeded the output size limit"
        return 1
    fi
    if ((pipeline_status[0] != 0 || pipeline_status[1] != 0 || pipeline_status[2] != 0)); then
        rm -f -- "$temporary"
        record_probe_status "$probe" failed
        record_capability "$probe failed or timed out"
        return 1
    fi
    chmod 600 "$temporary" 2>/dev/null || true
    mv -- "$temporary" "$destination"
    record_probe_status "$probe" ok
    return 0
}

collect_manager_status() {
    local destination=$1 temporary size maximum
    local -a pipeline_status
    [[ -n "$STATUS_URL" && -n "$CURL_BIN" && -n "$TIMEOUT_BIN" ]] || return 0
    temporary="$destination.tmp.$$"
    maximum=$((2 * 1024 * 1024))
    "$TIMEOUT_BIN" 6 "$CURL_BIN" \
        --config "$STATUS_CURL_CONFIG" \
        --url "$STATUS_URL" \
        --proto '=http,https' \
        --connect-timeout 2 \
        --max-time 4 \
        --max-filesize "$maximum" \
        --max-redirs 0 \
        --silent --show-error --fail \
        2>/dev/null | head -c "$((maximum + 1))" > "$temporary"
    pipeline_status=("${PIPESTATUS[@]}")
    size=$(wc -c < "$temporary" 2>/dev/null || printf '%s' 0)
    if [[ ! "$size" =~ ^[0-9]+$ ]] || ((size > maximum)); then
        rm -f -- "$temporary"
        record_probe_status manager-status oversized
        record_capability "Tomcat Manager Status XML exceeded the size limit"
        return 0
    fi
    if ((pipeline_status[0] != 0 || pipeline_status[1] != 0)); then
        rm -f -- "$temporary"
        record_probe_status manager-status failed
        record_capability "Tomcat Manager Status XML could not be sampled"
        return 0
    fi
    chmod 600 "$temporary" 2>/dev/null || true
    mv -- "$temporary" "$destination"
    record_probe_status manager-status ok
}

collect_fd_names() {
    local source=$1 destination=$2 temporary size
    local -a pipeline_status
    temporary="$destination.tmp.$$"
    if [[ ! -d "$source" ]]; then
        record_probe_status target-fd unavailable
        record_capability "target FD directory could not be enumerated"
        return 1
    fi
    find "$source" -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null | \
        head -c "$((MAX_FACT_BYTES + 1))" > "$temporary"
    pipeline_status=("${PIPESTATUS[@]}")
    size=$(wc -c < "$temporary" 2>/dev/null || printf '%s' 0)
    if [[ ! "$size" =~ ^[0-9]+$ ]] || ((size > MAX_FACT_BYTES)); then
        rm -f -- "$temporary"
        record_probe_status target-fd oversized
        record_capability "target FD enumeration exceeded the output size limit"
        return 1
    fi
    if ((pipeline_status[0] != 0 || pipeline_status[1] != 0)); then
        rm -f -- "$temporary"
        record_probe_status target-fd unavailable
        record_capability "target FD directory could not be enumerated"
        return 1
    fi
    chmod 600 "$temporary" 2>/dev/null || true
    mv -- "$temporary" "$destination"
    record_probe_status target-fd ok
}

prepare_status_curl_config

copy_fact os-release "$ETC_ROOT/os-release" static/host/os-release
capture_text_command uname-release static/host/uname-release.txt 4096 uname -r || true
capture_text_command uname-machine static/host/uname-machine.txt 4096 uname -m || true
capture_text_command online-cpus static/host/nprocessors-onln.txt 4096 getconf _NPROCESSORS_ONLN || true
copy_fact host-meminfo "$PROC_ROOT/meminfo" static/host/proc-meminfo
copy_fact host-stat "$PROC_ROOT/stat" static/host/proc-stat
copy_fact server-xml "$CATALINA_BASE_REAL/conf/server.xml" static/tomcat/server.xml 1 || \
    die "server.xml could not be collected"
copy_fact catalina-jar "$CATALINA_HOME_REAL/lib/catalina.jar" static/tomcat/catalina.jar

if [[ -n "$TARGET_PID" ]]; then
    copy_fact target-cmdline "$PROC_ROOT/$TARGET_PID/cmdline" static/target/cmdline.bin 1 || \
        die "target cmdline could not be collected"
    copy_fact target-status "$PROC_ROOT/$TARGET_PID/status" static/target/status
    copy_fact target-limits "$PROC_ROOT/$TARGET_PID/limits" static/target/limits
    copy_fact target-cgroup "$PROC_ROOT/$TARGET_PID/cgroup" static/target/cgroup
    copy_fact target-mountinfo "$PROC_ROOT/$TARGET_PID/mountinfo" static/target/mountinfo
fi

for sysctl_name in net.core.somaxconn net.ipv4.tcp_max_syn_backlog net.netfilter.nf_conntrack_max; do
    sysctl_path=${sysctl_name//./\/}
    copy_fact "sysctl-$sysctl_name" "$PROC_ROOT/sys/$sysctl_path" "static/sysctl/$sysctl_name"
done

if [[ -n "$TARGET_PID" && -n "$JCMD_BIN" ]]; then
    capture_text_command jcmd-vm-version static/jvm/jcmd-vm-version.txt $((4 * 1024 * 1024)) \
        "$JCMD_BIN" "$TARGET_PID" VM.version || true
    capture_text_command jcmd-vm-flags static/jvm/jcmd-vm-flags.txt $((4 * 1024 * 1024)) \
        "$JCMD_BIN" "$TARGET_PID" VM.flags || true
    capture_text_command jcmd-gc-heap-info static/jvm/jcmd-gc-heap-info.txt $((4 * 1024 * 1024)) \
        "$JCMD_BIN" "$TARGET_PID" GC.heap_info || true
    capture_text_command jcmd-system-properties static/jvm/jcmd-system-properties.txt $((16 * 1024 * 1024)) \
        "$JCMD_BIN" "$TARGET_PID" VM.system_properties || true
else
    record_capability "jcmd is unavailable for the target JVM"
fi

CGROUP_VERSIONS=()
CGROUP_CONTROLLERS=()
CGROUP_SOURCES=()
CGROUP_RELATIVES=()

add_cgroup_layout() {
    CGROUP_VERSIONS+=("$1")
    CGROUP_CONTROLLERS+=("$2")
    CGROUP_SOURCES+=("$3")
    CGROUP_RELATIVES+=("$4")
}

map_cgroup_mount_point() {
    local mount_point=$1
    case "$mount_point" in
        /sys/*) printf '%s%s\n' "$SYS_ROOT" "${mount_point#/sys}" ;;
        *) printf '%s\n' "$mount_point" ;;
    esac
}

cgroup_path_below_mount() {
    local mount_root=${1%/} cgroup_path=$2 relative
    [[ -n "$mount_root" ]] || mount_root=/
    [[ "$mount_root" == /* && "$cgroup_path" == /* ]] || return 1
    case "/${cgroup_path#/}/" in
        */../*|*/./*) return 1 ;;
    esac
    if [[ "$mount_root" == / ]]; then
        relative=$cgroup_path
    elif [[ "$cgroup_path" == "$mount_root" ]]; then
        relative=/
    elif [[ "$cgroup_path" == "$mount_root"/* ]]; then
        relative=${cgroup_path#"$mount_root"}
    else
        # In a cgroup namespace /proc/<pid>/cgroup is already relative to the
        # namespace root exposed at the mount point.
        relative=$cgroup_path
    fi
    case "/${relative#/}/" in
        */../*|*/./*) return 1 ;;
    esac
    printf '%s\n' "$relative"
}

v2_mount_details() {
    local line separator_index mount_root mount_point fs_type field_index
    local -a fields
    [[ -r "$PROC_ROOT/$TARGET_PID/mountinfo" ]] || return 1
    while IFS= read -r line; do
        read -r -a fields <<< "$line"
        separator_index=-1
        for ((field_index = 0; field_index < ${#fields[@]}; field_index++)); do
            if [[ "${fields[$field_index]}" == - ]]; then
                separator_index=$field_index
                break
            fi
        done
        ((separator_index >= 0 && separator_index + 3 < ${#fields[@]})) || continue
        mount_root=${fields[3]}
        mount_point=${fields[4]}
        fs_type=${fields[$((separator_index + 1))]}
        [[ "$fs_type" == cgroup2 ]] || continue
        printf '%s\t%s\n' "$(map_cgroup_mount_point "$mount_point")" "$mount_root"
    done < "$PROC_ROOT/$TARGET_PID/mountinfo"
}

discover_cgroup_v2() {
    local line path mount mount_root mounted_relative leaf current parent
    local level=0 label relative saw_mount=0
    [[ -n "$TARGET_PID" && -r "$PROC_ROOT/$TARGET_PID/cgroup" ]] || return 1
    line=$(grep -m1 '^0::' "$PROC_ROOT/$TARGET_PID/cgroup" 2>/dev/null || true)
    [[ -n "$line" ]] || return 1
    path=${line#0::}
    [[ "$path" == /* ]] || return 1
    leaf=""
    while IFS=$'\t' read -r mount mount_root; do
        [[ -n "$mount" && -n "$mount_root" ]] || continue
        saw_mount=1
        mounted_relative=$(cgroup_path_below_mount "$mount_root" "$path" 2>/dev/null || true)
        [[ -n "$mounted_relative" ]] || continue
        if [[ -d "$mount${mounted_relative%/}" ]]; then
            leaf="$mount${mounted_relative%/}"
            break
        fi
    done < <(v2_mount_details 2>/dev/null)
    if [[ -z "$leaf" && "$saw_mount" == 0 && -d "$SYS_ROOT/fs/cgroup" ]]; then
        mounted_relative=$(cgroup_path_below_mount / "$path" 2>/dev/null || true)
        [[ -n "$mounted_relative" && -d "$SYS_ROOT/fs/cgroup${mounted_relative%/}" ]] && \
            leaf="$SYS_ROOT/fs/cgroup${mounted_relative%/}"
        mount="$SYS_ROOT/fs/cgroup"
    fi
    [[ -n "$leaf" && -n "$mount" ]] || return 1
    current=$leaf
    while [[ "$current" == "$mount" || "$current" == "$mount"/* ]]; do
        if ((level == 0)); then
            label=000-leaf
        else
            printf -v label '%03d-parent' "$level"
        fi
        relative="v2/$label"
        add_cgroup_layout v2 unified "$current" "$relative"
        [[ "$current" != "$mount" ]] || break
        parent=${current%/*}
        [[ "$parent" != "$current" ]] || break
        current=$parent
        level=$((level + 1))
    done
    return 0
}

v1_controller_path() {
    local wanted=$1 line id controllers path item
    local -a controller_items
    while IFS= read -r line; do
        IFS=: read -r id controllers path <<< "$line"
        [[ -n "$id" && -n "$controllers" && "$path" == /* ]] || continue
        IFS=, read -r -a controller_items <<< "$controllers"
        for item in "${controller_items[@]}"; do
            if [[ "$item" == "$wanted" ]]; then
                printf '%s\n' "$path"
                return 0
            fi
        done
    done < "$PROC_ROOT/$TARGET_PID/cgroup"
    return 1
}

v1_mount_details() {
    local wanted=$1 line mount_root mount_point separator_index fs_type
    local super_options option found=0 field_index
    local -a fields super_items fallback_mounts
    while IFS= read -r line; do
        read -r -a fields <<< "$line"
        separator_index=-1
        for ((field_index = 0; field_index < ${#fields[@]}; field_index++)); do
            if [[ "${fields[$field_index]}" == - ]]; then
                separator_index=$field_index
                break
            fi
        done
        ((separator_index >= 0 && separator_index + 3 < ${#fields[@]})) || continue
        mount_root=${fields[3]}
        mount_point=${fields[4]}
        fs_type=${fields[$((separator_index + 1))]}
        super_options=${fields[$((separator_index + 3))]}
        [[ "$fs_type" == cgroup ]] || continue
        IFS=, read -r -a super_items <<< "$super_options"
        for option in "${super_items[@]}"; do
            if [[ "$option" == "$wanted" ]]; then
                printf '%s\t%s\n' "$(map_cgroup_mount_point "$mount_point")" "$mount_root"
                found=1
                break
            fi
        done
    done < "$PROC_ROOT/$TARGET_PID/mountinfo"
    ((found == 0)) || return 0
    fallback_mounts=("$SYS_ROOT/fs/cgroup/$wanted")
    if [[ "$wanted" == cpu ]]; then
        fallback_mounts+=("$SYS_ROOT/fs/cgroup/cpu,cpuacct" "$SYS_ROOT/fs/cgroup/cpuacct,cpu")
    fi
    for mount_point in "${fallback_mounts[@]}"; do
        [[ -d "$mount_point" ]] || continue
        printf '%s\t/\n' "$mount_point"
        return 0
    done
    return 1
}

add_v1_controller_hierarchy() {
    local controller=$1 cgroup_path mount mount_root mounted_relative leaf current parent
    local level=0 label relative
    cgroup_path=$(v1_controller_path "$controller" 2>/dev/null || true)
    [[ -n "$cgroup_path" ]] || return 1
    leaf=""
    while IFS=$'\t' read -r mount mount_root; do
        [[ -n "$mount" && -n "$mount_root" ]] || continue
        mounted_relative=$(cgroup_path_below_mount "$mount_root" "$cgroup_path" 2>/dev/null || true)
        [[ -n "$mounted_relative" ]] || continue
        if [[ -d "$mount${mounted_relative%/}" ]]; then
            leaf="$mount${mounted_relative%/}"
            break
        fi
    done < <(v1_mount_details "$controller" 2>/dev/null)
    [[ -n "$leaf" && -n "$mount" ]] || return 1
    current=$leaf
    while [[ "$current" == "$mount" || "$current" == "$mount"/* ]]; do
        if ((level == 0)); then
            label=000-leaf
        else
            printf -v label '%03d-parent' "$level"
        fi
        relative="v1/$controller/$label"
        add_cgroup_layout v1 "$controller" "$current" "$relative"
        [[ "$current" != "$mount" ]] || break
        parent=${current%/*}
        [[ "$parent" != "$current" ]] || break
        current=$parent
        level=$((level + 1))
    done
    return 0
}

discover_cgroup_v1() {
    local found=0 controller
    [[ -n "$TARGET_PID" && -r "$PROC_ROOT/$TARGET_PID/cgroup" && -r "$PROC_ROOT/$TARGET_PID/mountinfo" ]] || return 1
    for controller in cpu memory pids blkio; do
        if add_v1_controller_hierarchy "$controller"; then
            found=1
        fi
    done
    ((found))
}

copy_cgroup_files() {
    local prefix=$1 index version controller source relative filename
    local static_files dynamic_files
    static_files=(cpu.max memory.max pids.max cpu.cfs_quota_us cpu.cfs_period_us memory.limit_in_bytes)
    dynamic_files=(cpu.stat memory.events memory.failcnt memory.oom_control pids.current pids.max pids.events pids.events.local cpu.pressure memory.pressure io.pressure)
    for ((index = 0; index < ${#CGROUP_SOURCES[@]}; index++)); do
        version=${CGROUP_VERSIONS[$index]}
        controller=${CGROUP_CONTROLLERS[$index]}
        source=${CGROUP_SOURCES[$index]}
        relative=${CGROUP_RELATIVES[$index]}
        if [[ "$prefix" == static/cgroup ]]; then
            for filename in "${static_files[@]}"; do
                [[ -f "$source/$filename" ]] || continue
                copy_fact "cgroup-$controller-$filename" "$source/$filename" "$prefix/$relative/$filename"
            done
        else
            for filename in "${dynamic_files[@]}"; do
                [[ -f "$source/$filename" ]] || continue
                copy_fact "sample-cgroup-$controller-$filename" "$source/$filename" "$prefix/$relative/$filename"
            done
        fi
        : "$version"
    done
}

CGROUP_FOUND=0
discover_cgroup_v2 && CGROUP_FOUND=1
discover_cgroup_v1 && CGROUP_FOUND=1
if ((CGROUP_FOUND)); then
    {
        printf 'version\tcontroller\tlevel\tpath\n'
        declare -A controller_levels=()
        for ((i = 0; i < ${#CGROUP_SOURCES[@]}; i++)); do
            controller_key="${CGROUP_VERSIONS[$i]}:${CGROUP_CONTROLLERS[$i]}"
            controller_level=${controller_levels[$controller_key]:-0}
            printf '%s\t%s\t%d\t%s\n' \
                "${CGROUP_VERSIONS[$i]}" "${CGROUP_CONTROLLERS[$i]}" "$controller_level" "${CGROUP_RELATIVES[$i]}"
            controller_levels[$controller_key]=$((controller_level + 1))
        done
    } > "$FACT_ROOT/static/cgroup/layout.tsv"
    chmod 600 "$FACT_ROOT/static/cgroup/layout.tsv"
    copy_cgroup_files static/cgroup
else
    record_capability "cgroup hierarchy could not be routed"
fi

if [[ -n "$TARGET_PID" ]]; then
    current_start=$(read_process_starttime "$PROC_ROOT/$TARGET_PID/stat" 2>/dev/null || true)
    if [[ -z "$current_start" || "$current_start" != "$TARGET_STARTTIME" ]]; then
        die "target PID changed during static collection; refusing mixed process facts"
    fi
fi

collect_sample() {
    local number=$1 sample_tmp sample_final current_start
    printf -v sample_final '%s/samples/%06d' "$FACT_ROOT" "$number"
    sample_tmp="$sample_final.tmp.$$"
    mkdir -p "$sample_tmp/target" "$sample_tmp/host" "$sample_tmp/pressure" \
        "$sample_tmp/net" "$sample_tmp/jvm" "$sample_tmp/tomcat" "$sample_tmp/cgroup"
    if [[ -n "$TARGET_PID" ]]; then
        [[ -d "$PROC_ROOT/$TARGET_PID" ]] || { rm -rf -- "$sample_tmp"; return 3; }
        current_start=$(read_process_starttime "$PROC_ROOT/$TARGET_PID/stat" 2>/dev/null || true)
        if [[ -z "$current_start" || "$current_start" != "$TARGET_STARTTIME" ]]; then
            rm -rf -- "$sample_tmp"
            return 3
        fi
    fi
    if [[ "${TOMCAT_COLLECT_TESTING:-0}" == 1 && -n "${TOMCAT_COLLECT_TEST_EPOCH_BASE:-}" ]]; then
        printf '%s\n' "$((TOMCAT_COLLECT_TEST_EPOCH_BASE + number * 5))" \
            > "$sample_tmp/epoch.txt"
    else
        date +%s > "$sample_tmp/epoch.txt"
    fi
    chmod 600 "$sample_tmp/epoch.txt"
    if [[ -n "$TARGET_PID" ]]; then
        cp -- "$PROC_ROOT/$TARGET_PID/status" "$sample_tmp/target/status" 2>/dev/null || true
        cp -- "$PROC_ROOT/$TARGET_PID/stat" "$sample_tmp/target/stat" 2>/dev/null || true
        cp -- "$PROC_ROOT/$TARGET_PID/io" "$sample_tmp/target/io" 2>/dev/null || true
        collect_fd_names "$PROC_ROOT/$TARGET_PID/fd" \
            "$sample_tmp/target/fd-names.txt" || true
    fi
    cp -- "$PROC_ROOT/meminfo" "$sample_tmp/host/proc-meminfo" 2>/dev/null || true
    cp -- "$PROC_ROOT/stat" "$sample_tmp/host/proc-stat" 2>/dev/null || true
    for resource in cpu memory io; do
        cp -- "$PROC_ROOT/pressure/$resource" "$sample_tmp/pressure/$resource" 2>/dev/null || true
    done
    cp -- "$PROC_ROOT/net/snmp" "$sample_tmp/net/snmp" 2>/dev/null || true
    cp -- "$PROC_ROOT/net/netstat" "$sample_tmp/net/netstat" 2>/dev/null || true
    cp -- "$PROC_ROOT/sys/net/netfilter/nf_conntrack_count" "$sample_tmp/net/conntrack-count" 2>/dev/null || true
    if [[ -n "$TARGET_PID" && -n "$JSTAT_BIN" && -n "$TIMEOUT_BIN" ]]; then
        capture_command jstat-gcutil \
            "${sample_tmp#"$FACT_ROOT"/}/jvm/jstat-gcutil.txt" \
            $((1024 * 1024)) 3 "$JSTAT_BIN" -gcutil "$TARGET_PID" || true
    fi
    if [[ -n "$TARGET_PID" && -n "$SS_BIN" && -n "$TIMEOUT_BIN" ]]; then
        capture_pipeline_command ss-target \
            "${sample_tmp#"$FACT_ROOT"/}/net/ss-target.txt" \
            $((4 * 1024 * 1024)) 3 "pid=$TARGET_PID," \
            "$SS_BIN" -Htanp || true
    fi
    collect_manager_status "$sample_tmp/tomcat/manager-status.xml"
    if ((${#CGROUP_SOURCES[@]} > 0)); then
        local index source relative filename
        local dynamic_files=(cpu.stat memory.events memory.failcnt memory.oom_control pids.current pids.max pids.events pids.events.local cpu.pressure memory.pressure io.pressure)
        for ((index = 0; index < ${#CGROUP_SOURCES[@]}; index++)); do
            source=${CGROUP_SOURCES[$index]}
            relative=${CGROUP_RELATIVES[$index]}
            mkdir -p "$sample_tmp/cgroup/$relative"
            for filename in "${dynamic_files[@]}"; do
                [[ -f "$source/$filename" ]] || continue
                cp -- "$source/$filename" "$sample_tmp/cgroup/$relative/$filename" 2>/dev/null || true
            done
        done
    fi
    if [[ -n "$TARGET_PID" ]]; then
        current_start=$(read_process_starttime "$PROC_ROOT/$TARGET_PID/stat" 2>/dev/null || true)
        if [[ -z "$current_start" || "$current_start" != "$TARGET_STARTTIME" ]]; then
            rm -rf -- "$sample_tmp"
            return 3
        fi
    fi
    find "$sample_tmp" -type d -exec chmod 700 {} + 2>/dev/null || true
    find "$sample_tmp" -type f -exec chmod 600 {} + 2>/dev/null || true
    mv -- "$sample_tmp" "$sample_final"
    return 0
}

if [[ "${TOMCAT_COLLECT_TESTING:-0}" == 1 && -n "${TOMCAT_COLLECT_TEST_ISO_TIME:-}" ]]; then
    SAMPLE_STARTED_AT=$TOMCAT_COLLECT_TEST_ISO_TIME
else
    SAMPLE_STARTED_AT=$(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z')
fi
if collect_sample 0; then
    SUCCESSFUL_SAMPLES=1
    if [[ "${TOMCAT_COLLECT_TESTING:-0}" == 1 && -n "${TOMCAT_COLLECT_SAMPLE_MARKER:-}" ]]; then
        : > "$TOMCAT_COLLECT_SAMPLE_MARKER"
    fi
else
    if [[ -n "$TARGET_PID" ]]; then
        die "initial target snapshot failed; no bundle was published"
    fi
    FAILED_SAMPLES=1
    INCOMPLETE=1
fi
if ((SAMPLE_SECONDS > 0 && INCOMPLETE == 0)); then
    elapsed=0
    sample_number=0
    while ((elapsed < SAMPLE_SECONDS)); do
        sleep "$SAMPLE_INTERVAL"
        elapsed=$((elapsed + 5))
        sample_number=$((sample_number + 1))
        if collect_sample "$sample_number"; then
            SUCCESSFUL_SAMPLES=$((SUCCESSFUL_SAMPLES + 1))
        else
            FAILED_SAMPLES=$((FAILED_SAMPLES + 1))
            INCOMPLETE=1
            break
        fi
    done
fi
if [[ "${TOMCAT_COLLECT_TESTING:-0}" == 1 && -n "${TOMCAT_COLLECT_TEST_ISO_TIME:-}" ]]; then
    SAMPLE_ENDED_AT=$TOMCAT_COLLECT_TEST_ISO_TIME
else
    SAMPLE_ENDED_AT=$(date -Iseconds 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S%z')
fi

write_manifest_value() {
    local key=$1 value=$2
    case "$key$value" in
        *$'\t'*|*$'\r'*|*$'\n'*) die "manifest value contains a control character" ;;
    esac
    [[ -n "$value" ]] || die "manifest value is empty: $key"
    printf '%s\t%s\n' "$key" "$value" >> "$FACT_ROOT/manifest.tsv"
}

: > "$FACT_ROOT/manifest.tsv"
write_manifest_value schema "$SCHEMA"
write_manifest_value collector_version "$VERSION"
write_manifest_value pid "${TARGET_PID:-not-running}"
write_manifest_value catalina_home "$CATALINA_HOME_REAL"
write_manifest_value catalina_base "$CATALINA_BASE_REAL"
write_manifest_value collection_mode "$([[ "$SAMPLE_SECONDS" == 0 ]] && printf static || printf dynamic)"
write_manifest_value sample_requested_seconds "$SAMPLE_SECONDS"
write_manifest_value sample_started_at "$SAMPLE_STARTED_AT"
write_manifest_value sample_ended_at "$SAMPLE_ENDED_AT"
write_manifest_value successful_samples "$SUCCESSFUL_SAMPLES"
write_manifest_value failed_samples "$FAILED_SAMPLES"
write_manifest_value incomplete "$INCOMPLETE"
chmod 600 "$FACT_ROOT/manifest.tsv"
find "$FACT_ROOT" -type d -exec chmod 700 {} + 2>/dev/null || true
find "$FACT_ROOT" -type f -exec chmod 600 {} + 2>/dev/null || true

validate_bundle_for_publication() {
    local member_count metrics expanded largest
    if ! member_count=$(find "$FACT_ROOT" -print 2>/dev/null | wc -l | tr -d '[:space:]'); then
        die "bundle member count could not be calculated"
    fi
    [[ "$member_count" =~ ^[0-9]+$ ]] || die "bundle member count could not be calculated"
    ((member_count <= MAX_BUNDLE_MEMBER_COUNT)) || \
        die "bundle exceeds the analyzer member count limit"

    if ! metrics=$(find "$FACT_ROOT" -type f -printf '%s\n' 2>/dev/null | \
        awk '{ total += $1; if ($1 > largest) largest = $1 } END { printf "%.0f %.0f\n", total, largest }'); then
        die "bundle size could not be calculated"
    fi
    read -r expanded largest <<< "$metrics"
    [[ "$expanded" =~ ^[0-9]+$ && "$largest" =~ ^[0-9]+$ ]] || \
        die "bundle size could not be calculated"
    ((largest <= MAX_FACT_BYTES)) || die "bundle member exceeds the analyzer size limit"
    ((expanded <= MAX_BUNDLE_EXPANDED_BYTES)) || \
        die "bundle exceeds the analyzer expanded size limit"
}

validate_bundle_for_publication

publish_archive() {
    local temporary size
    temporary=$(mktemp "$OUTPUT_PARENT/.tomcat-facts.archive.XXXXXX") || return 1
    chmod 600 "$temporary" 2>/dev/null || { rm -f -- "$temporary"; return 1; }
    if ! tar -C "$WORK_DIR" -czf "$temporary" "$SCHEMA"; then
        rm -f -- "$temporary"
        return 1
    fi
    size=$(wc -c < "$temporary" 2>/dev/null || printf '%s' 0)
    if [[ ! "$size" =~ ^[0-9]+$ ]] || ((size > MAX_BUNDLE_ARCHIVE_BYTES)); then
        rm -f -- "$temporary"
        die "bundle exceeds the analyzer archive size limit"
    fi
    chmod 600 "$temporary" 2>/dev/null || true
    if ! (set -o noclobber; ln -- "$temporary" "$OUTPUT") 2>/dev/null; then
        rm -f -- "$temporary"
        die "output already exists: $OUTPUT"
    fi
    rm -f -- "$temporary"
    chmod 600 "$OUTPUT" 2>/dev/null || true
    printf 'Raw bundle: %s\n' "$OUTPUT"
}

publish_directory() {
    if ! mv -T -n -- "$FACT_ROOT" "$OUTPUT_DIR" 2>/dev/null; then
        die "cannot publish output directory"
    fi
    [[ ! -e "$FACT_ROOT" ]] || die "output already exists: $OUTPUT_DIR"
    chmod 700 "$OUTPUT_DIR" 2>/dev/null || true
    printf 'Raw bundle: %s\n' "$OUTPUT_DIR"
}

if [[ -n "$OUTPUT" ]]; then
    publish_archive || die "archive could not be published"
else
    publish_directory
fi
printf '%s\n' 'WARNING: raw bundle is sensitive; transfer, store, and delete it securely.' >&2

if ((INCOMPLETE)); then
    exit 3
fi
exit 0
