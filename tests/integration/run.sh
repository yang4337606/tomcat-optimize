#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
SCRIPT="$REPO_ROOT/tomcat_diagnose.sh"
FIXTURE_TOMCAT="$REPO_ROOT/tests/fixtures/tomcat"
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/tomcat-diag-test.XXXXXX")
if [[ "${TOMCAT_DIAG_KEEP_TEST_ROOT:-0}" == 1 ]]; then
    printf 'keeping integration test root: %s\n' "$TEST_ROOT"
else
    trap 'rm -rf -- "$TEST_ROOT"' EXIT
fi

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

assert_contains() {
    local needle=$1 file=$2
    grep -Fq -- "$needle" "$file" || fail "$file does not contain: $needle"
}

assert_not_contains() {
    local needle=$1 file=$2
    if grep -Fq -- "$needle" "$file"; then
        fail "$file contains secret or forbidden text: $needle"
    fi
}

tree_hash() {
    find "$1" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
}

make_fake_roots() {
    local proc_root=$1 sys_root=$2 pid=$3 catalina_home=$4 catalina_base=$5
    mkdir -p "$proc_root/$pid/fd" "$proc_root/$pid" \
        "$proc_root/sys/net/core" "$proc_root/sys/net/ipv4" "$proc_root/sys/net/netfilter" \
        "$proc_root/pressure" "$proc_root/net" "$sys_root/fs/cgroup/demo"
    printf '%s\0' \
        /usr/bin/java \
        -Xms1g \
        -Xmx3g \
        -Xss1m \
        -Ddb.password=cmdline-secret \
        "-Dcatalina.home=$catalina_home" \
        "-Dcatalina.base=$catalina_base" \
        org.apache.catalina.startup.Bootstrap > "$proc_root/$pid/cmdline"
    printf 'Name:\tjava\nVmRSS:\t3145728 kB\nVmSwap:\t65536 kB\nThreads:\t150\n' > "$proc_root/$pid/status"
    printf 'Max open files            4096                 8192                 files\nMax processes             4096                 8192                 processes\n' > "$proc_root/$pid/limits"
    printf 'rchar: 100\nwchar: 200\nread_bytes: 1000\nwrite_bytes: 4000\n' > "$proc_root/$pid/io"
    printf '%s (java worker) S 1 1 1 0 -1 0 10 0 4 0 100 50 0 0 20 0 100 0 1000 0 0\n' "$pid" > "$proc_root/$pid/stat"
    touch "$proc_root/$pid/fd/1" "$proc_root/$pid/fd/2" "$proc_root/$pid/fd/3"
    printf 'MemTotal:        8388608 kB\nMemAvailable:    2097152 kB\nSwapTotal:       1048576 kB\nSwapFree:         983040 kB\n' > "$proc_root/meminfo"
    printf 'cpu  100 0 100 800 0 0 0 0 0 0\n' > "$proc_root/stat"
    printf 'some avg10=0.00 avg60=0.00 avg300=0.00 total=1000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n' > "$proc_root/pressure/cpu"
    printf 'some avg10=0.00 avg60=0.00 avg300=0.00 total=2000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=200\n' > "$proc_root/pressure/memory"
    printf 'some avg10=0.00 avg60=0.00 avg300=0.00 total=3000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=300\n' > "$proc_root/pressure/io"
    printf 'Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs\nTcp: 1 200 120000 -1 1 2 0 0 3 1000 900 10\n' > "$proc_root/net/snmp"
    printf 'TcpExt: ListenOverflows ListenDrops\nTcpExt: 2 1\n' > "$proc_root/net/netstat"
    printf '4096\n' > "$proc_root/sys/net/core/somaxconn"
    printf '2048\n' > "$proc_root/sys/net/ipv4/tcp_max_syn_backlog"
    printf '1000\n' > "$proc_root/sys/net/netfilter/nf_conntrack_max"
    printf '950\n' > "$proc_root/sys/net/netfilter/nf_conntrack_count"
    printf '0::/demo\n' > "$proc_root/$pid/cgroup"
    printf '200000 100000\n' > "$sys_root/fs/cgroup/demo/cpu.max"
    printf '%s\n' "$((4 * 1024 * 1024 * 1024))" > "$sys_root/fs/cgroup/demo/memory.max"
    printf 'usage_usec 100000\nthrottled_usec 500\nnr_throttled 2\n' > "$sys_root/fs/cgroup/demo/cpu.stat"
    printf 'oom 0\noom_kill 0\n' > "$sys_root/fs/cgroup/demo/memory.events"
    printf '512\n' > "$sys_root/fs/cgroup/demo/pids.max"
    printf '180\n' > "$sys_root/fs/cgroup/demo/pids.current"
    printf 'max 0\n' > "$sys_root/fs/cgroup/demo/pids.events"
}

test_help_and_validation() {
    printf 'running help/validation test\n'
    "$SCRIPT" --help > "$TEST_ROOT/help"
    assert_contains '--sample' "$TEST_ROOT/help"
    assert_contains 'READ-ONLY' "$TEST_ROOT/help"

    if "$SCRIPT" --sample 9 > "$TEST_ROOT/out" 2> "$TEST_ROOT/err"; then
        fail '--sample 9 unexpectedly succeeded'
    fi
    assert_contains '10' "$TEST_ROOT/err"
    assert_contains '300' "$TEST_ROOT/err"

    if "$SCRIPT" --output > "$TEST_ROOT/missing.out" 2> "$TEST_ROOT/missing.err"; then
        fail 'missing --output value unexpectedly succeeded'
    fi
    assert_contains '--output requires a value' "$TEST_ROOT/missing.err"
}

test_static_report_is_private_read_only_and_secret_free() {
    printf 'running static security test\n'
    local proc_root="$TEST_ROOT/proc" sys_root="$TEST_ROOT/sys" pid=4242
    local catalina_base="$TEST_ROOT/base with spaces" report="$TEST_ROOT/report.txt"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    printf '100000 100000\n' > "$sys_root/fs/cgroup/cpu.max"
    printf '%s\n' "$((2 * 1024 * 1024 * 1024))" > "$sys_root/fs/cgroup/memory.max"
    local hash_before hash_after base_hash_before base_hash_after
    hash_before=$(tree_hash "$FIXTURE_TOMCAT")
    base_hash_before=$(tree_hash "$catalina_base")

    TOMCAT_DIAG_TESTING=1 \
    TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" \
    "$SCRIPT" \
        --catalina-home "$FIXTURE_TOMCAT" \
        --catalina-base "$catalina_base" \
        --pid "$pid" \
        --output "$report"

    hash_after=$(tree_hash "$FIXTURE_TOMCAT")
    base_hash_after=$(tree_hash "$catalina_base")
    [[ "$hash_before" == "$hash_after" ]] || fail 'Tomcat fixture was modified'
    [[ "$base_hash_before" == "$base_hash_after" ]] || fail 'CATALINA_BASE fixture was modified'
    report_mode=$(stat -c '%a' "$report")
    [[ "$report_mode" == 600 ]] || fail "report mode is $report_mode, expected 0600"
    assert_contains 'READ-ONLY' "$report"
    assert_contains 'os_pretty_name:' "$report"
    assert_contains 'kernel_release:' "$report"
    assert_contains 'architecture:' "$report"
    assert_contains 'OS-BACKLOG-001' "$report"
    assert_contains '5,000' "$report"
    assert_contains '有效内存=2.00 GiB' "$report"
    assert_not_contains 'fixture-secret' "$report"
    assert_not_contains 'cmdline-secret' "$report"

    if TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
        TOMCAT_DIAG_SYS_ROOT="$sys_root" "$SCRIPT" \
        --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --output "$report" > "$TEST_ROOT/existing.out" 2> "$TEST_ROOT/existing.err"; then
        fail 'existing report was overwritten'
    fi
    assert_contains 'already exists' "$TEST_ROOT/existing.err"
}

test_multiple_matching_processes_are_rejected() {
    printf 'running multiple-process test\n'
    local proc_root="$TEST_ROOT/proc-multiple" sys_root="$TEST_ROOT/sys-multiple"
    local catalina_base="$TEST_ROOT/multiple-base"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" 5101 "$FIXTURE_TOMCAT" "$catalina_base"
    make_fake_roots "$proc_root" "$sys_root" 5102 "$FIXTURE_TOMCAT" "$catalina_base"

    if TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
        TOMCAT_DIAG_SYS_ROOT="$sys_root" "$SCRIPT" \
        --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --output "$TEST_ROOT/multiple.txt" > "$TEST_ROOT/multiple.out" 2> "$TEST_ROOT/multiple.err"; then
        fail 'ambiguous Tomcat process selection unexpectedly succeeded'
    fi
    assert_contains 'multiple Tomcat processes' "$TEST_ROOT/multiple.err"
    [[ ! -e "$TEST_ROOT/multiple.txt" ]] || fail 'ambiguous run created a report'
}

test_explicit_pid_without_instance_properties_is_rejected() {
    printf 'running unverifiable-PID test\n'
    local proc_root="$TEST_ROOT/proc-unverified" sys_root="$TEST_ROOT/sys-unverified" pid=5151
    local catalina_base="$TEST_ROOT/unverified-base"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    printf '%s\0' /usr/bin/java org.apache.catalina.startup.Bootstrap > "$proc_root/$pid/cmdline"

    if TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
        TOMCAT_DIAG_SYS_ROOT="$sys_root" "$SCRIPT" \
        --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --output "$TEST_ROOT/unverified.txt" \
        > "$TEST_ROOT/unverified.out" 2> "$TEST_ROOT/unverified.err"; then
        fail 'unverifiable explicit PID unexpectedly succeeded'
    fi
    assert_contains 'cannot verify PID' "$TEST_ROOT/unverified.err"
    [[ ! -e "$TEST_ROOT/unverified.txt" ]] || fail 'unverifiable PID created a report'
}

test_non_tomcat_java_with_catalina_properties_is_rejected() {
    printf 'running non-Tomcat-Java test\n'
    local proc_root="$TEST_ROOT/proc-not-tomcat" sys_root="$TEST_ROOT/sys-not-tomcat" pid=5161
    local catalina_base="$TEST_ROOT/not-tomcat-base"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    printf '%s\0' /usr/bin/java \
        "-Dcatalina.home=$FIXTURE_TOMCAT" \
        "-Dcatalina.base=$catalina_base" \
        com.example.Application > "$proc_root/$pid/cmdline"

    if TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
        TOMCAT_DIAG_SYS_ROOT="$sys_root" "$SCRIPT" \
        --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --output "$TEST_ROOT/not-tomcat.txt" \
        > "$TEST_ROOT/not-tomcat.out" 2> "$TEST_ROOT/not-tomcat.err"; then
        fail 'ordinary Java process with catalina properties unexpectedly succeeded'
    fi
    assert_contains 'Tomcat Bootstrap' "$TEST_ROOT/not-tomcat.err"
    [[ ! -e "$TEST_ROOT/not-tomcat.txt" ]] || fail 'ordinary Java process created a report'
}

test_sampling_collects_initial_and_interval_samples() {
    printf 'running sampling test\n'
    local proc_root="$TEST_ROOT/proc-sample" sys_root="$TEST_ROOT/sys-sample" pid=5201
    local catalina_base="$TEST_ROOT/sample-base" report="$TEST_ROOT/sample.json"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"

    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" TOMCAT_DIAG_SAMPLE_INTERVAL=0.01 \
    "$SCRIPT" --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --sample 10 --format json --output "$report"

    assert_contains '"successful_samples": "3"' "$report"
    assert_contains '"failed_samples": "0"' "$report"
}

test_pid_disappearance_writes_incomplete_report_and_exits_three() {
    printf 'running PID-disappearance test\n'
    local proc_root="$TEST_ROOT/proc-exit" sys_root="$TEST_ROOT/sys-exit" pid=5301
    local catalina_base="$TEST_ROOT/exit-base" report="$TEST_ROOT/incomplete.txt"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    (
        while [[ ! -e "$TEST_ROOT/first-sample.marker" ]]; do
            sleep 0.01
        done
        mv "$proc_root/$pid" "$proc_root/pid-stopped"
    ) &
    mover_pid=$!

    set +e
    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" TOMCAT_DIAG_SAMPLE_INTERVAL=0.05 \
    TOMCAT_DIAG_SAMPLE_MARKER="$TEST_ROOT/first-sample.marker" \
    "$SCRIPT" --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --sample 10 --output "$report" > "$TEST_ROOT/exit.out" 2> "$TEST_ROOT/exit.err"
    exit_code=$?
    set -e
    wait "$mover_pid"

    if [[ "$exit_code" != 3 ]]; then
        printf '%s\n' '--- disappearing PID stdout ---' >&2
        cat "$TEST_ROOT/exit.out" >&2 || true
        printf '%s\n' '--- disappearing PID stderr ---' >&2
        cat "$TEST_ROOT/exit.err" >&2 || true
        if [[ -f "$report" ]]; then
            printf '%s\n' '--- incomplete report ---' >&2
            cat "$report" >&2 || true
        fi
    fi
    [[ "$exit_code" == 3 ]] || fail "disappearing PID exit code was $exit_code, expected 3"
    assert_contains 'incomplete' "$report"
    assert_contains 'failed_samples' "$report"
}

test_pid_reuse_during_sampling_is_detected() {
    printf 'running PID-reuse test\n'
    local proc_root="$TEST_ROOT/proc-reuse" sys_root="$TEST_ROOT/sys-reuse" pid=5351
    local catalina_base="$TEST_ROOT/reuse-base" report="$TEST_ROOT/reused-pid.txt"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    (
        while [[ ! -e "$TEST_ROOT/reuse-first-sample.marker" ]]; do
            sleep 0.01
        done
        sed -i 's/ 1000 0 0$/ 9999 0 0/' "$proc_root/$pid/stat"
    ) &
    changer_pid=$!

    set +e
    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" TOMCAT_DIAG_SAMPLE_INTERVAL=0.05 \
    TOMCAT_DIAG_SAMPLE_MARKER="$TEST_ROOT/reuse-first-sample.marker" \
    "$SCRIPT" --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --sample 10 --output "$report" > "$TEST_ROOT/reuse.out" 2> "$TEST_ROOT/reuse.err"
    exit_code=$?
    set -e
    wait "$changer_pid"

    [[ "$exit_code" == 3 ]] || fail "reused PID exit code was $exit_code, expected 3"
    assert_contains 'incomplete: 1' "$report"
}

test_missing_python_produces_explicit_fallback() {
    printf 'running missing-Python fallback test\n'
    local proc_root="$TEST_ROOT/proc-no-python" sys_root="$TEST_ROOT/sys-no-python" pid=5401
    local catalina_base="$TEST_ROOT/no-python-base" report="$TEST_ROOT/fallback.txt"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"

    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" TOMCAT_DIAG_PYTHON=/does/not/exist \
    "$SCRIPT" --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --output "$report"

    assert_contains 'INCOMPLETE' "$report"
    assert_contains 'Python 3.8+' "$report"
    assert_not_contains 'cmdline-secret' "$report"
}

test_jvm_probes_handle_modern_jstat_columns_without_leaking_flags() {
    printf 'running JVM probe test\n'
    local proc_root="$TEST_ROOT/proc-jvm" sys_root="$TEST_ROOT/sys-jvm" pid=5501
    local catalina_base="$TEST_ROOT/jvm-base" report="$TEST_ROOT/jvm-probes.txt"
    local fake_jcmd="$REPO_ROOT/tests/fixtures/bin/fake_jcmd.sh"
    local fake_jstat="$REPO_ROOT/tests/fixtures/bin/fake_jstat.sh"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    chmod +x "$fake_jcmd" "$fake_jstat"

    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" TOMCAT_DIAG_SAMPLE_INTERVAL=0.01 \
    TOMCAT_DIAG_JCMD="$fake_jcmd" TOMCAT_DIAG_JSTAT="$fake_jstat" \
    TOMCAT_DIAG_JSTAT_STATE="$TEST_ROOT/jstat.state" \
    "$SCRIPT" --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --sample 10 --output "$report"

    assert_contains '[CONFIRMED][HIGH][HIGH confidence] JVM-GC-001' "$report"
    grep -Eq 'Full GC .*=2' "$report" || fail 'Full GC delta is not 2'
    assert_contains 'maxConnections=4,096[property:connection.limit]' "$report"
    assert_contains 'OS-THREAD-LIMIT-001' "$report"
    assert_not_contains 'jcmd-secret' "$report"
    assert_not_contains 'system-property-secret' "$report"
    assert_not_contains 'system-property-token' "$report"
}

test_status_empty_fields_do_not_shift_columns() {
    printf 'running Manager Status empty-field test\n'
    local proc_root="$TEST_ROOT/proc-status" sys_root="$TEST_ROOT/sys-status" pid=5551
    local catalina_base="$TEST_ROOT/status-base"
    local fake_python="$REPO_ROOT/tests/fixtures/bin/fake_python_status.sh"
    local real_python report_no_threads report_no_request
    real_python=$(command -v python3)
    report_no_threads="$TEST_ROOT/status-no-threads.txt"
    report_no_request="$TEST_ROOT/status-no-request.txt"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    chmod +x "$fake_python"

    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" TOMCAT_DIAG_PYTHON="$fake_python" \
    TOMCAT_DIAG_REAL_PYTHON="$real_python" TOMCAT_DIAG_FAKE_STATUS_MODE=no-threads \
    "$SCRIPT" --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --status-url http://127.0.0.1/unused --output "$report_no_threads"

    assert_contains '缺少 Tomcat 运行态 currentThreadsBusy' "$report_no_threads"
    if grep -Fq 'busy/maxThreads 峰值' "$report_no_threads"; then
        fail 'request counters shifted into empty thread fields'
    fi

    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" TOMCAT_DIAG_SAMPLE_INTERVAL=0.01 \
    TOMCAT_DIAG_PYTHON="$fake_python" TOMCAT_DIAG_REAL_PYTHON="$real_python" \
    TOMCAT_DIAG_FAKE_STATUS_MODE=no-request \
    "$SCRIPT" --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --sample 10 --status-url http://127.0.0.1/unused \
        --output "$report_no_request"

    assert_contains 'busy/maxThreads 峰值=50.0%' "$report_no_request"
    if grep -Fq '请求增量=' "$report_no_request"; then
        fail 'heap usage shifted into empty request fields'
    fi
}

test_cgroup_v2_ancestor_pids_are_sampled_as_a_pair() {
    printf 'running cgroup-v2 ancestor pids test\n'
    local proc_root="$TEST_ROOT/proc-cgv2-pids" sys_root="$TEST_ROOT/sys-cgv2-pids" pid=5571
    local catalina_base="$TEST_ROOT/cgv2-pids-base" report="$TEST_ROOT/cgroup-v2-pids.txt"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    printf '10\n' > "$sys_root/fs/cgroup/demo/pids.current"
    printf '512\n' > "$sys_root/fs/cgroup/demo/pids.max"
    printf 'max 0\n' > "$sys_root/fs/cgroup/demo/pids.events"
    printf '95\n' > "$sys_root/fs/cgroup/pids.current"
    printf '100\n' > "$sys_root/fs/cgroup/pids.max"
    printf 'max 0\n' > "$sys_root/fs/cgroup/pids.events"

    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" "$SCRIPT" \
        --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --output "$report"

    assert_contains '[CONFIRMED][HIGH][HIGH confidence] OS-THREAD-LIMIT-001' "$report"
    assert_contains '95/100' "$report"
    if grep -Fq '10/100' "$report"; then
        fail 'leaf pids.current was paired with an ancestor pids.max'
    fi
}

test_cgroup_v2_ancestor_events_do_not_confirm_tomcat_pressure() {
    printf 'running cgroup-v2 ancestor event attribution test\n'
    local proc_root="$TEST_ROOT/proc-cgv2-events" sys_root="$TEST_ROOT/sys-cgv2-events" pid=5581
    local catalina_base="$TEST_ROOT/cgv2-events-base" report="$TEST_ROOT/cgroup-v2-events.txt"
    local marker="$TEST_ROOT/cgv2-events-first-sample.marker" updater_pid
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    printf '10\n' > "$sys_root/fs/cgroup/demo/pids.current"
    printf '512\n' > "$sys_root/fs/cgroup/demo/pids.max"
    printf 'max 0\n' > "$sys_root/fs/cgroup/demo/pids.events"
    printf 'max 0\n' > "$sys_root/fs/cgroup/demo/pids.events.local"
    printf '20\n' > "$sys_root/fs/cgroup/pids.current"
    printf '1000\n' > "$sys_root/fs/cgroup/pids.max"
    printf 'max 0\n' > "$sys_root/fs/cgroup/pids.events"
    (
        while [[ ! -e "$marker" ]]; do
            sleep 0.01
        done
        printf 'max 7\n' > "$sys_root/fs/cgroup/pids.events"
    ) &
    updater_pid=$!

    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" TOMCAT_DIAG_SAMPLE_INTERVAL=0.05 \
    TOMCAT_DIAG_SAMPLE_MARKER="$marker" "$SCRIPT" \
        --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --sample 10 --output "$report"
    wait "$updater_pid"

    assert_contains '[OK][INFO][MEDIUM confidence] OS-THREAD-LIMIT-001' "$report"
    assert_not_contains '层级 pids.events 增量=7' "$report"
}

test_cgroup_v2_unattributed_leaf_event_is_only_suspected() {
    printf 'running cgroup-v2 unattributed leaf event test\n'
    local proc_root="$TEST_ROOT/proc-cgv2-leaf-event" sys_root="$TEST_ROOT/sys-cgv2-leaf-event" pid=5591
    local catalina_base="$TEST_ROOT/cgv2-leaf-event-base" report="$TEST_ROOT/cgroup-v2-leaf-event.txt"
    local marker="$TEST_ROOT/cgv2-leaf-event-first-sample.marker" updater_pid
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    printf '10\n' > "$sys_root/fs/cgroup/demo/pids.current"
    printf '512\n' > "$sys_root/fs/cgroup/demo/pids.max"
    printf 'max 0\n' > "$sys_root/fs/cgroup/demo/pids.events"
    (
        while [[ ! -e "$marker" ]]; do
            sleep 0.01
        done
        printf 'max 1\n' > "$sys_root/fs/cgroup/demo/pids.events"
    ) &
    updater_pid=$!

    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" TOMCAT_DIAG_SAMPLE_INTERVAL=0.05 \
    TOMCAT_DIAG_SAMPLE_MARKER="$marker" "$SCRIPT" \
        --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --sample 10 --output "$report"
    wait "$updater_pid"

    assert_contains '[SUSPECTED][MEDIUM][MEDIUM confidence] OS-THREAD-LIMIT-001' "$report"
    assert_contains '不可归因 Tomcat' "$report"
}

test_cgroup_v1_combined_cpu_controller_is_collected() {
    printf 'running cgroup-v1 test\n'
    local proc_root="$TEST_ROOT/proc-cgv1" sys_root="$TEST_ROOT/sys-cgv1" pid=5601
    local catalina_base="$TEST_ROOT/cgv1-base" report="$TEST_ROOT/cgroup-v1.txt"
    mkdir -p "$catalina_base/conf"
    cp "$FIXTURE_TOMCAT/conf/server.xml" "$catalina_base/conf/server.xml"
    make_fake_roots "$proc_root" "$sys_root" "$pid" "$FIXTURE_TOMCAT" "$catalina_base"
    printf '2:cpu,cpuacct:/demo\n3:memory:/demo\n4:pids:/demo\n' > "$proc_root/$pid/cgroup"
    mkdir -p "$sys_root/fs/cgroup/cpu,cpuacct/demo" "$sys_root/fs/cgroup/memory/demo" \
        "$sys_root/fs/cgroup/pids/demo"
    printf '150000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/demo/cpu.cfs_quota_us"
    printf '100000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/demo/cpu.cfs_period_us"
    printf '%s\n' "$((2 * 1024 * 1024 * 1024))" > "$sys_root/fs/cgroup/memory/demo/memory.limit_in_bytes"
    printf '100000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us"
    printf '100000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us"
    printf '%s\n' "$((1 * 1024 * 1024 * 1024))" > "$sys_root/fs/cgroup/memory/memory.limit_in_bytes"
    printf '512\n' > "$sys_root/fs/cgroup/pids/demo/pids.max"
    printf '10\n' > "$sys_root/fs/cgroup/pids/demo/pids.current"
    printf 'max 0\n' > "$sys_root/fs/cgroup/pids/demo/pids.events"
    printf '100\n' > "$sys_root/fs/cgroup/pids/pids.max"
    printf '95\n' > "$sys_root/fs/cgroup/pids/pids.current"
    printf 'max 0\n' > "$sys_root/fs/cgroup/pids/pids.events"

    TOMCAT_DIAG_TESTING=1 TOMCAT_DIAG_PROC_ROOT="$proc_root" \
    TOMCAT_DIAG_SYS_ROOT="$sys_root" "$SCRIPT" \
        --catalina-home "$FIXTURE_TOMCAT" --catalina-base "$catalina_base" \
        --pid "$pid" --output "$report"

    assert_contains '有效内存=1.00 GiB' "$report"
    assert_contains 'Xmx=3.00 GiB' "$report"
    assert_contains '95/100' "$report"
}

test_legacy_entrypoint_forwards_to_read_only_cli() {
    printf 'running legacy entrypoint test\n'
    "$REPO_ROOT/tomcat_optimize.sh" --help > "$TEST_ROOT/legacy.out" 2>&1
    assert_contains 'READ-ONLY' "$TEST_ROOT/legacy.out"
    assert_contains '--sample' "$TEST_ROOT/legacy.out"
    assert_contains 'compatibility' "$TEST_ROOT/legacy.out"
}

if [[ "${TOMCAT_DIAG_TEST_CASE:-all}" == all ]]; then
    test_help_and_validation
    test_static_report_is_private_read_only_and_secret_free
    test_multiple_matching_processes_are_rejected
    test_explicit_pid_without_instance_properties_is_rejected
    test_non_tomcat_java_with_catalina_properties_is_rejected
    test_sampling_collects_initial_and_interval_samples
    test_pid_disappearance_writes_incomplete_report_and_exits_three
    test_pid_reuse_during_sampling_is_detected
    test_missing_python_produces_explicit_fallback
    test_jvm_probes_handle_modern_jstat_columns_without_leaking_flags
    test_status_empty_fields_do_not_shift_columns
    test_cgroup_v2_ancestor_pids_are_sampled_as_a_pair
    test_cgroup_v2_ancestor_events_do_not_confirm_tomcat_pressure
    test_cgroup_v2_unattributed_leaf_event_is_only_suspected
    test_cgroup_v1_combined_cpu_controller_is_collected
    test_legacy_entrypoint_forwards_to_read_only_cli
elif [[ "$TOMCAT_DIAG_TEST_CASE" == jvm ]]; then
    test_jvm_probes_handle_modern_jstat_columns_without_leaking_flags
elif [[ "$TOMCAT_DIAG_TEST_CASE" == legacy ]]; then
    test_legacy_entrypoint_forwards_to_read_only_cli
elif [[ "$TOMCAT_DIAG_TEST_CASE" == pid-reuse ]]; then
    test_pid_reuse_during_sampling_is_detected
elif [[ "$TOMCAT_DIAG_TEST_CASE" == cgroup-v1 ]]; then
    test_cgroup_v1_combined_cpu_controller_is_collected
elif [[ "$TOMCAT_DIAG_TEST_CASE" == no-python ]]; then
    test_missing_python_produces_explicit_fallback
elif [[ "$TOMCAT_DIAG_TEST_CASE" == unverifiable-pid ]]; then
    test_explicit_pid_without_instance_properties_is_rejected
elif [[ "$TOMCAT_DIAG_TEST_CASE" == non-tomcat-java ]]; then
    test_non_tomcat_java_with_catalina_properties_is_rejected
else
    fail "unknown TOMCAT_DIAG_TEST_CASE=$TOMCAT_DIAG_TEST_CASE"
fi
printf 'integration tests passed\n'
