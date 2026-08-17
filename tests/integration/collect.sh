#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
COLLECTOR="$REPO_ROOT/tomcat_collect.sh"
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/tomcat-collect-test.XXXXXX")
trap 'rm -rf -- "$TEST_ROOT"' EXIT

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
        fail "$file contains forbidden text: $needle"
    fi
}

assert_mode() {
    local expected=$1 path=$2 actual
    actual=$(stat -c '%a' "$path")
    [[ "$actual" == "$expected" ]] || fail "$path mode=$actual expected=$expected"
}

tree_hash() {
    find "$1" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
}

make_executable() {
    chmod 700 "$1"
}

make_fake_environment() {
    local root=$1 pid=$2
    local proc_root="$root/proc" sys_root="$root/sys" etc_root="$root/etc"
    local home="$root/tomcat home" base="$root/tomcat base"
    local fake_bin="$root/bin"
    mkdir -p "$proc_root/$pid/fd" "$proc_root/pressure" "$proc_root/net" \
        "$proc_root/sys/net/core" "$proc_root/sys/net/ipv4" \
        "$proc_root/sys/net/netfilter" "$sys_root/fs/cgroup/demo" \
        "$etc_root" "$home/bin" "$home/lib" "$base/conf" "$fake_bin"
    : > "$home/bin/catalina.sh"
    printf 'fake-catalina-jar\n' > "$home/lib/catalina.jar"
    printf '%s\n' \
        '<Server><!-- raw-secret-comment -->' \
        '  <Service name="Catalina">' \
        '    <Connector port="8080" maxThreads="${http.threads}" />' \
        '  </Service>' \
        '</Server>' > "$base/conf/server.xml"
    printf '%s\0' \
        /usr/bin/java -Xmx3g -Ddb.password=cmdline-secret \
        "-Dcatalina.home=$home" "-Dcatalina.base=$base" \
        org.apache.catalina.startup.Bootstrap > "$proc_root/$pid/cmdline"
    printf 'Name:\tjava\nVmRSS:\t1024 kB\nVmSwap:\t0 kB\nThreads:\t25\nCpus_allowed_list:\t0-3\n' \
        > "$proc_root/$pid/status"
    printf 'Max open files            4096                 8192                 files\nMax processes             512                  1024                 processes\n' \
        > "$proc_root/$pid/limits"
    printf '%s (java worker) S 1 1 1 0 -1 0 10 0 4 0 100 50 0 0 20 0 25 0 9000 0\n' "$pid" \
        > "$proc_root/$pid/stat"
    printf 'read_bytes: 1000\nwrite_bytes: 4000\n' > "$proc_root/$pid/io"
    : > "$proc_root/$pid/fd/0"
    : > "$proc_root/$pid/fd/1"
    : > "$proc_root/$pid/fd/2"
    printf '0::/demo\n' > "$proc_root/$pid/cgroup"
    printf '29 23 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw\n' \
        > "$proc_root/$pid/mountinfo"
    printf 'MemTotal:        8388608 kB\nMemAvailable:    2097152 kB\n' > "$proc_root/meminfo"
    printf 'cpu  100 0 100 800 0 0 0 0 0 0\n' > "$proc_root/stat"
    printf 'some avg10=0 total=100\n' > "$proc_root/pressure/cpu"
    printf 'some avg10=0 total=200\nfull avg10=0 total=20\n' > "$proc_root/pressure/memory"
    printf 'some avg10=0 total=300\nfull avg10=0 total=30\n' > "$proc_root/pressure/io"
    printf 'Tcp: InSegs OutSegs RetransSegs\nTcp: 1000 900 10\n' > "$proc_root/net/snmp"
    printf 'TcpExt: ListenOverflows ListenDrops\nTcpExt: 2 1\n' > "$proc_root/net/netstat"
    printf '4096\n' > "$proc_root/sys/net/core/somaxconn"
    printf '2048\n' > "$proc_root/sys/net/ipv4/tcp_max_syn_backlog"
    printf '1000\n' > "$proc_root/sys/net/netfilter/nf_conntrack_max"
    printf '950\n' > "$proc_root/sys/net/netfilter/nf_conntrack_count"
    printf '400000 100000\n' > "$sys_root/fs/cgroup/demo/cpu.max"
    printf '%s\n' "$((8 * 1024 * 1024 * 1024))" > "$sys_root/fs/cgroup/demo/memory.max"
    printf '100\n' > "$sys_root/fs/cgroup/demo/pids.max"
    printf '40\n' > "$sys_root/fs/cgroup/demo/pids.current"
    printf 'max 2\n' > "$sys_root/fs/cgroup/demo/pids.events"
    printf 'max 1\n' > "$sys_root/fs/cgroup/demo/pids.events.local"
    printf 'throttled_usec 500\n' > "$sys_root/fs/cgroup/demo/cpu.stat"
    printf 'oom 0\noom_kill 0\n' > "$sys_root/fs/cgroup/demo/memory.events"
    printf 'some avg10=0 total=100\n' > "$sys_root/fs/cgroup/demo/cpu.pressure"
    printf 'some avg10=0 total=200\nfull avg10=0 total=20\n' > "$sys_root/fs/cgroup/demo/memory.pressure"
    printf 'some avg10=0 total=300\nfull avg10=0 total=30\n' > "$sys_root/fs/cgroup/demo/io.pressure"
    printf 'NAME="Rocky Linux"\nPRETTY_NAME="Rocky Linux 9.7 (Blue Onyx)"\nID=rocky\nVERSION_ID=9.7\n' \
        > "$etc_root/os-release"

    cat > "$fake_bin/python3" <<EOF
#!/usr/bin/env bash
: > "$root/python-invoked"
exit 99
EOF
    make_executable "$fake_bin/python3"
    cat > "$fake_bin/jcmd" <<'EOF'
#!/usr/bin/env bash
case "$2" in
    VM.version) printf '4242:\nOpenJDK 64-Bit Server VM version 17\n' ;;
    VM.flags) printf '4242:\n-XX:MaxHeapSize=3221225472 -XX:ThreadStackSize=1024\n' ;;
    GC.heap_info) printf 'garbage-first heap total 3145728K, used 1048576K\n' ;;
    VM.system_properties) printf 'http.threads=320\ndb.password=bundle-secret\n' ;;
    *) exit 2 ;;
esac
EOF
    make_executable "$fake_bin/jcmd"
    cat > "$fake_bin/jstat" <<'EOF'
#!/usr/bin/env bash
printf 'FGC S0 S1 YGC GCT\n2 0 0 7 1.250\n'
EOF
    make_executable "$fake_bin/jstat"
    cat > "$fake_bin/ss" <<EOF
#!/usr/bin/env bash
printf '%s\n' \
  'ESTAB 0 0 127.0.0.1:8080 127.0.0.1:50000 users:(("java",pid=$pid,fd=10))' \
  'ESTAB 0 0 127.0.0.1:9090 127.0.0.1:50001 users:(("other",pid=9999,fd=11))'
EOF
    make_executable "$fake_bin/ss"

    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$proc_root" "$sys_root" "$etc_root" "$home" "$base" "$fake_bin"
}

run_collector() {
    local proc_root=$1 sys_root=$2 etc_root=$3 fake_bin=$4
    shift 4
    PATH="$fake_bin:/usr/bin:/bin:/usr/sbin:/sbin" \
    TOMCAT_COLLECT_TESTING=1 \
    TOMCAT_COLLECT_PROC_ROOT="$proc_root" \
    TOMCAT_COLLECT_SYS_ROOT="$sys_root" \
    TOMCAT_COLLECT_ETC_ROOT="$etc_root" \
    TOMCAT_COLLECT_JCMD="$fake_bin/jcmd" \
    TOMCAT_COLLECT_JSTAT="$fake_bin/jstat" \
    TOMCAT_COLLECT_SS="$fake_bin/ss" \
    TOMCAT_COLLECT_CURL="${TOMCAT_COLLECT_CURL:-}" \
    TOMCAT_COLLECT_SAMPLE_INTERVAL="${TOMCAT_COLLECT_SAMPLE_INTERVAL:-5}" \
    TOMCAT_COLLECT_SAMPLE_MARKER="${TOMCAT_COLLECT_SAMPLE_MARKER:-}" \
    TOMCAT_COLLECT_TEST_EPOCH_BASE="${TOMCAT_COLLECT_TEST_EPOCH_BASE:-}" \
    TOMCAT_COLLECT_TEST_ISO_TIME="${TOMCAT_COLLECT_TEST_ISO_TIME:-}" \
    TOMCAT_COLLECT_MAX_FACT_BYTES="${TOMCAT_COLLECT_MAX_FACT_BYTES:-}" \
    TOMCAT_COLLECT_MAX_BUNDLE_ARCHIVE_BYTES="${TOMCAT_COLLECT_MAX_BUNDLE_ARCHIVE_BYTES:-}" \
    TOMCAT_COLLECT_MAX_BUNDLE_MEMBER_COUNT="${TOMCAT_COLLECT_MAX_BUNDLE_MEMBER_COUNT:-}" \
    TOMCAT_COLLECT_MAX_BUNDLE_EXPANDED_BYTES="${TOMCAT_COLLECT_MAX_BUNDLE_EXPANDED_BYTES:-}" \
    "$COLLECTOR" "$@"
}

test_help_and_validation() {
    "$COLLECTOR" --help > "$TEST_ROOT/help"
    assert_contains '--output PATH.tar.gz' "$TEST_ROOT/help"
    assert_contains '--output-dir PATH' "$TEST_ROOT/help"
    assert_contains 'sensitive' "$TEST_ROOT/help"
    assert_contains 'READ-ONLY' "$TEST_ROOT/help"

    if "$COLLECTOR" --sample 9 > "$TEST_ROOT/invalid.out" 2> "$TEST_ROOT/invalid.err"; then
        fail '--sample 9 unexpectedly succeeded'
    fi
    assert_contains '10' "$TEST_ROOT/invalid.err"
    assert_contains '300' "$TEST_ROOT/invalid.err"
    if "$COLLECTOR" --output "$TEST_ROOT/a.tar.gz" --output-dir "$TEST_ROOT/b" \
        > "$TEST_ROOT/both.out" 2> "$TEST_ROOT/both.err"; then
        fail 'both output modes unexpectedly succeeded'
    fi
    assert_contains 'mutually exclusive' "$TEST_ROOT/both.err"

    local unsafe_url
    for unsafe_url in \
        'https://alice@example.invalid/manager/status' \
        'https://alice:@example.invalid/manager/status' \
        'https://:secret@example.invalid/manager/status'; do
        if "$COLLECTOR" --status-url "$unsafe_url" --catalina-home /missing \
            > "$TEST_ROOT/userinfo.out" 2> "$TEST_ROOT/userinfo.err"; then
            fail "userinfo status URL unexpectedly succeeded: $unsafe_url"
        fi
        assert_contains 'embedded credentials' "$TEST_ROOT/userinfo.err"
    done
}

test_status_url_allows_at_outside_the_authority() {
    local root="$TEST_ROOT/status-url-at" pid=4420 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/status-url-at-facts"

    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --status-url 'https://example.invalid/manager/alice@example?name=a@b' \
        --output-dir "$facts" > "$TEST_ROOT/status-url-at.out" \
        2> "$TEST_ROOT/status-url-at.err"

    [[ -f "$facts/manifest.tsv" ]] || fail 'safe @ outside URL authority was rejected'
}

test_static_directory_is_raw_private_and_python_free() {
    local root="$TEST_ROOT/static" pid=4242 values
    local proc_root sys_root etc_root home base fake_bin facts before after
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/facts directory"
    before=$(tree_hash "$root")

    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/static.out" 2> "$TEST_ROOT/static.err"

    after=$(tree_hash "$root")
    [[ "$before" == "$after" ]] || fail 'collector modified a source fixture'
    [[ ! -e "$root/python-invoked" ]] || fail 'collector invoked Python'
    assert_mode 700 "$facts"
    assert_mode 600 "$facts/manifest.tsv"
    assert_contains $'schema\ttomcat-facts-v1' "$facts/manifest.tsv"
    assert_contains $'collector_version\t' "$facts/manifest.tsv"
    assert_contains $'pid\t4242' "$facts/manifest.tsv"
    assert_contains $'successful_samples\t1' "$facts/manifest.tsv"
    assert_contains $'incomplete\t0' "$facts/manifest.tsv"
    cmp "$base/conf/server.xml" "$facts/static/tomcat/server.xml" || fail 'server.xml was transformed'
    cmp "$proc_root/$pid/cmdline" "$facts/static/target/cmdline.bin" || fail 'cmdline was transformed'
    assert_contains 'db.password=bundle-secret' "$facts/static/jvm/jcmd-system-properties.txt"
    assert_contains 'FGC S0 S1 YGC GCT' "$facts/samples/000000/jvm/jstat-gcutil.txt"
    assert_contains "pid=$pid," "$facts/samples/000000/net/ss-target.txt"
    assert_not_contains 'pid=9999,' "$facts/samples/000000/net/ss-target.txt"
    assert_contains $'v2\tunified\t0\tv2/000-leaf' "$facts/static/cgroup/layout.tsv"
    cmp "$sys_root/fs/cgroup/demo/pids.current" \
        "$facts/samples/000000/cgroup/v2/000-leaf/pids.current" || \
        fail 'cgroup fact was transformed'
    assert_contains 'Raw bundle:' "$TEST_ROOT/static.out"
    assert_contains 'sensitive' "$TEST_ROOT/static.err"

    if run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/existing.out" 2> "$TEST_ROOT/existing.err"; then
        fail 'existing directory was overwritten'
    fi
    assert_contains 'already exists' "$TEST_ROOT/existing.err"
}

test_static_archive_has_one_private_root() {
    local root="$TEST_ROOT/archive" pid=4343 values
    local proc_root sys_root etc_root home base fake_bin archive listing
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    archive="$TEST_ROOT/facts.tar.gz"

    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output "$archive" > "$TEST_ROOT/archive.out" 2> "$TEST_ROOT/archive.err"

    assert_mode 600 "$archive"
    listing=$(tar -tzf "$archive")
    [[ -n "$listing" ]] || fail 'archive is empty'
    if grep -Ev '^tomcat-facts-v1(/|$)' <<< "$listing" >/dev/null; then
        fail 'archive contains more than one root'
    fi
    grep -Fxq 'tomcat-facts-v1/' <<< "$listing" || fail 'archive root is absent'
    grep -Fxq 'tomcat-facts-v1/manifest.tsv' <<< "$listing" || fail 'manifest is absent'
    [[ ! -e "$root/python-invoked" ]] || fail 'archive mode invoked Python'
}

test_oversized_source_fact_is_bounded_discarded_and_recorded() {
    local root="$TEST_ROOT/oversized-source" pid=4344 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    head -c 2048 /dev/zero > "$home/lib/catalina.jar"
    facts="$TEST_ROOT/oversized-source-facts"

    TOMCAT_COLLECT_MAX_FACT_BYTES=1024 \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/oversized-source.out" \
        2> "$TEST_ROOT/oversized-source.err"

    [[ ! -e "$facts/static/tomcat/catalina.jar" ]] || \
        fail 'oversized source fact was retained'
    assert_contains $'catalina-jar\toversized' "$facts/probe-status.tsv"
    assert_contains 'catalina-jar exceeded the output size limit' \
        "$facts/capabilities_missing.txt"
}

test_bundle_publication_limits_match_the_offline_analyzer() {
    local root="$TEST_ROOT/bundle-limits" pid=4345 values
    local proc_root sys_root etc_root home base fake_bin exit_code
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"

    set +e
    TOMCAT_COLLECT_MAX_BUNDLE_EXPANDED_BYTES=1 \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$TEST_ROOT/expanded-limit-facts" \
        > "$TEST_ROOT/expanded-limit.out" 2> "$TEST_ROOT/expanded-limit.err"
    exit_code=$?
    set -e
    [[ "$exit_code" == 2 ]] || fail "expanded limit code=$exit_code expected=2"
    [[ ! -e "$TEST_ROOT/expanded-limit-facts" ]] || \
        fail 'expanded-size-incompatible bundle was published'
    assert_contains 'expanded size limit' "$TEST_ROOT/expanded-limit.err"

    set +e
    TOMCAT_COLLECT_MAX_BUNDLE_MEMBER_COUNT=1 \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$TEST_ROOT/member-limit-facts" \
        > "$TEST_ROOT/member-limit.out" 2> "$TEST_ROOT/member-limit.err"
    exit_code=$?
    set -e
    [[ "$exit_code" == 2 ]] || fail "member limit code=$exit_code expected=2"
    [[ ! -e "$TEST_ROOT/member-limit-facts" ]] || \
        fail 'member-count-incompatible bundle was published'
    assert_contains 'member count limit' "$TEST_ROOT/member-limit.err"

    set +e
    TOMCAT_COLLECT_MAX_BUNDLE_ARCHIVE_BYTES=1 \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output "$TEST_ROOT/archive-limit-facts.tar.gz" \
        > "$TEST_ROOT/archive-limit.out" 2> "$TEST_ROOT/archive-limit.err"
    exit_code=$?
    set -e
    [[ "$exit_code" == 2 ]] || fail "archive limit code=$exit_code expected=2"
    [[ ! -e "$TEST_ROOT/archive-limit-facts.tar.gz" ]] || \
        fail 'compressed-size-incompatible bundle was published'
    assert_contains 'archive size limit' "$TEST_ROOT/archive-limit.err"
}

test_default_output_is_a_timestamped_archive() {
    local root="$TEST_ROOT/default-output" pid=4393 values
    local proc_root sys_root etc_root home base fake_bin output listing
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    mkdir -p "$root/output"

    (
        cd "$root/output"
        run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
            --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
            > "$TEST_ROOT/default.out" 2> "$TEST_ROOT/default.err"
    )

    mapfile -t outputs < <(find "$root/output" -maxdepth 1 -type f -name 'tomcat-facts-*.tar.gz')
    ((${#outputs[@]} == 1)) || fail 'default mode did not create exactly one archive'
    output=${outputs[0]}
    assert_mode 600 "$output"
    listing=$(tar -tzf "$output")
    grep -Fxq 'tomcat-facts-v1/manifest.tsv' <<< "$listing" || fail 'default archive is invalid'
}

test_multiple_and_non_tomcat_targets_are_rejected() {
    local root="$TEST_ROOT/targets" values proc_root sys_root etc_root home base fake_bin
    values=$(make_fake_environment "$root" 4441)
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    cp -a "$proc_root/4441" "$proc_root/4442"
    if run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" \
        --output-dir "$TEST_ROOT/ambiguous" > "$TEST_ROOT/ambiguous.out" 2> "$TEST_ROOT/ambiguous.err"; then
        fail 'ambiguous process selection unexpectedly succeeded'
    fi
    assert_contains 'multiple Tomcat processes' "$TEST_ROOT/ambiguous.err"

    printf '%s\0' /usr/bin/java "-Dcatalina.home=$home" "-Dcatalina.base=$base" \
        com.example.Main > "$proc_root/4441/cmdline"
    if run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid 4441 \
        --output-dir "$TEST_ROOT/not-tomcat" > "$TEST_ROOT/not-tomcat.out" 2> "$TEST_ROOT/not-tomcat.err"; then
        fail 'non-Tomcat PID unexpectedly succeeded'
    fi
    assert_contains 'Tomcat Bootstrap' "$TEST_ROOT/not-tomcat.err"
}

test_cgroup_v1_hierarchies_are_copied_without_aggregation() {
    local root="$TEST_ROOT/cgroup-v1" pid=4949 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    rm -rf -- "$sys_root/fs/cgroup/demo"
    mkdir -p "$sys_root/fs/cgroup/cpu,cpuacct/demo" \
        "$sys_root/fs/cgroup/memory/demo" "$sys_root/fs/cgroup/pids/demo"
    printf '2:cpu,cpuacct:/tenant/demo\n3:memory:/tenant/demo\n4:pids:/tenant/demo\n' \
        > "$proc_root/$pid/cgroup"
    printf '%s\n' \
        '29 23 0:26 /tenant /sys/fs/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct' \
        '30 23 0:27 /tenant /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory' \
        '31 23 0:28 /tenant /sys/fs/cgroup/pids rw - cgroup cgroup rw,pids' \
        > "$proc_root/$pid/mountinfo"
    printf '400000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/demo/cpu.cfs_quota_us"
    printf '100000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/demo/cpu.cfs_period_us"
    printf '150000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us"
    printf '100000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us"
    printf '%s\n' "$((8 * 1024 * 1024 * 1024))" \
        > "$sys_root/fs/cgroup/memory/demo/memory.limit_in_bytes"
    printf '%s\n' "$((3 * 1024 * 1024 * 1024))" \
        > "$sys_root/fs/cgroup/memory/memory.limit_in_bytes"
    printf '200\n' > "$sys_root/fs/cgroup/pids/demo/pids.max"
    printf '100\n' > "$sys_root/fs/cgroup/pids/pids.max"
    printf '40\n' > "$sys_root/fs/cgroup/pids/demo/pids.current"
    printf 'max 2\n' > "$sys_root/fs/cgroup/pids/demo/pids.events"
    printf '7\n' > "$sys_root/fs/cgroup/memory/demo/memory.failcnt"
    printf 'oom_kill_disable 0\nunder_oom 0\noom_kill 1\n' \
        > "$sys_root/fs/cgroup/memory/demo/memory.oom_control"
    printf 'nr_periods 10\nnr_throttled 2\nthrottled_time 1000000\n' \
        > "$sys_root/fs/cgroup/cpu,cpuacct/demo/cpu.stat"
    facts="$TEST_ROOT/cgroup-v1-facts"

    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/cgroup-v1.out" 2> "$TEST_ROOT/cgroup-v1.err"

    assert_contains $'v1\tcpu\t0\tv1/cpu/000-leaf' "$facts/static/cgroup/layout.tsv"
    assert_contains $'v1\tcpu\t1\tv1/cpu/001-parent' "$facts/static/cgroup/layout.tsv"
    assert_contains $'v1\tmemory\t0\tv1/memory/000-leaf' "$facts/static/cgroup/layout.tsv"
    assert_contains $'v1\tpids\t0\tv1/pids/000-leaf' "$facts/static/cgroup/layout.tsv"
    cmp "$sys_root/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us" \
        "$facts/static/cgroup/v1/cpu/001-parent/cpu.cfs_quota_us" || \
        fail 'v1 ancestor CPU quota was transformed'
    cmp "$sys_root/fs/cgroup/memory/memory.limit_in_bytes" \
        "$facts/static/cgroup/v1/memory/001-parent/memory.limit_in_bytes" || \
        fail 'v1 ancestor memory limit was transformed'
    cmp "$sys_root/fs/cgroup/pids/demo/pids.current" \
        "$facts/samples/000000/cgroup/v1/pids/000-leaf/pids.current" || \
        fail 'v1 leaf pids current was transformed'
    cmp "$sys_root/fs/cgroup/pids/demo/pids.events" \
        "$facts/samples/000000/cgroup/v1/pids/000-leaf/pids.events" || \
        fail 'v1 leaf pids events was transformed'
    cmp "$sys_root/fs/cgroup/memory/demo/memory.failcnt" \
        "$facts/samples/000000/cgroup/v1/memory/000-leaf/memory.failcnt" || \
        fail 'v1 memory limit counter was not collected'
    cmp "$sys_root/fs/cgroup/memory/demo/memory.oom_control" \
        "$facts/samples/000000/cgroup/v1/memory/000-leaf/memory.oom_control" || \
        fail 'v1 memory OOM counter was not collected'
}

test_cgroup_v1_cpu_does_not_alias_a_separate_cpuacct_hierarchy() {
    local root="$TEST_ROOT/cgroup-v1-split-cpu" pid=4960 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    rm -rf -- "$sys_root/fs/cgroup/demo"
    mkdir -p "$sys_root/fs/cgroup/cpuacct/accounting" \
        "$sys_root/fs/cgroup/cpu/limited"
    printf '2:cpuacct:/accounting\n3:cpu:/limited\n' > "$proc_root/$pid/cgroup"
    printf '%s\n' \
        '29 23 0:26 / /sys/fs/cgroup/cpuacct rw - cgroup cgroup rw,cpuacct' \
        '30 23 0:27 / /sys/fs/cgroup/cpu rw - cgroup cgroup rw,cpu' \
        > "$proc_root/$pid/mountinfo"
    printf '150000\n' > "$sys_root/fs/cgroup/cpu/limited/cpu.cfs_quota_us"
    printf '100000\n' > "$sys_root/fs/cgroup/cpu/limited/cpu.cfs_period_us"
    facts="$TEST_ROOT/cgroup-v1-split-cpu-facts"

    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/cgroup-v1-split-cpu.out" \
        2> "$TEST_ROOT/cgroup-v1-split-cpu.err"

    assert_contains $'v1\tcpu\t0\tv1/cpu/000-leaf' "$facts/static/cgroup/layout.tsv"
    cmp "$sys_root/fs/cgroup/cpu/limited/cpu.cfs_quota_us" \
        "$facts/static/cgroup/v1/cpu/000-leaf/cpu.cfs_quota_us" || \
        fail 'separate cpuacct hierarchy was mistaken for the CPU controller'
}

test_cgroup_v2_uses_mountinfo_for_nonstandard_subtree_mounts() {
    local root="$TEST_ROOT/cgroup-v2-subtree" pid=4961 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    mkdir -p "$sys_root/fs/cgroup/unified"
    mv -- "$sys_root/fs/cgroup/demo" "$sys_root/fs/cgroup/unified/demo"
    # A cgroup namespace reports this path relative to its namespace root,
    # while mountinfo still exposes the underlying /tenant mount root.
    printf '0::/demo\n' > "$proc_root/$pid/cgroup"
    printf '%s\n' \
        '29 23 0:26 /tenant /sys/fs/cgroup/unified rw - cgroup2 cgroup rw' \
        > "$proc_root/$pid/mountinfo"
    facts="$TEST_ROOT/cgroup-v2-subtree-facts"

    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/cgroup-v2-subtree.out" \
        2> "$TEST_ROOT/cgroup-v2-subtree.err"

    assert_contains $'v2\tunified\t0\tv2/000-leaf' "$facts/static/cgroup/layout.tsv"
    cmp "$sys_root/fs/cgroup/unified/demo/cpu.max" \
        "$facts/static/cgroup/v2/000-leaf/cpu.max" || \
        fail 'nonstandard cgroup2 subtree mount was not routed'
}

test_hybrid_cgroup_collects_v2_and_v1_controllers() {
    local root="$TEST_ROOT/cgroup-hybrid" pid=4950 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    mkdir -p "$sys_root/fs/cgroup/cpu,cpuacct/demo" \
        "$sys_root/fs/cgroup/memory/demo" "$sys_root/fs/cgroup/pids/demo"
    printf '0::/demo\n2:cpu,cpuacct:/demo\n3:memory:/demo\n4:pids:/demo\n' \
        > "$proc_root/$pid/cgroup"
    printf '%s\n' \
        '29 23 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup rw' \
        '30 23 0:27 / /sys/fs/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct' \
        '31 23 0:28 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory' \
        '32 23 0:29 / /sys/fs/cgroup/pids rw - cgroup cgroup rw,pids' \
        > "$proc_root/$pid/mountinfo"
    printf '150000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/demo/cpu.cfs_quota_us"
    printf '100000\n' > "$sys_root/fs/cgroup/cpu,cpuacct/demo/cpu.cfs_period_us"
    printf '%s\n' "$((3 * 1024 * 1024 * 1024))" \
        > "$sys_root/fs/cgroup/memory/demo/memory.limit_in_bytes"
    printf '80\n' > "$sys_root/fs/cgroup/pids/demo/pids.max"
    facts="$TEST_ROOT/cgroup-hybrid-facts"

    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/cgroup-hybrid.out" \
        2> "$TEST_ROOT/cgroup-hybrid.err"

    assert_contains $'v2\tunified\t0\tv2/000-leaf' "$facts/static/cgroup/layout.tsv"
    assert_contains $'v1\tcpu\t0\tv1/cpu/000-leaf' "$facts/static/cgroup/layout.tsv"
    assert_contains $'v1\tmemory\t0\tv1/memory/000-leaf' "$facts/static/cgroup/layout.tsv"
    assert_contains $'v1\tpids\t0\tv1/pids/000-leaf' "$facts/static/cgroup/layout.tsv"
}

test_pid_is_anchored_before_static_process_probes() {
    local root="$TEST_ROOT/pid-static-reuse" pid=4951 values
    local proc_root sys_root etc_root home base fake_bin facts exit_code
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/pid-static-reuse-facts"
    cat > "$fake_bin/jcmd" <<EOF
#!/usr/bin/env bash
if [[ "\$2" == VM.version ]]; then
    printf '%s (replacement java) S 1 1 1 0 -1 0 10 0 4 0 100 50 0 0 20 0 25 0 9999 0\n' "$pid" \
        > "$proc_root/$pid/stat"
fi
printf '4242:\nprobe output\n'
EOF
    make_executable "$fake_bin/jcmd"

    set +e
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/pid-static-reuse.out" \
        2> "$TEST_ROOT/pid-static-reuse.err"
    exit_code=$?
    set -e

    [[ "$exit_code" == 2 ]] || fail "static PID reuse code=$exit_code expected=2"
    [[ ! -e "$facts" ]] || fail 'mixed static PID facts were published'
    assert_contains 'changed during static collection' "$TEST_ROOT/pid-static-reuse.err"
}

test_missing_fd_directory_is_not_reported_as_zero_open_files() {
    local root="$TEST_ROOT/missing-fd" pid=4962 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    find "$proc_root/$pid/fd" -mindepth 1 -maxdepth 1 -delete
    rmdir -- "$proc_root/$pid/fd"
    facts="$TEST_ROOT/missing-fd-facts"

    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/missing-fd.out" \
        2> "$TEST_ROOT/missing-fd.err"

    [[ ! -e "$facts/samples/000000/target/fd-names.txt" ]] || \
        fail 'missing fd directory was serialized as an empty successful fact'
    assert_contains 'target FD directory could not be enumerated' \
        "$facts/capabilities_missing.txt"
}

test_unreadable_process_start_time_is_rejected() {
    local root="$TEST_ROOT/pid-no-starttime" pid=4952 values
    local proc_root sys_root etc_root home base fake_bin facts exit_code
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    printf 'malformed proc stat\n' > "$proc_root/$pid/stat"
    facts="$TEST_ROOT/pid-no-starttime-facts"

    set +e
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/pid-no-starttime.out" \
        2> "$TEST_ROOT/pid-no-starttime.err"
    exit_code=$?
    set -e

    [[ "$exit_code" == 2 ]] || fail "missing starttime code=$exit_code expected=2"
    [[ ! -e "$facts" ]] || fail 'facts with an unverified PID identity were published'
    assert_contains 'start time' "$TEST_ROOT/pid-no-starttime.err"
}

test_failed_initial_target_snapshot_is_not_published() {
    local root="$TEST_ROOT/initial-snapshot-failure" pid=4953 values
    local proc_root sys_root etc_root home base fake_bin facts exit_code
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/initial-snapshot-failure-facts"
    cat > "$fake_bin/jstat" <<EOF
#!/usr/bin/env bash
rm -rf -- "$proc_root/$pid"
printf 'FGC S0 S1 YGC GCT\n2 0 0 7 1.250\n'
EOF
    make_executable "$fake_bin/jstat"

    set +e
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/initial-snapshot-failure.out" \
        2> "$TEST_ROOT/initial-snapshot-failure.err"
    exit_code=$?
    set -e

    [[ "$exit_code" == 2 ]] || fail "initial sample failure code=$exit_code expected=2"
    [[ ! -e "$facts" ]] || fail 'bundle without a safe base snapshot was published'
    assert_contains 'initial target snapshot' "$TEST_ROOT/initial-snapshot-failure.err"
}

run_static() {
    test_help_and_validation
    test_status_url_allows_at_outside_the_authority
    test_static_directory_is_raw_private_and_python_free
    test_static_archive_has_one_private_root
    test_oversized_source_fact_is_bounded_discarded_and_recorded
    test_bundle_publication_limits_match_the_offline_analyzer
    test_default_output_is_a_timestamped_archive
    test_multiple_and_non_tomcat_targets_are_rejected
    test_cgroup_v1_hierarchies_are_copied_without_aggregation
    test_cgroup_v1_cpu_does_not_alias_a_separate_cpuacct_hierarchy
    test_cgroup_v2_uses_mountinfo_for_nonstandard_subtree_mounts
    test_hybrid_cgroup_collects_v2_and_v1_controllers
    test_pid_is_anchored_before_static_process_probes
    test_missing_fd_directory_is_not_reported_as_zero_open_files
    test_unreadable_process_start_time_is_rejected
    test_failed_initial_target_snapshot_is_not_published
}

test_dynamic_sampling_includes_both_window_endpoints() {
    local root="$TEST_ROOT/dynamic" pid=4545 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/dynamic-facts"

    TOMCAT_COLLECT_SAMPLE_INTERVAL=0.01 \
    TOMCAT_COLLECT_TEST_EPOCH_BASE=1786597200 \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --sample 10 --output-dir "$facts" \
        > "$TEST_ROOT/dynamic.out" 2> "$TEST_ROOT/dynamic.err"

    [[ -d "$facts/samples/000000" ]] || fail 'initial sample is missing'
    [[ -d "$facts/samples/000001" ]] || fail 'five-second sample is missing'
    [[ -d "$facts/samples/000002" ]] || fail 'window-end sample is missing'
    [[ ! -d "$facts/samples/000003" ]] || fail 'collector sampled beyond the window'
    assert_contains $'successful_samples\t3' "$facts/manifest.tsv"
    assert_contains $'failed_samples\t0' "$facts/manifest.tsv"
    assert_contains $'incomplete\t0' "$facts/manifest.tsv"
    assert_contains '1786597200' "$facts/samples/000000/epoch.txt"
    assert_contains '1786597205' "$facts/samples/000001/epoch.txt"
    assert_contains '1786597210' "$facts/samples/000002/epoch.txt"
    for sample in 000000 000001 000002; do
        assert_contains 'FGC S0 S1 YGC GCT' "$facts/samples/$sample/jvm/jstat-gcutil.txt"
        assert_contains "pid=$pid," "$facts/samples/$sample/net/ss-target.txt"
        assert_not_contains 'pid=9999,' "$facts/samples/$sample/net/ss-target.txt"
    done
}

test_pid_disappearance_publishes_an_incomplete_bundle() {
    local root="$TEST_ROOT/pid-exit" pid=4646 values
    local proc_root sys_root etc_root home base fake_bin facts marker mover exit_code
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/pid-exit-facts"
    marker="$TEST_ROOT/pid-exit.marker"
    (
        while [[ ! -e "$marker" ]]; do sleep 0.005; done
        mv "$proc_root/$pid" "$proc_root/pid-stopped"
    ) &
    mover=$!

    set +e
    TOMCAT_COLLECT_SAMPLE_INTERVAL=0.05 \
    TOMCAT_COLLECT_SAMPLE_MARKER="$marker" \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --sample 10 --output-dir "$facts" \
        > "$TEST_ROOT/pid-exit.out" 2> "$TEST_ROOT/pid-exit.err"
    exit_code=$?
    set -e
    wait "$mover"

    [[ "$exit_code" == 3 ]] || fail "PID exit code=$exit_code expected=3"
    [[ -d "$facts" ]] || fail 'PID exit did not publish a partial bundle'
    assert_contains $'successful_samples\t1' "$facts/manifest.tsv"
    assert_contains $'failed_samples\t1' "$facts/manifest.tsv"
    assert_contains $'incomplete\t1' "$facts/manifest.tsv"
    [[ ! -d "$facts/samples/000001" ]] || fail 'invalid post-exit sample was kept'
}

test_pid_reuse_publishes_an_incomplete_bundle() {
    local root="$TEST_ROOT/pid-reuse" pid=4747 values
    local proc_root sys_root etc_root home base fake_bin facts marker changer exit_code
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/pid-reuse-facts"
    marker="$TEST_ROOT/pid-reuse.marker"
    (
        while [[ ! -e "$marker" ]]; do sleep 0.005; done
        printf '%s (replacement java) S 1 1 1 0 -1 0 10 0 4 0 100 50 0 0 20 0 25 0 9999 0\n' "$pid" \
            > "$proc_root/$pid/stat"
    ) &
    changer=$!

    set +e
    TOMCAT_COLLECT_SAMPLE_INTERVAL=0.05 \
    TOMCAT_COLLECT_SAMPLE_MARKER="$marker" \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --sample 10 --output-dir "$facts" \
        > "$TEST_ROOT/pid-reuse.out" 2> "$TEST_ROOT/pid-reuse.err"
    exit_code=$?
    set -e
    wait "$changer"

    [[ "$exit_code" == 3 ]] || fail "PID reuse code=$exit_code expected=3"
    assert_contains $'incomplete\t1' "$facts/manifest.tsv"
    [[ ! -d "$facts/samples/000001" ]] || fail 'reused-PID sample was kept'
}

test_manager_credentials_are_not_exposed_or_packaged() {
    local root="$TEST_ROOT/manager" pid=4848 values
    local proc_root sys_root etc_root home base fake_bin facts password args config_path
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/manager-facts"
    password='manager-supersecret'
    printf '%s' "$password" > "$root/manager-password"
    chmod 600 "$root/manager-password"
    cat > "$fake_bin/curl" <<'EOF'
#!/usr/bin/env bash
: "${FAKE_CURL_ARGS_FILE:?}" "${FAKE_CURL_CONFIG_PATH_FILE:?}"
printf '%s\n' "$@" > "$FAKE_CURL_ARGS_FILE"
config=""
while (($# > 0)); do
    case "$1" in
        --config) config=$2; shift 2 ;;
        *) shift ;;
    esac
done
[[ -n "$config" && -r "$config" ]] || exit 3
printf '%s\n' "$config" > "$FAKE_CURL_CONFIG_PATH_FILE"
stat -c '%a' "$config" > "${FAKE_CURL_CONFIG_MODE_FILE:?}"
printf '%s\n' '<status><jvm><memory free="1" total="2"/></jvm></status>'
EOF
    make_executable "$fake_bin/curl"
    export FAKE_CURL_ARGS_FILE="$root/curl-args"
    export FAKE_CURL_CONFIG_PATH_FILE="$root/curl-config-path"
    export FAKE_CURL_CONFIG_MODE_FILE="$root/curl-config-mode"

    TOMCAT_COLLECT_CURL="$fake_bin/curl" \
    TOMCAT_COLLECT_SAMPLE_INTERVAL=0.01 \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --sample 10 \
        --status-url 'http://127.0.0.1:8080/manager/status?XML=true' \
        --status-user monitor \
        --status-password-file "$root/manager-password" \
        --output-dir "$facts" \
        > "$TEST_ROOT/manager.out" 2> "$TEST_ROOT/manager.err"

    args=$(cat "$root/curl-args")
    assert_not_contains "$password" "$root/curl-args"
    assert_not_contains "$password" "$TEST_ROOT/manager.out"
    assert_not_contains "$password" "$TEST_ROOT/manager.err"
    if grep -R -Fq -- "$password" "$facts"; then
        fail 'Manager password was packaged'
    fi
    assert_contains '600' "$root/curl-config-mode"
    config_path=$(cat "$root/curl-config-path")
    [[ ! -e "$config_path" ]] || fail 'temporary curl config was not removed'
    [[ "$args" == *'--config'* ]] || fail 'curl was not given a private config'
    [[ "$args" == *'--url'* ]] || fail 'curl URL was not explicit'
    for sample in 000000 000001 000002; do
        assert_contains '<status>' "$facts/samples/$sample/tomcat/manager-status.xml"
    done
}

test_oversized_manager_response_is_discarded() {
    local root="$TEST_ROOT/manager-oversized" pid=4898 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/manager-oversized-facts"
    cat > "$fake_bin/curl" <<'EOF'
#!/usr/bin/env bash
set -e
: "${FAKE_CURL_COMPLETED:?}"
dd if=/dev/zero bs=1048576 count=4 2>/dev/null
: > "$FAKE_CURL_COMPLETED"
EOF
    make_executable "$fake_bin/curl"
    export FAKE_CURL_COMPLETED="$root/curl-completed"

    TOMCAT_COLLECT_CURL="$fake_bin/curl" \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --status-url 'http://127.0.0.1:8080/manager/status?XML=true' \
        --output-dir "$facts" \
        > "$TEST_ROOT/manager-oversized.out" 2> "$TEST_ROOT/manager-oversized.err"
    unset FAKE_CURL_COMPLETED

    [[ ! -e "$root/curl-completed" ]] || \
        fail 'Manager response was fully written before the size limit was checked'
    [[ ! -e "$facts/samples/000000/tomcat/manager-status.xml" ]] || \
        fail 'oversized Manager response was retained'
    assert_contains $'manager-status\toversized' "$facts/probe-status.tsv"
    assert_contains 'exceeded the size limit' "$facts/capabilities_missing.txt"
}

test_missing_optional_probes_still_publish_raw_facts() {
    local root="$TEST_ROOT/missing-probes" pid=4899 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/missing-probes-facts"

    PATH="/usr/bin:/bin" \
    TOMCAT_COLLECT_TESTING=1 \
    TOMCAT_COLLECT_PROC_ROOT="$proc_root" \
    TOMCAT_COLLECT_SYS_ROOT="$sys_root" \
    TOMCAT_COLLECT_ETC_ROOT="$etc_root" \
    "$COLLECTOR" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" \
        > "$TEST_ROOT/missing-probes.out" 2> "$TEST_ROOT/missing-probes.err"

    [[ -f "$facts/manifest.tsv" ]] || fail 'missing probes prevented base package'
    assert_contains 'jcmd is unavailable' "$facts/capabilities_missing.txt"
    assert_contains 'jstat is unavailable' "$facts/capabilities_missing.txt"
    assert_contains 'ss is unavailable' "$facts/capabilities_missing.txt"
    [[ ! -e "$facts/samples/000000/jvm/jstat-gcutil.txt" ]] || \
        fail 'missing jstat produced a synthetic fact'
}

test_dynamic_probe_outputs_are_bounded_and_recorded() {
    local root="$TEST_ROOT/bounded-probes" pid=4900 values
    local proc_root sys_root etc_root home base fake_bin facts
    values=$(make_fake_environment "$root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts="$TEST_ROOT/bounded-probes-facts"
    cat > "$fake_bin/jstat" <<'EOF'
#!/usr/bin/env bash
yes 'FGC S0 S1 YGC GCT 2 0 0 7 1.250'
EOF
    make_executable "$fake_bin/jstat"
    cat > "$fake_bin/ss" <<EOF
#!/usr/bin/env bash
yes 'ESTAB 0 0 127.0.0.1:8080 127.0.0.1:50000 users:(("java",pid=$pid,fd=10))'
EOF
    make_executable "$fake_bin/ss"

    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --output-dir "$facts" > "$TEST_ROOT/bounded-probes.out" \
        2> "$TEST_ROOT/bounded-probes.err"

    [[ ! -e "$facts/samples/000000/jvm/jstat-gcutil.txt" ]] || \
        fail 'oversized jstat output was retained'
    [[ ! -e "$facts/samples/000000/net/ss-target.txt" ]] || \
        fail 'oversized ss output was retained'
    assert_contains $'jstat-gcutil\toversized' "$facts/probe-status.tsv"
    assert_contains $'ss-target\toversized' "$facts/probe-status.tsv"
    assert_contains 'jstat-gcutil exceeded the output size limit' \
        "$facts/capabilities_missing.txt"
    assert_contains 'ss-target exceeded the output size limit' \
        "$facts/capabilities_missing.txt"
}

run_dynamic() {
    test_dynamic_sampling_includes_both_window_endpoints
    test_pid_disappearance_publishes_an_incomplete_bundle
    test_pid_reuse_publishes_an_incomplete_bundle
    test_manager_credentials_are_not_exposed_or_packaged
    test_oversized_manager_response_is_discarded
    test_missing_optional_probes_still_publish_raw_facts
    test_dynamic_probe_outputs_are_bounded_and_recorded
}

if [[ "${TOMCAT_COLLECT_TEST_LIBRARY:-0}" == 1 ]]; then
    return 0
fi

case "${1:-all}" in
    static) run_static ;;
    dynamic) run_dynamic ;;
    all) run_static; run_dynamic ;;
    *) fail "unknown test group: $1" ;;
esac

printf 'collector integration tests passed\n'
