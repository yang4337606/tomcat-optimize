#!/usr/bin/env bash
set -euo pipefail
umask 077

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
PYTHON=${PYTHON:-python3}
export TOMCAT_COLLECT_TEST_LIBRARY=1
# shellcheck source=tests/integration/collect.sh
source "$REPO_ROOT/tests/integration/collect.sh"
unset TOMCAT_COLLECT_TEST_LIBRARY

EXPECTED_DIAGNOSE_SHA256=0e8a31f2369e5af5cb5bed120a4d440b7cbdbac86dfdcfbf32c70732590e4b03

assert_report_secret_free() {
    local report=$1 secret
    for secret in raw-secret-comment cmdline-secret bundle-secret; do
        assert_not_contains "$secret" "$report"
    done
}

test_directory_and_archive_are_offline_equivalent() {
    local source_root="$TEST_ROOT/e2e-source" pid=5151 values
    local proc_root sys_root etc_root home base fake_bin facts_dir archive
    local before after text_report dir_report archive_report source_offline
    values=$(make_fake_environment "$source_root" "$pid")
    IFS=$'\t' read -r proc_root sys_root etc_root home base fake_bin <<< "$values"
    facts_dir="$TEST_ROOT/e2e-facts"
    archive="$TEST_ROOT/e2e-facts.tar.gz"
    before=$(tree_hash "$source_root")

    TOMCAT_COLLECT_SAMPLE_INTERVAL=0.01 \
    TOMCAT_COLLECT_TEST_EPOCH_BASE=1786597200 \
    TOMCAT_COLLECT_TEST_ISO_TIME='2026-08-13T13:00:00+08:00' \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --sample 10 --output-dir "$facts_dir" \
        > "$TEST_ROOT/e2e-dir.out" 2> "$TEST_ROOT/e2e-dir.err"

    sleep 1
    TOMCAT_COLLECT_SAMPLE_INTERVAL=0.01 \
    TOMCAT_COLLECT_TEST_EPOCH_BASE=1786597200 \
    TOMCAT_COLLECT_TEST_ISO_TIME='2026-08-13T13:00:00+08:00' \
    run_collector "$proc_root" "$sys_root" "$etc_root" "$fake_bin" \
        --catalina-home "$home" --catalina-base "$base" --pid "$pid" \
        --sample 10 --output "$archive" \
        > "$TEST_ROOT/e2e-archive.out" 2> "$TEST_ROOT/e2e-archive.err"

    after=$(tree_hash "$source_root")
    [[ "$before" == "$after" ]] || fail 'collector modified the source host fixture'
    assert_contains $'sample_started_at\t2026-08-13T13:00:00+08:00' \
        "$facts_dir/manifest.tsv"
    assert_contains $'sample_ended_at\t2026-08-13T13:00:00+08:00' \
        "$facts_dir/manifest.tsv"

    source_offline="$TEST_ROOT/source-moved-after-collection"
    mv -- "$source_root" "$source_offline"
    [[ ! -e "$home" && ! -e "$proc_root" && ! -e "$sys_root" ]] || \
        fail 'source paths still exist before offline analysis'

    text_report="$TEST_ROOT/report.txt"
    dir_report="$TEST_ROOT/report-dir.json"
    archive_report="$TEST_ROOT/report-archive.json"
    "$PYTHON" "$REPO_ROOT/tomcat_analyze.py" \
        --input "$facts_dir" --format text --output "$text_report"
    "$PYTHON" "$REPO_ROOT/tomcat_analyze.py" \
        --input "$facts_dir" --format json --output "$dir_report"
    "$PYTHON" "$REPO_ROOT/tomcat_analyze.py" \
        --input "$archive" --format json --output "$archive_report"

    cmp "$dir_report" "$archive_report" || fail 'directory and archive reports differ'
    assert_mode 600 "$text_report"
    assert_mode 600 "$dir_report"
    assert_mode 600 "$archive_report"
    assert_contains 'Tomcat Performance Diagnosis' "$text_report"
    assert_contains 'READ-ONLY' "$text_report"
    assert_contains 'OS-BACKLOG-001' "$text_report"
    assert_contains 'TC-CONFIG-001' "$text_report"
    assert_report_secret_free "$text_report"
    assert_report_secret_free "$dir_report"
    assert_report_secret_free "$archive_report"
    "$PYTHON" -m json.tool "$dir_report" >/dev/null
}

test_frozen_legacy_script_hash() {
    local actual
    actual=$(sed 's/\r$//' "$REPO_ROOT/tomcat_diagnose.sh" | sha256sum | awk '{print $1}')
    [[ "$actual" == "$EXPECTED_DIAGNOSE_SHA256" ]] || \
        fail "tomcat_diagnose.sh hash changed: $actual"
}

test_current_entrypoints_and_removed_compatibility_wrapper() {
    local collect_help="$TEST_ROOT/collect-help.out"
    local analyze_help="$TEST_ROOT/analyze-help.out"
    local readme="$REPO_ROOT/README.md"

    [[ ! -e "$REPO_ROOT/tomcat_optimize.sh" ]] || \
        fail 'obsolete tomcat_optimize.sh compatibility wrapper still exists'
    "$REPO_ROOT/tomcat_collect.sh" --help > "$collect_help"
    "$PYTHON" "$REPO_ROOT/tomcat_analyze.py" --help > "$analyze_help"
    assert_contains '--output-dir' "$collect_help"
    assert_contains '--sample' "$collect_help"
    assert_contains '--input' "$analyze_help"
    assert_contains '--format' "$analyze_help"
    assert_contains 'tomcat_collect.sh' "$readme"
    assert_contains 'tomcat_analyze.py' "$readme"
    assert_contains '--output-dir' "$readme"
    assert_contains '--input ./tomcat-facts-app1.tar.gz' "$readme"
    assert_contains '原始采集包可能包含' "$readme"
    assert_contains '保留的旧式单机一体化诊断入口' "$readme"
    assert_not_contains 'tomcat_optimize.sh' "$readme"
}

case "${1:-all}" in
    roundtrip|all)
        test_directory_and_archive_are_offline_equivalent
        test_frozen_legacy_script_hash
        test_current_entrypoints_and_removed_compatibility_wrapper
        ;;
    documentation)
        test_current_entrypoints_and_removed_compatibility_wrapper
        ;;
    *) fail "unknown end-to-end group: $1" ;;
esac

printf 'end-to-end integration tests passed\n'
