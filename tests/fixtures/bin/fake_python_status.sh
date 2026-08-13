#!/usr/bin/env bash
set -eu

for argument in "$@"; do
    if [[ "$argument" == --fetch-status-url ]]; then
        case "${TOMCAT_DIAG_FAKE_STATUS_MODE:-no-threads}" in
            no-threads)
                printf '%s\n' \
                    'connector_name=' \
                    'thread_busy=' \
                    'thread_max=' \
                    'request_count=123' \
                    'error_count=4' \
                    'processing_time_ms=567' \
                    'heap_used_bytes='
                ;;
            no-request)
                printf '%s\n' \
                    'connector_name=http-nio-8080' \
                    'thread_busy=5' \
                    'thread_max=10' \
                    'request_count=' \
                    'error_count=' \
                    'processing_time_ms=' \
                    'heap_used_bytes=900'
                ;;
            *)
                exit 2
                ;;
        esac
        exit 0
    fi
done

exec "${TOMCAT_DIAG_REAL_PYTHON:-python3}" "$@"
