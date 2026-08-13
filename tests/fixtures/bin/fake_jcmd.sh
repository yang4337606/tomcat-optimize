#!/usr/bin/env bash
set -eu

case "${2-}" in
    VM.flags)
        printf '%s\n' \
            "${1}:" \
            '-XX:InitialHeapSize=1073741824 -XX:MaxHeapSize=3221225472 -XX:ThreadStackSize=1024 -XX:+UseG1GC -Ddb.password=jcmd-secret'
        ;;
    GC.heap_info)
        printf '%s\n' \
            "${1}:" \
            ' garbage-first heap   total 3145728K, used 2097152K [0x0, 0x1)' \
            '  region size 2048K, 100 young (204800K), 5 survivors (10240K)'
        ;;
    VM.system_properties)
        printf '%s\n' \
            "${1}:" \
            'connection.limit=4096' \
            'tls.password=system-property-secret' \
            'unrelated.token=system-property-token'
        ;;
    *)
        exit 2
        ;;
esac
