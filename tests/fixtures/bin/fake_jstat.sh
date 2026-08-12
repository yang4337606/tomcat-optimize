#!/usr/bin/env bash
set -eu

state_file=${TOMCAT_DIAG_JSTAT_STATE:?}
count=0
[[ ! -r "$state_file" ]] || read -r count < "$state_file"
count=$((count + 1))
printf '%s\n' "$count" > "$state_file"

printf '%s\n' \
    '    S0     S1     E      O      M     CCS    YGC    YGCT    FGC   FGCT    CGC   CGCT     GCT'
case "$count" in
    1)
        printf '%s\n' '  0.00   0.00  20.00  60.00  90.00  80.00      1   0.100      0   0.000      0   0.000   0.100'
        ;;
    2)
        printf '%s\n' '  0.00   0.00  30.00  70.00  90.00  80.00      5   1.000      1   4.000      2   0.300   5.300'
        ;;
    *)
        printf '%s\n' '  0.00   0.00  40.00  75.00  90.00  80.00      8   1.500      2   8.000      4   0.500  10.000'
        ;;
esac
