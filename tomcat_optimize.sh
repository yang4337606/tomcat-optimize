#!/usr/bin/env bash
# Compatibility entrypoint. The project no longer changes Tomcat or OS values.

set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

printf '%s\n' \
    'NOTICE: tomcat_optimize.sh is a compatibility entrypoint.' \
    'READ-ONLY: forwarding to tomcat_diagnose.sh; no settings will be changed.' >&2

exec "$SCRIPT_DIR/tomcat_diagnose.sh" "$@"
