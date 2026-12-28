#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: Apache-2.0

# Runs the relying party plans of the OpenID Foundation conformance suite. It needs Linux, Docker and Chromium.
#
# Usage:
#   run.sh [flags]   Start the suite, run the plans with any flags for go test, and stop the suite. Set CONFORMANCE_PLANS
#                    to run only some of the plans, such as "Basic,Config".
#   run.sh up        Only start the suite, to read its logs after a run.
#   run.sh down      Stop the suite.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

start() {
  local deadline=$((SECONDS + 180))

  docker compose up -d

  while ((SECONDS < deadline)); do
    if curl -fks --max-time 5 -o /dev/null https://127.0.0.1:8443/api/plan/available; then
      return
    fi

    sleep 2
  done

  echo 'the conformance suite did not start in 3 minutes' >&2
  return 1
}

stop() {
  docker compose down
}

case "${1:-}" in
  up)
    start
    ;;
  down)
    stop
    ;;
  *)
    # A suite which is already running is used, and stays.
    if [[ -z "$(docker compose ps -q)" ]]; then
      trap stop EXIT
    fi

    start
    go test . -count 1 -run TestConformance -timeout 30m "$@"
    ;;
esac
