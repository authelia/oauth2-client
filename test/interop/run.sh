#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: Apache-2.0

# Runs the interoperability tests, one directory after the other. A failure doesn't keep the next ones from running.
#
# Usage:
#   run.sh             Run all of them, except for the conformance suite, which takes several minutes.
#   run.sh <name>...   Run those of the named directories, such as "oauth2-provider" or "conformance".

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

if [[ $# -eq 0 ]]; then
  for SCRIPT in */run.sh; do
    NAME=$(dirname "${SCRIPT}")

    if [[ "${NAME}" != 'conformance' ]]; then
      set -- "$@" "${NAME}"
    fi
  done
fi

FAILED=()

for NAME in "$@"; do
  echo "==> ${NAME}"
  "./${NAME}/run.sh" || FAILED+=("${NAME}")
done

if [[ ${#FAILED[@]} -ne 0 ]]; then
  echo "failed: ${FAILED[*]}" >&2
  exit 1
fi
