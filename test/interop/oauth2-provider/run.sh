#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: Apache-2.0

# Tests the client against authelia.com/provider/oauth2, which runs in the process of the tests.
#
# Usage:
#   run.sh [flags]   Run the tests, with any flags for go test.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

go test . -count 1 -race "$@"
