#!/bin/sh
# Runs the package's tests with coverage: ./test.sh [binx test arguments]
#
# Every line must run (100%). The public test suites are in tests/data/ (see
# NOTICE). tools/interop.sh checks what the package makes with OpenSSL.
set -eu
cd "$(dirname "$0")"

binx test --coverage --min 100 "$@"
