#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run a Gradle command, retrying exactly once after 40s only for an HTTP 429
# failure on a cache-miss run. All output is streamed and the exit code is preserved.
set -uo pipefail

retry_on_429=0
if [[ ${1:-} == "--cache-miss" ]]; then
  retry_on_429=1
  shift
fi
if [[ ${1:-} == "--" ]]; then
  shift
fi
if [[ $# -eq 0 ]]; then
  echo "usage: $0 [--cache-miss] -- command args..." >&2
  exit 2
fi

if ! log=$(mktemp "${TMPDIR:-/tmp}/gradle-retry.XXXXXX"); then
  echo "gradle_retry: cannot create temporary log" >&2
  exit 2
fi
cleanup() {
  rm -f "$log"
}
trap cleanup EXIT

run_once() {
  "$@" 2>&1 | tee "$log"
  local status=${PIPESTATUS[0]}
  return "$status"
}

status=0
run_once "$@" || status=$?
if [[ $status -ne 0 && $retry_on_429 -eq 1 ]] && \
  grep -Eqi '(HTTP/1\.[01][[:space:]]+429|HTTP 429|status code 429|429 Too Many Requests)' "$log"; then
  echo "::warning::Gradle failed with HTTP 429 on a cache-miss run; waiting 40s before one retry" >&2
  sleep 40
  : > "$log"
  status=0
  run_once "$@" || status=$?
fi
exit "$status"
