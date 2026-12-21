#!/usr/bin/env bash
# Resolve sbt dependencies, retrying when Maven Central refuses (CI only; not part of the build).
#
# Why: when several PRs build at once (Scala Steward opens a dozen in two minutes), Maven Central
# rate-limits the runners with HTTP 429, and Coursier gives up. sbt then reports artifacts that DO
# exist as "Not found" and the job fails for reasons that have nothing to do with the change.
#
# How: run the given `update` tasks (which also loads the build and its plugins) and retry with a
# growing wait. A real problem, such as a version that does not exist, still fails once the last
# attempt does. Afterwards the artifacts are in the Coursier cache, so the job's real sbt step does
# not download them again.
#
# Each attempt is also bounded, and whatever sbt it leaves behind is stopped. sbt's thin client gives
# up on a server that has not started after 300 s but does not stop it: a server stalled on the sbt
# download keeps ~/.sbt/boot/sbt.boot.lock, and every later attempt waits for that lock until it fails
# too. Only sbt processes running in this checkout are stopped.
#
# Usage: scripts/sbt-resolve-with-retry.sh 'protocolCore/update; crypto/update'
set -uo pipefail
tasks="${1:?usage: $0 '<project>/update; ...'}"
attempts="${SBT_RESOLVE_ATTEMPTS:-4}"
limit="${SBT_RESOLVE_TIMEOUT:-600}" # seconds per attempt
root="$(cd "$(dirname "$0")/.." && pwd -P)"

cwd_of() {
  if [ -d /proc/self ]; then
    readlink "/proc/$1/cwd"
  else
    lsof -a -p "$1" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p'
  fi
}

# The sbt JVMs (server or launcher) whose working directory is this checkout.
sbt_pids() {
  local pid
  for pid in $(pgrep -f 'java.*(-Dsbt\.script=|sbt-launch)'); do
    if [ "$(cwd_of "$pid")" = "$root" ]; then echo "$pid"; fi
  done
}

# shellcheck disable=SC2086 # $pids is a list, split on purpose
stop_sbt() {
  local pids
  pids="$(sbt_pids)"
  [ -n "$pids" ] || return 0
  echo "stopping leftover sbt:" $pids
  kill $pids 2>/dev/null
  for _ in $(seq 1 10); do
    [ -n "$(sbt_pids)" ] || return 0
    sleep 1
  done
  pids="$(sbt_pids)"
  [ -z "$pids" ] || kill -9 $pids 2>/dev/null
}

cd "$root" || exit 1
for n in $(seq 1 "$attempts"); do
  if timeout -k 10 "$limit" sbt -batch -no-colors "$tasks"; then
    exit 0
  fi
  stop_sbt
  if [ "$n" -lt "$attempts" ]; then
    wait=$((60 * n)) # 429s seen here asked for ~60 s (Retry-After)
    echo "::warning::dependency resolution failed (attempt $n of $attempts); retrying in ${wait}s"
    sleep "$wait"
  fi
done
echo "::error::dependency resolution failed after $attempts attempts"
exit 1
