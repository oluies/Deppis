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
# Usage: scripts/sbt-resolve-with-retry.sh 'protocolCore/update; crypto/update'
set -uo pipefail
tasks="${1:?usage: $0 '<project>/update; ...'}"
attempts="${SBT_RESOLVE_ATTEMPTS:-4}"
for n in $(seq 1 "$attempts"); do
  if sbt -batch -no-colors "$tasks"; then
    exit 0
  fi
  if [ "$n" -lt "$attempts" ]; then
    wait=$((60 * n)) # 429s seen here asked for ~60 s (Retry-After)
    echo "::warning::dependency resolution failed (attempt $n of $attempts); retrying in ${wait}s"
    sleep "$wait"
  fi
done
echo "::error::dependency resolution failed after $attempts attempts"
exit 1
