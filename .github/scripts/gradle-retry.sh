#!/usr/bin/env bash
# Run ./gradlew from the current directory and retry only when a Maven repository
# rate-limits the runner. Any other failure is reported at once.
set -uo pipefail

attempts=4
delay=${GRADLE_RETRY_DELAY:-60}
log=$(mktemp)
trap 'rm -f "$log"' EXIT

for ((attempt = 1; ; attempt++)); do
    ./gradlew "$@" 2>&1 | tee "$log"
    status=${PIPESTATUS[0]}
    if ((status == 0 || attempt == attempts)) ||
        ! grep -q 'status code 429 from server' "$log"; then
        exit "$status"
    fi
    echo "::warning::Maven repository rate limit, retrying in ${delay}s ($attempt/$((attempts - 1)))"
    sleep "$delay"
    delay=$((delay * 2))
done
