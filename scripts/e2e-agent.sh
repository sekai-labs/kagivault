#!/usr/bin/env bash
# Certificate agent E2E: atomic install, reload failure rollback, partial write.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
agent="target/debug/kagivault-agent"
[[ -x "$agent" ]] || { echo "build kagivault-agent first" >&2; exit 2; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

printf 'old-cert' >"$work/old.crt"
printf 'old-key' >"$work/old.key"
printf 'new-cert' >"$work/new.crt"
printf 'new-key' >"$work/new.key"
printf 'unused' >"$work/source.crt"
printf 'unused' >"$work/source.key"

"$agent" install --cert "$work/old.crt" --key "$work/old.key" \
  --cert-out "$work/live.crt" --key-out "$work/live.key" --reload-cmd "true"
[[ "$(cat "$work/live.crt")" == "old-cert" ]]
[[ "$(cat "$work/live.key")" == "old-key" ]]
[[ "$(stat -c '%a' "$work/live.key")" == "600" ]]

# Reload failure must restore the previous certificate and key.
if "$agent" install --cert "$work/new.crt" --key "$work/new.key" \
  --cert-out "$work/live.crt" --key-out "$work/live.key" --reload-cmd "exit 9"; then
  echo "reload failure was not reported" >&2
  exit 1
fi
[[ "$(cat "$work/live.crt")" == "old-cert" ]]
[[ "$(cat "$work/live.key")" == "old-key" ]]

# Partial write failure (key target directory missing) must not leave new cert.
if "$agent" install --cert "$work/new.crt" --key "$work/new.key" \
  --cert-out "$work/live.crt" --key-out "$work/missing/key.pem" --reload-cmd "true"; then
  echo "partial write failure was not reported" >&2
  exit 1
fi
[[ "$(cat "$work/live.crt")" == "old-cert" ]]
[[ ! -e "$work/missing/key.pem" ]]
echo "Agent E2E OK"
