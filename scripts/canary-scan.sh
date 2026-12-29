#!/usr/bin/env bash
# Secret-canary scan (architecture test category C7).
#
# Fails closed when no canary is configured, and never echoes canary values:
# a hit prints only "path:line". Scan logs, error output, audit payloads,
# rendered HTML, diagnostics, and CI logs by pointing the arguments at them.
#
# Usage:
#   scripts/canary-scan.sh [--self-test] [PATH...]
#
# Canaries come from KAGIVAULT_CANARY_VALUES (comma or newline separated) or
# from the file named by KAGIVAULT_CANARY_FILE (one value per line).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

collect_canaries() {
    local -n out="$1"
    if [[ -n "${KAGIVAULT_CANARY_VALUES:-}" ]]; then
        while IFS= read -r value || [[ -n "$value" ]]; do
            [[ -n "$value" ]] && out+=("$value")
        done < <(printf '%s\n' "$KAGIVAULT_CANARY_VALUES" | tr ',' '\n')
    fi
    if [[ -n "${KAGIVAULT_CANARY_FILE:-}" ]]; then
        [[ -r "$KAGIVAULT_CANARY_FILE" ]] || {
            echo "canary file is not readable" >&2
            exit 2
        }
        while IFS= read -r value || [[ -n "$value" ]]; do
            [[ -n "$value" ]] && out+=("$value")
        done < "$KAGIVAULT_CANARY_FILE"
    fi
}

scan() {
    local -a canaries=()
    collect_canaries canaries
    if [[ "${#canaries[@]}" -eq 0 ]]; then
        echo "no canaries configured; set KAGIVAULT_CANARY_VALUES or KAGIVAULT_CANARY_FILE" >&2
        exit 2
    fi

    # Never pass a canary as an argument: arguments are visible in
    # /proc/<pid>/cmdline and process listings. Feed a 0600 pattern file.
    local patterns cleanup=0
    if [[ -z "${KAGIVAULT_CANARY_VALUES:-}" && -n "${KAGIVAULT_CANARY_FILE:-}" ]]; then
        patterns="$KAGIVAULT_CANARY_FILE"
    else
        patterns="$(mktemp)"
        chmod 600 "$patterns"
        cleanup=1
        printf '%s\n' "${canaries[@]}" >"$patterns"
    fi

    local -a paths=("$@")
    if [[ "${#paths[@]}" -eq 0 ]]; then
        paths=("$root")
    fi

    # Collect files and match with awk so no child process ever receives a
    # canary in its argument vector, and no matched line content is printed.
    local -a files=()
    local file
    while IFS= read -r -d '' file; do
        [[ "$file" == "$patterns" ]] && continue
        files+=("$file")
    done < <(find "${paths[@]}" -type f ! -path '*/target/*' ! -path '*/.git/*' -print0 2>/dev/null)

    local hits="" status=0
    if [[ "${#files[@]}" -gt 0 ]]; then
        hits="$(awk '
            NR == FNR { patterns[NR] = $0; count = NR; next }
            {
                for (i = 1; i <= count; i++) {
                    if (index($0, patterns[i]) > 0) {
                        print FILENAME ":" FNR
                        next
                    }
                }
            }
        ' "$patterns" "${files[@]}" 2>/dev/null || true)"
    fi
    if [[ "$cleanup" -eq 1 ]]; then
        rm -f "$patterns"
    fi
    if [[ -n "$hits" ]]; then
        status=1
        printf '%s\n' "$hits" | sort -u >&2
    fi
    if [[ "$status" -ne 0 ]]; then
        echo "secret canary found in scanned output" >&2
        return 1
    fi
    echo "no canary found in ${#paths[@]} path(s)"
}

self_test() (
    local dir
    dir="$(mktemp -d)"
    trap 'rm -rf "$dir"' EXIT
    local canary="kgv-canary-$RANDOM$RANDOM"

    printf 'ordinary log line\n' >"$dir/clean.log"
    KAGIVAULT_CANARY_VALUES="$canary" scan "$dir" >/dev/null

    printf 'prefix %s suffix\n' "$canary" >"$dir/leak.log"
    local output status
    set +e
    output="$(KAGIVAULT_CANARY_VALUES="$canary" scan "$dir" 2>&1)"
    status=$?
    set -e
    [[ "$status" -eq 1 ]] || {
        echo "self-test: leak was not detected" >&2
        return 1
    }
    if [[ "$output" == *"$canary"* ]]; then
        echo "self-test: canary value leaked into scan output" >&2
        return 1
    fi
    [[ "$output" == *"leak.log"* ]] || {
        echo "self-test: hit location was not reported" >&2
        return 1
    }

    set +e
    (
        unset KAGIVAULT_CANARY_VALUES KAGIVAULT_CANARY_FILE
        scan "$dir" >/dev/null 2>&1
    )
    status=$?
    set -e
    [[ "$status" -eq 2 ]] || {
        echo "self-test: missing canary did not fail closed" >&2
        return 1
    }
    echo "canary scan self-test passed"
)

main() {
    if [[ "${1:-}" == "--self-test" ]]; then
        shift
        self_test
        return
    fi
    scan "$@"
}

main "$@"
