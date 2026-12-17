#!/usr/bin/env bash
# Run a Go test file as part of an upstream package (go test -overlay:
# nothing is written to the clone).
#
# go test executes the target's code and its dependencies (init, TestMain,
# cgo). With bwrap available it runs in a nested sandbox: no network, empty
# environment (no API key), $HOME hidden, filesystem read-only except the Go
# build cache. Modules are fetched first, with network, by `go list` (no
# target code runs at that stage). GALINETTE_GO_SANDBOX=auto (default: sandbox
# if bwrap is installed, else run unconfined with a warning), require (refuse
# without a sandbox) or off.
#
# Usage:
#   harness/scripts/run-go-test.sh <upstream-package-dir> <test-file> <test-name>
#
# Example:
#   harness/scripts/run-go-test.sh \
#     ~/src/kubernetes/staging/src/k8s.io/apiserver/pkg/util/webhook \
#     /path/to/public-reports/apiserver-webhook-url-ssrf/repro/validate_webhook_url_test.go \
#     TestValidateWebhookURLRejectsLoopbackAndLinkLocal

set -euo pipefail

if [[ "$#" -ne 3 ]]; then
    echo "Usage: $0 <upstream-package> <test-file> <test-name>"
    exit 1
fi

PKG="$1"
TEST_FILE="$2"
TEST_NAME="$3"

if [[ ! -d "$PKG" ]]; then
    echo "[ERROR] Package not found: $PKG"
    exit 1
fi

if [[ ! -f "$TEST_FILE" ]]; then
    echo "[ERROR] Test file not found: $TEST_FILE"
    exit 1
fi

if [[ "$(cd "$(dirname "$TEST_FILE")" && pwd)/$(basename "$TEST_FILE")" == "$(cd "$PKG" && pwd)/$(basename "$TEST_FILE")" ]]; then
    echo "[ERROR] Test file is already inside the package dir ($PKG)."
    echo "        Pass the canonical copy (e.g. private-reports/.../repro/) instead,"
    echo "        or run 'go test' directly in the package."
    exit 1
fi

# go test -overlay injects the test file into the package without writing
# to the clone: the clone can stay read-only (worker sandbox), and an
# interrupted run leaves nothing behind in the upstream tree.
PKG_ABS="$(cd "$PKG" && pwd)"
TEST_ABS="$(cd "$(dirname "$TEST_FILE")" && pwd)/$(basename "$TEST_FILE")"
OVERLAY="$(mktemp "${TMPDIR:-/tmp}/run-go-test-overlay.XXXXXX")"
trap 'rm -f "$OVERLAY"' EXIT
python3 -c 'import json, sys; print(json.dumps({"Replace": {sys.argv[1]: sys.argv[2]}}))' \
    "$PKG_ABS/$(basename "$TEST_FILE")" "$TEST_ABS" > "$OVERLAY"

cd "$PKG_ABS"
MODE="${GALINETTE_GO_SANDBOX:-auto}"
BWRAP="$(command -v bwrap || true)"
case "$MODE" in
    off) ;;
    auto|require)
        if [[ -z "$BWRAP" ]]; then
            if [[ "$MODE" == require ]]; then
                echo "[ERROR] GALINETTE_GO_SANDBOX=require but bwrap is not installed"
                exit 1
            fi
            echo "[WARN] bwrap not installed: the target's test code runs UNCONFINED (network, environment)" >&2
            MODE=off
        fi ;;
    *) echo "[ERROR] GALINETTE_GO_SANDBOX must be auto, require or off (got: $MODE)"; exit 1 ;;
esac

if [[ "$MODE" == off ]]; then
    # -vet=off: go vet ignores -overlay on older toolchains (file not found)
    exec go test -overlay "$OVERLAY" -vet=off -run "$TEST_NAME" -v
fi

# 1. with network: resolve and download what the test build needs
go list -test -deps -overlay "$OVERLAY" . >/dev/null

# 2. without network: build and run
GOROOT_DIR="$(go env GOROOT)"
GOCACHE_DIR="$(go env GOCACHE)"
GOMODCACHE_DIR="$(go env GOMODCACHE)"
SRC_ROOT="$(git -C "$PKG_ABS" rev-parse --show-toplevel 2>/dev/null || dirname "$(go env GOMOD)")"
mkdir -p "$GOCACHE_DIR"
OVERLAY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/run-go-test.XXXXXX")"
trap 'rm -f "$OVERLAY"; rm -rf "$OVERLAY_DIR"' EXIT
cp "$OVERLAY" "$OVERLAY_DIR/overlay.json"
args=(--die-with-parent --new-session --unshare-all
      --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp)
[[ -d "$HOME" ]] && args+=(--tmpfs "$HOME")
[[ -d /run/user/$(id -u) ]] && args+=(--tmpfs "/run/user/$(id -u)")
for d in "$GOROOT_DIR" "$GOMODCACHE_DIR" "$SRC_ROOT" "$(dirname "$TEST_ABS")" "$OVERLAY_DIR"; do
    [[ -e "$d" ]] && args+=(--ro-bind "$d" "$d")
done
args+=(--bind "$GOCACHE_DIR" "$GOCACHE_DIR" --chdir "$PKG_ABS"
       --clearenv --setenv PATH "$GOROOT_DIR/bin:/usr/local/bin:/usr/bin:/bin"
       --setenv HOME "$HOME" --setenv TMPDIR /tmp --setenv LANG C.UTF-8
       --setenv GOROOT "$GOROOT_DIR" --setenv GOCACHE "$GOCACHE_DIR"
       --setenv GOMODCACHE "$GOMODCACHE_DIR" --setenv GOFLAGS "$(go env GOFLAGS)"
       --setenv GOWORK "$(go env GOWORK)" --setenv CGO_ENABLED "$(go env CGO_ENABLED)"
       --setenv GOPROXY off --setenv GOTOOLCHAIN local)
if ! "$BWRAP" "${args[@]}" -- true 2>"$OVERLAY_DIR/bwrap.err"; then
    if [[ "$MODE" == auto && "${GALINETTE_SANDBOXED:-}" == "1" ]]; then
        # Nested user namespaces are not always available inside the lane
        # sandbox (Ubuntu/AppArmor): the outer lane sandbox still isolates
        # the host, so run there with a cleared environment and empty HOME.
        # Network isolation is lost; use GALINETTE_GO_SANDBOX=require on a
        # host that allows nested bwrap if that matters.
        SAFE_HOME="$OVERLAY_DIR/home"
        mkdir -p "$SAFE_HOME"
        echo "[WARN] nested bwrap unavailable inside the lane sandbox ($(head -c 120 "$OVERLAY_DIR/bwrap.err")); running inside outer sandbox with empty env/HOME (network shared)" >&2
        env -i PATH="$GOROOT_DIR/bin:/usr/local/bin:/usr/bin:/bin" HOME="$SAFE_HOME" TMPDIR=/tmp LANG=C.UTF-8 \
            GOROOT="$GOROOT_DIR" GOCACHE="$GOCACHE_DIR" GOMODCACHE="$GOMODCACHE_DIR" \
            GOFLAGS="$(go env GOFLAGS)" GOWORK="$(go env GOWORK)" CGO_ENABLED="$(go env CGO_ENABLED)" \
            GOPROXY=off GOTOOLCHAIN=local \
            go test -overlay "$OVERLAY_DIR/overlay.json" -vet=off -run "$TEST_NAME" -v
        exit $?
    fi
    echo "[ERROR] cannot build the test sandbox: $(head -c 300 "$OVERLAY_DIR/bwrap.err")"
    echo "        (nested bwrap needs unprivileged user namespaces; GALINETTE_GO_SANDBOX=off runs unconfined)"
    exit 1
fi
# -vet=off: go vet ignores -overlay on older toolchains (file not found)
"$BWRAP" "${args[@]}" -- go test -overlay "$OVERLAY_DIR/overlay.json" -vet=off -run "$TEST_NAME" -v
