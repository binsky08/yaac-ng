#!/usr/bin/env bash
#
# Start / stop Pebble (Let's Encrypt's ACME test server) and pebble-challtestsrv for the integration tests.
#
#   tests/pebble.sh start   start both servers and wait until they are ready
#   tests/pebble.sh stop    stop them again
#   tests/pebble.sh logs    print the server logs
#
# Docker is used when available (like hopefully in CI), otherwise the official release binaries are downloaded to .pebble/.
# Set PEBBLE_USE_DOCKER=0 to force the binaries.
#
# Afterwards run: composer test:integration
#
set -euo pipefail

PEBBLE_VERSION="${PEBBLE_VERSION:-2.10.3}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$ROOT/.pebble"
DIRECTORY_URL="https://localhost:14000/dir"
CHALLTESTSRV_URL="http://localhost:8055"

# - validate immediately instead of sleeping up to 15 seconds
# - no reuse of valid authorizations, which would make the tests non-deterministic
# Pebble's default of rejecting 5% of all nonces with badNonce is kept, the client retries them.
export PEBBLE_VA_NOSLEEP=1 PEBBLE_AUTHZREUSE=0

# Pebble resolves all domains via challtestsrv, which answers with 127.0.0.1, where it also serves the HTTP-01 responses
PEBBLE_ARGS=(-strict -dnsserver 127.0.0.1:8053)
CHALLTESTSRV_ARGS=(-defaultIPv6 "" -defaultIPv4 127.0.0.1 -tlsalpn01 "" -doh "")

use_docker() {
    [[ "${PEBBLE_USE_DOCKER:-1}" != "0" ]] && command -v docker >/dev/null 2>&1
}

start_docker() {
    docker run -d --rm --name yaac-challtestsrv --network host \
        "ghcr.io/letsencrypt/pebble-challtestsrv:$PEBBLE_VERSION" "${CHALLTESTSRV_ARGS[@]}" >/dev/null
    docker run -d --rm --name yaac-pebble --network host \
        -e PEBBLE_VA_NOSLEEP -e PEBBLE_AUTHZREUSE \
        "ghcr.io/letsencrypt/pebble:$PEBBLE_VERSION" -config /test/config/pebble-config.json "${PEBBLE_ARGS[@]}" >/dev/null
}

download_binaries() {
    local os arch
    os="$(uname -s)"
    os="${os,,}"
    case "$(uname -m)" in
        x86_64 | amd64) arch=amd64 ;;
        aarch64 | arm64) arch=arm64 ;;
        *) echo "Unsupported architecture $(uname -m)" >&2; exit 1 ;;
    esac

    local target="$WORKDIR/$PEBBLE_VERSION"
    if [[ ! -d "$target" ]]; then
        echo "Downloading Pebble $PEBBLE_VERSION ($os/$arch) to $target"
        mkdir -p "$target.tmp"
        for app in pebble pebble-challtestsrv; do
            curl -fsSL "https://github.com/letsencrypt/pebble/releases/download/v$PEBBLE_VERSION/$app-$os-$arch.tar.gz" \
                | tar -xz -C "$target.tmp"
            mv "$target.tmp/$app-$os-$arch/$os/$arch/$app" "$target.tmp/$app"
            rm -rf "$target.tmp/$app-$os-$arch"
            chmod +x "$target.tmp/$app"
        done
        # configuration and TLS certificate of the ACME API are only part of the sources
        curl -fsSL "https://github.com/letsencrypt/pebble/archive/refs/tags/v$PEBBLE_VERSION.tar.gz" \
            | tar -xz -C "$target.tmp" "pebble-$PEBBLE_VERSION/test"
        mv "$target.tmp/pebble-$PEBBLE_VERSION/test" "$target.tmp/test"
        rm -rf "$target.tmp/pebble-$PEBBLE_VERSION"
        mv "$target.tmp" "$target"
    fi
    BIN_DIR="$target"
}

start_binaries() {
    download_binaries
    (
        cd "$BIN_DIR" # the configuration references its certificates relative to this directory
        nohup ./pebble-challtestsrv "${CHALLTESTSRV_ARGS[@]}" >"$WORKDIR/challtestsrv.log" 2>&1 &
        echo $! >"$WORKDIR/challtestsrv.pid"
        nohup ./pebble -config test/config/pebble-config.json "${PEBBLE_ARGS[@]}" >"$WORKDIR/pebble.log" 2>&1 &
        echo $! >"$WORKDIR/pebble.pid"
    )
}

wait_until_ready() {
    for _ in $(seq 1 60); do
        if curl -fsk -o /dev/null "$DIRECTORY_URL" && curl -s -o /dev/null "$CHALLTESTSRV_URL"; then
            echo "Pebble is ready at $DIRECTORY_URL"
            return 0
        fi
        sleep 0.5
    done
    echo "Pebble did not become ready" >&2
    show_logs >&2
    return 1
}

show_logs() {
    if use_docker; then
        for name in yaac-pebble yaac-challtestsrv; do
            echo "=== $name"
            docker logs "$name" 2>&1 || true
        done
    else
        for name in pebble challtestsrv; do
            echo "=== $name"
            cat "$WORKDIR/$name.log" 2>/dev/null || true
        done
    fi
}

stop() {
    if command -v docker >/dev/null 2>&1; then
        docker rm -f yaac-pebble yaac-challtestsrv >/dev/null 2>&1 || true
    fi
    for name in pebble challtestsrv; do
        if [[ -f "$WORKDIR/$name.pid" ]]; then
            kill "$(cat "$WORKDIR/$name.pid")" 2>/dev/null || true
            rm -f "$WORKDIR/$name.pid"
        fi
    done
}

case "${1:-}" in
    start)
        stop
        # otherwise the new servers fail to bind and the tests silently run against the old ones, with other settings
        if curl -fsk -o /dev/null "$DIRECTORY_URL" || curl -s -o /dev/null "$CHALLTESTSRV_URL"; then
            echo "Another server already answers at $DIRECTORY_URL or $CHALLTESTSRV_URL, stop it first" >&2
            exit 1
        fi
        mkdir -p "$WORKDIR"
        if use_docker; then start_docker; else start_binaries; fi
        wait_until_ready
        ;;
    stop) stop ;;
    logs) show_logs ;;
    *)
        echo "Usage: $0 start|stop|logs" >&2
        exit 1
        ;;
esac
