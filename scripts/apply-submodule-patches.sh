#!/bin/sh
# Applies the fork's small patches (patches/*.patch) on top of the upstream
# submodules extern/borealis and extern/moonlight-common-c. The submodules
# point at the upstream repositories at the upstream pins; the changes needed
# by the in-app WireGuard tunnel live in this repository as patch files.
#
# Idempotent: a patch that is already applied is skipped. Run it once after
# `git submodule update --init --recursive` (CMake also runs it for Switch 1).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)

apply_one() {
    dir="$ROOT/$1"; patch_file="$ROOT/patches/$2"
    [ -d "$dir" ] || { echo "missing submodule: $1 (run git submodule update --init --recursive)" >&2; exit 1; }
    if (cd "$dir" && patch -p1 -R -f -s --dry-run < "$patch_file" >/dev/null 2>&1); then
        echo "already applied: $2"
    elif (cd "$dir" && patch -p1 -N -f -s --dry-run < "$patch_file" >/dev/null 2>&1); then
        (cd "$dir" && patch -p1 -N -f -s < "$patch_file")
        echo "applied: $2"
    else
        echo "patch does not apply: $2 on $1 (submodule pin changed?)" >&2
        exit 1
    fi
}

command -v patch >/dev/null 2>&1 || { echo "the 'patch' tool is required" >&2; exit 1; }
apply_one extern/borealis           borealis-0001-switch-bsd-session-pool.patch
apply_one extern/moonlight-common-c moonlight-common-c-0001-vpn-loopback-proxy.patch
