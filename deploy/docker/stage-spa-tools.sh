#!/bin/sh
# Stage the SPA start-up tools for the DHI nginx Alpine runtime (docs/abip-compliance.md): envsubst
# and jq, each with the shared libraries it links that the runtime does not already ship, at their
# real paths under $1. /bin/sh is not staged: the runtime ships busybox, whose ash is the shell the
# start-up scripts run under. Runs in the nginx -dev build stage of the three SPA Dockerfiles, after
# `apk add jq gettext-envsubst`; the final stage copies $1 over / in a single COPY. Adding a binary
# here widens what every SPA image carries, so change the container-images spec with it.
set -eu
dest=$1

# musl and its loader are in the runtime already (nginx links them); copying ours over them could
# only introduce a mismatch.
provided() {
  case "$1" in
    */ld-musl-*.so.1 | */libc.musl-*.so.1) return 0 ;;
  esac
  return 1
}

stage() {
  src=$1 target=$2
  mkdir -p "$dest$(dirname "$target")"
  cp -L "$src" "$dest$target"
  ldd "$src" | while read -r first _ second _; do
    lib=$second
    case "$first" in /*) lib=$first ;; esac # the loader line has no "=>"
    case "$lib" in /*) ;; *) continue ;; esac
    provided "$lib" && continue
    dir=$(readlink -f "$(dirname "$lib")")
    mkdir -p "$dest$dir"
    cp -L "$lib" "$dest$dir/$(basename "$lib")"
  done
}

stage /usr/bin/envsubst /usr/bin/envsubst
stage /usr/bin/jq /usr/bin/jq

# the entrypoint renders config.json/config.js into the html root as the nginx user (65532)
mkdir -p "$dest/usr/share/nginx/html"
chown -R 65532:65532 "$dest/usr/share/nginx/html"

echo "staged:"; find "$dest" -type f | sort
