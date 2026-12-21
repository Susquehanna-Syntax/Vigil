#!/usr/bin/env bash
# Build the unsigned Vigil Agent PKG (issue #99 phase 3).
#
# pkgbuild + productbuild around the darwin-arm64 --onefile binary. The
# payload is the binary and agent/packaging/pkg/com.susquehannasyntax.vigil-
# agent.plist; agent/packaging/pkg/postinstall writes /etc/vigil/agent.yml
# from the /Library/Application Support/Vigil/install.env an MDM writes
# beforehand.
#
# Needs macOS: pkgbuild and productbuild ship with it. Refuses to run
# outside CI unless --allow-local-build is passed. --dry-run prints the
# commands and runs nothing.
#
# UNSIGNED by product decision: no signing, no notarization, no signing
# identity is read here.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

BIN="$ROOT/agent/dist/vigil-agent-darwin-arm64"
OUT="$ROOT/agent/dist/vigil-agent-darwin-pkg.pkg"
VERSION=""
DRY_RUN=0
ALLOW_LOCAL_BUILD=0

usage() {
    cat << 'EOF'
usage: scripts/build-pkg.sh --version <agent version>
       [--binary <darwin-arm64 binary>] [--out <file.pkg>]
       [--dry-run] [--allow-local-build]

  --version            agent version to stamp into the package, like 2027.1.0
  --binary             the darwin-arm64 --onefile build
                       (default: agent/dist/vigil-agent-darwin-arm64)
  --out                where to write the PKG
                       (default: agent/dist/vigil-agent-darwin-pkg.pkg)
  --dry-run            print the commands, run nothing
  --allow-local-build  build outside CI (the artifact normally comes from CI)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --binary) BIN=${2:?--binary needs a path}; shift 2 ;;
        --version) VERSION=${2:?--version needs a value}; shift 2 ;;
        --out) OUT=${2:?--out needs a path}; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --allow-local-build) ALLOW_LOCAL_BUILD=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument '$1'" >&2; usage >&2; exit 2 ;;
    esac
done

if [ -z "$VERSION" ]; then
    if [ "$DRY_RUN" -ne 1 ]; then
        echo "error: --version is required." >&2
        usage >&2
        exit 2
    fi
    # A dry run builds nothing, so it can print the command shape with no
    # version; a real build insists on one just above.
elif ! printf '%s' "$VERSION" | grep -Eq '^20[0-9]{2}\.[0-9]{1,3}\.[0-9]{1,5}(-[0-9A-Za-z.]+)?$'; then
    echo "error: --version '$VERSION' is not an agent version like 2027.1.0." >&2
    exit 1
fi
if [ "$DRY_RUN" -ne 1 ]; then
    if [ "${CI:-}" != "true" ] && [ "$ALLOW_LOCAL_BUILD" -ne 1 ]; then
        echo "Refusing to build a PKG locally: this artifact comes from CI. Pass --allow-local-build if you really mean it." >&2
        exit 1
    fi
fi
if [ "$DRY_RUN" -ne 1 ] && [ ! -f "$BIN" ]; then
    echo "error: no darwin-arm64 binary at $BIN - build it first." >&2
    exit 1
fi

SCRIPTS="$ROOT/agent/packaging/pkg"
PLIST="$SCRIPTS/com.susquehannasyntax.vigil-agent.plist"
if [ ! -f "$PLIST" ] || [ ! -f "$SCRIPTS/postinstall" ]; then
    echo "error: agent/packaging/pkg/ must hold the launchd plist and the postinstall." >&2
    exit 1
fi

IDENTIFIER="com.susquehannasyntax.vigil-agent"
WORK_DIR="${OUT%.pkg}-build"
PAYLOAD_DIR="$WORK_DIR/payload"
COMPONENT_PKG="$WORK_DIR/vigil-agent-component.pkg"

PKGBUILD_CMD=(pkgbuild --root "$PAYLOAD_DIR" --identifier "$IDENTIFIER"
    --version "$VERSION" --install-location / --scripts "$SCRIPTS"
    --owner root --group wheel "$COMPONENT_PKG")
PRODUCTBUILD_CMD=(productbuild --package "$COMPONENT_PKG" --identifier "$IDENTIFIER"
    --version "$VERSION" "$OUT")

if [ "$DRY_RUN" -eq 1 ]; then
    printf '%s ' "${PKGBUILD_CMD[@]}"
    printf '\n'
    printf '%s ' "${PRODUCTBUILD_CMD[@]}"
    printf '\n'
    exit 0
fi

rm -rf "$WORK_DIR"
mkdir -p "$PAYLOAD_DIR/usr/local/bin" "$PAYLOAD_DIR/Library/LaunchDaemons"
install -m 0755 "$BIN" "$PAYLOAD_DIR/usr/local/bin/vigil-agent"
install -m 0644 "$PLIST" "$PAYLOAD_DIR/Library/LaunchDaemons/com.susquehannasyntax.vigil-agent.plist"

"${PKGBUILD_CMD[@]}"
"${PRODUCTBUILD_CMD[@]}"
rm -rf "$WORK_DIR"
chmod 0644 "$OUT"

echo "PKG unsigned, by product decision (issue #99)."
echo "Built $OUT (agent $VERSION)"
