#!/usr/bin/env bash
# Verify Zarf's keyless-signed init package with no network at all (docker --network none).
# Needs: zarf v1.1.0 at $ZARF (default: `command -v zarf`) and zarf-init-amd64-v1.1.0.tar.zst
# in the current directory (`zarf tools download-init`).
PKG=zarf-init-amd64-v1.1.0.tar.zst
ZARF="${ZARF:-$(command -v zarf)}"
EV="${EV:-./evidence}"; mkdir -p "$EV"
ISSUER=https://token.actions.githubusercontent.com
DOCS_ID='https://github.com/zarf-dev/zarf/.github/workflows/release.yml@refs/tags/'
REAL_ID='https://github.com/zarf-dev/zarf/.github/workflows/publish-v1beta1-init-package.yml@refs/tags/'

off() {
  local n=$1; shift
  { echo "# network: none (docker --network none)"; echo "\$ zarf $*"
    docker run --rm --network none -e HOME=/tmp -v "$ZARF:/usr/local/bin/zarf:ro" -v "$PWD:/lab" -w /lab alpine:3.21 \
      sh -c 'ip -o link | grep -v " lo:" | wc -l | sed "s/^/non-loopback interfaces: /"; zarf "$@" --no-color 2>&1; echo "exit code: $?"' _ "$@"
  } | tee "$EV/$n.log"
}

off 09-offline-keyless-docs-identity package verify "$PKG" --certificate-identity-regexp "$DOCS_ID" --certificate-oidc-issuer "$ISSUER"
off 10-offline-keyless-real-identity package verify "$PKG" --certificate-identity-regexp "$REAL_ID" --certificate-oidc-issuer "$ISSUER"
off 11-offline-keyless-wrong-issuer  package verify "$PKG" --certificate-identity-regexp "$REAL_ID" --certificate-oidc-issuer https://accounts.google.com
off 12-offline-keyless-no-identity   package verify "$PKG"
