#!/bin/sh
# Offline check that the digest running in the cluster belongs to a release whose signature is on the index.
# Follows the evidence-consumption steps in ZEP-0080:
#   1. verify the index signature with the trust policy and packaged trust material
#   2. check the saved index bytes' digest
#   3. follow the index to the platform-manifest digest
#   4. check that this is the digest being run
# Usage: verify-index-evidence.sh EVIDENCE_DIR IDENTITY_REGEXP RUNNING_DIGEST [PLATFORM]
# For key-signed images set KEY=/path/to/cosign.pub (IDENTITY_REGEXP is then ignored).
set -u
EV=$1; ID=$2; RUNNING=$3; PLATFORM=${4:-linux/amd64}
ISSUER=https://token.actions.githubusercontent.com
fail() { echo "FAIL: $*"; exit 1; }

echo "== 1. index signature (Sigstore bundle, trusted root from the package, no network)"
cosign verify-blob-attestation \
  --bundle "$EV/bundle-1.json" --new-bundle-format \
  --type https://sigstore.dev/cosign/sign/v1 \
  --trusted-root "$EV/trusted_root.json" \
  $( [ -n "${KEY:-}" ] && echo "--key $KEY" || echo "--certificate-identity-regexp $ID --certificate-oidc-issuer $ISSUER" ) \
  "$EV/index.json" 2>&1 || fail "index signature did not verify"

echo "== 2. saved index bytes"
IDX="sha256:$(sha256sum "$EV/index.json" | cut -d' ' -f1)"
echo "index digest: $IDX"

echo "== 3. platform $PLATFORM in the signed index"
PLAT=$(python3 -c '
import json,sys
os_,arch=sys.argv[2].split("/")[:2]
for m in json.load(open(sys.argv[1]))["manifests"]:
    p=m.get("platform",{})
    if p.get("os")==os_ and p.get("architecture")==arch: print(m["digest"])
' "$EV/index.json" "$PLATFORM")
[ -n "$PLAT" ] || fail "no $PLATFORM entry in the signed index"
echo "platform digest: $PLAT"

echo "== 4. running digest"
echo "running digest:  $RUNNING"
[ "$PLAT" = "$RUNNING" ] || fail "running digest is not the $PLATFORM member of the signed index"
echo "PASS: the running image is the $PLATFORM member of the signed index $IDX"
