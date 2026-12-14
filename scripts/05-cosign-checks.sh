#!/usr/bin/env bash
# cosign checks for the index-only pilot: verify the signature at the index digest and at the
# linux/amd64 digest that actually runs. Needs cosign and network.
EV="${EV:-./evidence}"; mkdir -p "$EV"
D="$(dirname "$0")/digests.py"
H() { python3 "$D" "$@"; }
ISSUER=https://token.actions.githubusercontent.com
log() { local n=$1; shift; { echo "\$ $*"; "$@" 2>&1 | cut -c1-400; echo "exit code: ${PIPESTATUS[0]}"; } | tee -a "$EV/$n.log"; }

IDX=$(H ghcr.io/zarf-dev/zarf/agent:v1.1.0 index); AMD=$(H ghcr.io/zarf-dev/zarf/agent:v1.1.0 linux/amd64)
: > "$EV/15-agent-cosign.log"
log 15-agent-cosign cosign verify "ghcr.io/zarf-dev/zarf/agent@$IDX" --certificate-identity-regexp '^https://github.com/zarf-dev/zarf/' --certificate-oidc-issuer "$ISSUER" -o text
log 15-agent-cosign cosign verify "ghcr.io/zarf-dev/zarf/agent@$AMD" --certificate-identity-regexp '^https://github.com/zarf-dev/zarf/' --certificate-oidc-issuer "$ISSUER" -o text

SIDX=$(H ghcr.io/ossf/scorecard:v5.7.0 index); SAMD=$(H ghcr.io/ossf/scorecard:v5.7.0 linux/amd64)
: > "$EV/17-scorecard-cosign.log"
log 17-scorecard-cosign cosign verify "ghcr.io/ossf/scorecard@$SIDX" --certificate-identity-regexp '^https://github.com/ossf/scorecard/' --certificate-oidc-issuer "$ISSUER" -o text
log 17-scorecard-cosign cosign verify "ghcr.io/ossf/scorecard@$SAMD" --certificate-identity-regexp '^https://github.com/ossf/scorecard/' --certificate-oidc-issuer "$ISSUER" -o text
