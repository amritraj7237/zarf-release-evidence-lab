#!/usr/bin/env bash
# Index-only signatures, seen as a Zarf user:
#  A. Zarf's own agent: which digest runs in the cluster after `zarf init`?
#  B. Scorecard: package it for amd64 with Zarf and see which digest ships and runs.
# Then check where the upstream signature is: on the index or on the digest that runs.
# Needs: a kind cluster with `zarf init` done, zarf, kubectl, cosign, network for the cosign checks.
EV="${EV:-./evidence}"; mkdir -p "$EV"
ISSUER=https://token.actions.githubusercontent.com
log() { local n=$1; shift; { echo "\$ $*"; "$@" 2>&1; echo "exit code: $?"; } | tee -a "$EV/$n.log"; }

# --- A. Zarf agent -------------------------------------------------------------
: > "$EV/14-agent-running-digest.log"
log 14-agent-running-digest kubectl get pods -n zarf -l app=agent-hook -o jsonpath='{range .items[*]}{.status.containerStatuses[0].imageID}{"\n"}{end}'
log 14-agent-running-digest python3 "$(dirname "$0")/digests.py" ghcr.io/zarf-dev/zarf/agent:v1.1.0
IDX=$(python3 "$(dirname "$0")/digests.py" ghcr.io/zarf-dev/zarf/agent:v1.1.0 index)
AMD=$(python3 "$(dirname "$0")/digests.py" ghcr.io/zarf-dev/zarf/agent:v1.1.0 linux/amd64)
: > "$EV/15-agent-cosign.log"
log 15-agent-cosign cosign verify "ghcr.io/zarf-dev/zarf/agent@$IDX" --certificate-identity-regexp '^https://github.com/zarf-dev/zarf/' --certificate-oidc-issuer "$ISSUER" -o text
log 15-agent-cosign cosign verify "ghcr.io/zarf-dev/zarf/agent@$AMD" --certificate-identity-regexp '^https://github.com/zarf-dev/zarf/' --certificate-oidc-issuer "$ISSUER" -o text

# --- B. Scorecard --------------------------------------------------------------
mkdir -p scorecard-pilot && cat > scorecard-pilot/zarf.yaml <<'EOF'
kind: ZarfPackageConfig
metadata:
  name: scorecard-pilot
  version: 0.0.1
components:
  - name: scorecard
    required: true
    images:
      - ghcr.io/ossf/scorecard:v5.7.0
    manifests:
      - name: scorecard-version
        namespace: scorecard
        files:
          - job.yaml
EOF
cat > scorecard-pilot/job.yaml <<'EOF'
apiVersion: batch/v1
kind: Job
metadata:
  name: scorecard-version
  namespace: scorecard
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: scorecard
          image: ghcr.io/ossf/scorecard:v5.7.0
          args: ["version"]
EOF
: > "$EV/16-scorecard-package.log"
log 16-scorecard-package zarf package create scorecard-pilot --confirm --no-color
PKG=zarf-package-scorecard-pilot-amd64-0.0.1.tar.zst
log 16-scorecard-package zarf package inspect images "$PKG" --no-color
log 16-scorecard-package zarf package deploy "$PKG" --confirm --no-color
kubectl wait -n scorecard --for=condition=complete job/scorecard-version --timeout=120s >/dev/null 2>&1
log 16-scorecard-package kubectl get pods -n scorecard -o jsonpath='{range .items[*]}{.status.containerStatuses[0].image}{"  "}{.status.containerStatuses[0].imageID}{"\n"}{end}'
log 16-scorecard-package kubectl logs -n scorecard job/scorecard-version
SIDX=$(python3 "$(dirname "$0")/digests.py" ghcr.io/ossf/scorecard:v5.7.0 index)
SAMD=$(python3 "$(dirname "$0")/digests.py" ghcr.io/ossf/scorecard:v5.7.0 linux/amd64)
log 16-scorecard-package echo "index=$SIDX linux/amd64=$SAMD"
: > "$EV/17-scorecard-cosign.log"
log 17-scorecard-cosign cosign verify "ghcr.io/ossf/scorecard@$SIDX" --certificate-identity-regexp '^https://github.com/ossf/scorecard/' --certificate-oidc-issuer "$ISSUER" -o text
log 17-scorecard-cosign cosign verify "ghcr.io/ossf/scorecard@$SAMD" --certificate-identity-regexp '^https://github.com/ossf/scorecard/' --certificate-oidc-issuer "$ISSUER" -o text
