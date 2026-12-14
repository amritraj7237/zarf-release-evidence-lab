#!/usr/bin/env bash
# Verify and deploy the signed package with the right key and with an unrelated key.
# Needs: a kind cluster with `zarf init` done, and the outputs of 01-sign.sh.
PKG=zarf-package-dos-games-amd64-1.3.0.tar.zst
EV="${EV:-./evidence}"; mkdir -p "$EV"
run() { local n=$1; shift; { echo "\$ $*"; "$@" --no-color 2>&1; echo "exit code: $?"; } | tee "$EV/$n.log"; }

run 01-verify-correct-key  zarf package verify "$PKG" --key cosign.pub
run 02-verify-wrong-key    zarf package verify "$PKG" --key fake/fake.pub
run 03-deploy-correct-key  zarf package deploy "$PKG" --key cosign.pub --verify --confirm
run 04-deploy-wrong-key    zarf package deploy "$PKG" --key fake/fake.pub --verify --confirm
{ echo '$ kubectl get pods,svc -n dos-games'; kubectl get pods,svc -n dos-games; } | tee "$EV/05-pods.log"
{ echo '$ zarf package list'; zarf package list --no-color 2>&1; } | tee "$EV/06-package-list.log"
{ echo '$ kubectl get pods -n dos-games -o jsonpath={..image}'; kubectl get pods -n dos-games -o jsonpath='{..image}'; echo; } | tee "$EV/07-image-from-zarf-registry.log"
