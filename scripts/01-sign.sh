#!/usr/bin/env bash
# Build the dos-games example and sign it with a local cosign key pair.
# Needs: zarf v1.1.0 on PATH, a clone of zarf-dev/zarf in ./zarf (for examples/).
set -e
PKG=zarf-package-dos-games-amd64-1.3.0.tar.zst

[ -f "$PKG" ] || zarf package create zarf/examples/dos-games --confirm
[ -f cosign.key ] || zarf tools gen-key          # prompts for a passphrase

# `zarf package sign` does not prompt for the passphrase, so read it here.
read -r -s -p "Key passphrase: " PW; echo
zarf package sign "$PKG" --signing-key cosign.key --signing-key-pass "$PW" --overwrite
unset PW

# Unrelated public key for the negative tests.
mkdir -p fake
openssl ecparam -name prime256v1 -genkey -noout -out fake/fake.key
openssl ec -in fake/fake.key -pubout -out fake/fake.pub
