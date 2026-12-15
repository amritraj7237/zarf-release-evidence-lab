#!/bin/sh
# Runs inside `docker run --network none`: open the Zarf package, take the evidence it carries,
# and verify the running Scorecard digest. Then three negative checks.
# Needs /p/tools/{zarf,cosign} and the package in /p/scorecard-zarf.
set -u
cp /p/tools/cosign /p/tools/zarf /usr/local/bin/
echo "non-loopback interfaces: $(ip -o link | grep -vc ' lo:')"
RUNNING=sha256:69be4ad686d1657180888c516cb2561327b6a63a1ddc58937920e058a2451d37
ARM=sha256:3932657742a6d207ee07376c77b45d90b5af9435c730ab904ff4f3832c27c3dd
ID='^https://github.com/ossf/scorecard/'
W=/tmp/pkg; mkdir -p $W && cd $W
zarf tools archiver decompress /p/scorecard-zarf/zarf-package-scorecard-with-index-evidence-amd64-0.0.1.tar.zst . --no-color >/dev/null 2>&1
mkdir -p ev && tar -xf components/release-evidence.tar -C ev
EV=$(dirname "$(find ev -name index.json | head -1)")
echo "evidence found in the package:"; find ev -type f | sed 's/^/  /'
V=$(find ev -name verify-index-evidence.sh | head -1)
# Each file component keeps its own folder (files/0, files/1, ...); gather them in one place.
mkdir -p e && cp $(find ev -type f -name '*.json') e/

echo; echo "######## A. evidence from the package, running digest"
sh "$V" e "$ID" "$RUNNING"; echo "exit code: $?"

echo; echo "######## B. negative: index bytes changed by one character"
mkdir -p t && cp e/* t/ && sed -i 's/linux/LINUX/' t/index.json
sh "$V" t "$ID" "$RUNNING" 2>&1; echo "exit code: $?"

echo; echo "######## C. negative: wrong signer identity"
sh "$V" e '^https://github.com/zarf-dev/' "$RUNNING" 2>&1; echo "exit code: $?"

echo; echo "######## D. negative: a digest that is not the amd64 member (the arm64 one)"
sh "$V" e "$ID" "$ARM" 2>&1; echo "exit code: $?"
