# Zarf release-evidence lab

Hands-on notes for the OpenSSF Winter 2027 mentorship "Zarf: Secure software delivery for OpenSSF projects".
Question: when a release reaches a consumer through Zarf, which evidence arrives with it, and can the consumer verify it without a network?

Setup (13–14 Dec 2026): Ubuntu on WSL2, Docker Desktop, kind v0.33.0 (Kubernetes v1.37.0), Zarf v1.1.0.

## 1. Key-based signing: sign, verify, deploy

`dos-games` example, signed with a local cosign key pair ([scripts/01-sign.sh](scripts/01-sign.sh), [scripts/02-verify-and-deploy.sh](scripts/02-verify-and-deploy.sh)).

| Test | Expected | Result | Log |
|---|---|---|---|
| `zarf package verify --key` (right key) | pass | checksum and signature PASSED | [01](evidence/01-verify-correct-key.log) |
| `zarf package verify --key` (unrelated key) | fail | invalid signature | [02](evidence/02-verify-wrong-key.log) |
| `zarf package deploy --verify` (right key) | deploys | pod Running | [03](evidence/03-deploy-correct-key.log), [05](evidence/05-pods.log) |
| `zarf package deploy --verify` (unrelated key) | blocked | refused before anything reached the cluster | [04](evidence/04-deploy-wrong-key.log) |
| Image the pod runs | in-cluster registry | `127.0.0.1:31999/zarf-dev/doom-game:0.0.1-zarf-…` | [07](evidence/07-image-from-zarf-registry.log) |

Generated SBOMs for `doom-game:0.0.1` and `podinfo:6.4.0` have an empty `manifestDigest` and `repoDigests: []`; the package definition lists both images by tag only ([08](evidence/08-sbom-digest-check.log)). ZEP-0050 already sets the goal of recording resolved image identities independently of SBOM generation. The two SBOMs list 0 and 110 packages.

## 2. Keyless verification with no network

Zarf's own init package (`zarf-init-amd64-v1.1.0.tar.zst`) is keyless-signed. Each check below ran in `docker run --network none` (0 non-loopback interfaces), using the trusted root embedded in Zarf ([scripts/03-offline-keyless.sh](scripts/03-offline-keyless.sh)).

| Identity given | Result | Log |
|---|---|---|
| none | fails: "provide --certificate-identity + --certificate-oidc-issuer" | [12](evidence/12-offline-keyless-no-identity.log) |
| documented one, `release.yml` (zarf-dev/zarf#5743) | fails: SAN is `publish-v1beta1-init-package.yml` | [09](evidence/09-offline-keyless-docs-identity.log) |
| actual one, `publish-v1beta1-init-package.yml` + GitHub Actions issuer | **PASSED offline** | [10](evidence/10-offline-keyless-real-identity.log) |
| actual identity, wrong issuer | fails | [11](evidence/11-offline-keyless-wrong-issuer.log) |

Offline keyless verification works. What is missing is the identity: a consumer cannot verify without knowing it, and the documented value is wrong. The identity is part of the trust material a release has to publish.

## 3. Where release evidence lives: release page vs. registry

[survey/release-assets-2026-12-14.tsv](survey/release-assets-2026-12-14.tsv) lists GitHub release assets for 12 OpenSSF and Sigstore projects. [survey/image-evidence-2026-12-14.tsv](survey/image-evidence-2026-12-14.tsv) checks their container images ([scripts/image_evidence.py](scripts/image_evidence.py)): OCI Referrers API, the `sha256-<digest>` referrers fallback tag, legacy `.sig/.att/.sbom` tags, and BuildKit attestation manifests, on the index and on the linux/amd64 manifest.

| Image | Index | linux/amd64 manifest | Referrers API |
|---|---|---|---|
| ghcr.io/mindersec/minder/server:latest | Sigstore bundle, legacy .sbom | same | 404 |
| ghcr.io/sigstore/cosign/cosign:v3.1.6 | Sigstore bundle | same | 404 |
| ghcr.io/sigstore/rekor/rekor-server:v1.6.5 | Sigstore bundle | **none** | 404 |
| docker.io/bomctl/bomctl:v0.4.3 | legacy .sig | same | 200 |
| ghcr.io/guacsec/guac:v1.1.0 | Sigstore bundle, legacy .sbom | Sigstore bundle | 404 |
| ghcr.io/zarf-dev/zarf/agent:v1.1.0 | Sigstore bundle | **none** | 404 |
| ghcr.io/ossf/scorecard:v5.7.0 | Sigstore bundle | **none** | 404 |
| ghcr.io/google/osv-scanner:v2.7.1 | none (2 BuildKit attestation manifests) | none | 404 |
| ghcr.io/ossf/allstar:v4.7 | Sigstore bundle, legacy .sbom | same | 404 |
| ghcr.io/zarf-dev/packages/init:v1.1.0 (Zarf package) | none; the signature is inside the package | – | 404 |

What this shows:
- **8 of 9 images are signed in the registry.** The release page alone undercounts this: Zarf, Scorecard and GUAC look unsigned or partly signed there.
- **On GHCR the Referrers API returns 404 for every image.** Discovery has to use the referrers fallback tag, and there the index entry's `artifactType` can say `vnd.oci.empty.v1+json` while the manifest itself is a Sigstore bundle. Read the manifest, not the index entry.
- **3 of 8 signed images are signed only at the index:** Rekor, Scorecard and Zarf's own agent. A single-platform package keeps the amd64 manifest, so its signature is not on the digest that runs. ZEP-0080's index-evidence artifacts address this case.
- **Legacy `.sbom` tags are still in use** (Minder, GUAC, Allstar). ZEP-0080's legacy conversion covers `.sig` and `.att`.
- Minder's container image is tagged only `latest`, so its release evidence (v0.4.0 on GitHub) cannot be tied to an image version by tag.
- gittuf, slsa-verifier and protobom publish no image under the name tried.

Method: anonymous registry API, 14 Dec 2026. A missing tag counts as "none".

## 4. Index-only signatures, seen from inside the cluster

[scripts/04-index-only-pilot.sh](scripts/04-index-only-pilot.sh) looks at which digest actually runs after Zarf deploys an image that is signed only at the index.

| Image | Signed digest (index) | Digest running in the cluster | Log |
|---|---|---|---|
| Zarf agent v1.1.0 (deployed by `zarf init`) | `sha256:b993003e…` | `sha256:cbc449bb…` (linux/amd64 manifest) | [14](evidence/14-agent-running-digest.log) |
| Scorecard v5.7.0 (packaged and deployed with Zarf; the Job prints `GitVersion: v5.7.0`) | `sha256:70b14bcf…` | `sha256:69be4ad6…` (linux/amd64 manifest) | [16](evidence/16-scorecard-package.log) |

`cosign verify` (v3.1.6, [scripts/05-cosign-checks.sh](scripts/05-cosign-checks.sh)):

| Image | At the index digest | At the running linux/amd64 digest | Log |
|---|---|---|---|
| Scorecard v5.7.0 | **Verified** (identity `^https://github.com/ossf/scorecard/`, GitHub Actions issuer) | `no signatures found` | [17](evidence/17-scorecard-cosign.log) |
| Zarf agent v1.1.0 | fails with a keyless identity (`transparency log certificate does not match`). **Verifies with `--key https://zarf.dev/cosign.pub`.** See section 6 | `no signatures found` | [15](evidence/15-agent-cosign.log), [19](evidence/19-agent-key-signed.log) |

In both cases the pod runs the platform manifest, and the upstream signature is attached only to the index, which the package does not contain. An operator who checks the running digest finds nothing to verify. Proving that the running digest belongs to the signed release takes the index bytes plus the index signature: ZEP-0080's index-evidence artifact.

Related work: the index-evidence discussion on [zarf-dev/proposals#81](https://github.com/zarf-dev/proposals/pull/81), including a BOMHort pilot by antcybersec.

## 5. Closing the gap by hand: Scorecard verified offline with index evidence

ZEP-0080 proposes carrying the signed index as an index-evidence artifact. To check that this is enough, I did the same thing by hand with today's Zarf.
- [scripts/fetch_evidence.py](scripts/fetch_evidence.py) saves the Scorecard index **byte for byte** (810 bytes; its sha256 is the signed digest) and its Sigstore bundle from the referrers fallback tag. The bundle's in-toto statement has the index digest as subject.
- [pilot/scorecard-zarf/zarf.yaml](pilot/scorecard-zarf/zarf.yaml) packages the amd64 image plus a `files` component with the index, the bundle, the Sigstore `trusted_root.json` and [a verifier](pilot/verify-index-evidence.sh).
- [pilot/offline-from-package.sh](pilot/offline-from-package.sh) runs in `docker run --network none`. It opens the Zarf package and runs the four evidence-consumption steps from ZEP-0080: verify the index signature, check the index bytes, follow the index to the amd64 digest, and compare it with the digest running in the cluster.

| Case | Result |
|---|---|
| Evidence from the package, running digest `sha256:69be4ad6…` | **PASS**: the running image is the amd64 member of the signed index `sha256:70b14bcf…` |
| Index bytes changed by one character | FAIL: "provided artifact digests do not match digests in statement" |
| Wrong signer identity | FAIL: SAN is `https://github.com/ossf/scorecard/.github/workflows/publishimage.yml@refs/tags/v5.7.0` |
| A digest that is not the amd64 member (arm64) | FAIL |

Log: [evidence/18-scorecard-offline-index-evidence.log](evidence/18-scorecard-offline-index-evidence.log).

What travelled: 810 bytes of index, a 10 KB bundle and a 7 KB trusted root. The other platform's image (arm64) stayed out of the package.

## 6. One release, two kinds of trust material

The agent "failure" in section 4 was my mistake, and it turned up something useful. The agent bundle has no certificate, only a `publicKey` hint. That hint is the SHA-256 of Zarf's `cosign.pub` (`Yb7JFJqV…`, also served at `https://zarf.dev/cosign.pub`). In `.github/workflows/release.yml` the step "Zarf Agent: Sign the Image" runs `cosign sign --key awskms:///…` on `agent@$ZARF_AGENT_IMAGE_DIGEST`, which is the index digest.

So a Zarf v1.1.0 consumer needs two different pieces of trust material:

| Artifact | Signing | What the consumer needs | Documented where |
|---|---|---|---|
| init package | keyless | identity `publish-v1beta1-init-package.yml` + GitHub Actions issuer | RELEASES.md "Verifying the Init Package", but with the `release.yml` identity (zarf-dev/zarf#5743) |
| agent image | AWS KMS key, **index digest only** | `zarf.dev/cosign.pub` + the index bytes, because the amd64 digest that runs has no signature | not found in RELEASES.md or the docs site |

With the key and the saved index, the running agent verifies offline (`--network none`, [log 19](evidence/19-agent-key-signed.log)): **PASS** for `sha256:cbc449bb…`, the linux/amd64 member of the signed index `sha256:b993003e…`. With the keyless identity instead of the key, it fails.
