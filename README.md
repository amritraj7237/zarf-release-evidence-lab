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

Related work: the index-evidence discussion on [zarf-dev/proposals#81](https://github.com/zarf-dev/proposals/pull/81), including a BOMHort pilot by antcybersec.
