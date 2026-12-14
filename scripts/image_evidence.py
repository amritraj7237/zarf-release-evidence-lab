"""Check what release evidence lives next to container images in the registry.

For each image: resolve the tag, then look for
  - OCI referrers (Referrers API, then the sha256-<digest> fallback tag)
  - legacy Cosign tags: sha256-<digest>.sig / .att / .sbom
  - BuildKit attestation manifests inside the index
on the index digest and on the linux/amd64 manifest digest.
Usage: python image_evidence.py out.tsv
"""
import json, re, sys, urllib.request, urllib.error

IMAGES = [  # project, image reference (release tag)
    ("mindersec/minder", "ghcr.io/mindersec/minder/server:latest"),
    ("sigstore/cosign", "ghcr.io/sigstore/cosign/cosign:v3.1.6"),
    ("sigstore/rekor", "ghcr.io/sigstore/rekor/rekor-server:v1.6.5"),
    ("bomctl/bomctl", "registry-1.docker.io/bomctl/bomctl:v0.4.3"),
    ("gittuf/gittuf", "ghcr.io/gittuf/gittuf:v0.18.0"),
    ("guacsec/guac", "ghcr.io/guacsec/guac:v1.1.0"),
    ("zarf-dev/zarf (agent)", "ghcr.io/zarf-dev/zarf/agent:v1.1.0"),
    ("zarf-dev/zarf (init pkg)", "ghcr.io/zarf-dev/packages/init:v1.1.0"),
    ("ossf/scorecard", "ghcr.io/ossf/scorecard:v5.7.0"),
    ("google/osv-scanner", "ghcr.io/google/osv-scanner:v2.7.1"),
    ("slsa-framework/slsa-verifier", "ghcr.io/slsa-framework/slsa-verifier:v2.7.1"),
    ("protobom/protobom", "ghcr.io/protobom/protobom:v0.7.0"),
    ("ossf/allstar", "ghcr.io/ossf/allstar:v4.7"),
]
ACCEPT = ",".join([
    "application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json"])
tokens = {}


def req(url, method="GET", accept=ACCEPT, host=None, repo=None, _try=0):
    try:
        return _req(url, method, accept, host, repo)
    except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
        if isinstance(e, urllib.error.HTTPError) or _try >= 3: raise
        import time; time.sleep(2); return req(url, method, accept, host, repo, _try + 1)


def _req(url, method="GET", accept=ACCEPT, host=None, repo=None):
    h = {"Accept": accept, "User-Agent": "release-evidence-survey"}
    if (host, repo) in tokens:
        h["Authorization"] = "Bearer " + tokens[(host, repo)]
    try:
        r = urllib.request.urlopen(urllib.request.Request(url, headers=h, method=method), timeout=30)
        return r.status, r.headers, r.read() if method == "GET" else b""
    except urllib.error.HTTPError as e:
        if e.code == 401 and (host, repo) not in tokens:
            m = dict(re.findall(r'(\w+)="([^"]*)"', e.headers.get("WWW-Authenticate", "")))
            try:
                t = urllib.request.urlopen(f'{m["realm"]}?service={m.get("service","")}&scope=repository:{repo}:pull', timeout=30)
            except urllib.error.HTTPError as te:
                return te.code, te.headers, b""
            d = json.load(t); tokens[(host, repo)] = d.get("token") or d.get("access_token")
            return req(url, method, accept, host, repo)
        return e.code, e.headers, b""


def tag_exists(host, repo, tag):
    s, _, _ = req(f"https://{host}/v2/{repo}/manifests/{tag}", "HEAD", host=host, repo=repo)
    return s == 200


def evidence_for(host, repo, digest):
    found = []
    s, _, body = req(f"https://{host}/v2/{repo}/referrers/{digest}", accept="application/vnd.oci.image.index.v1+json", host=host, repo=repo)
    api = s
    if s == 200:
        found += [m.get("artifactType", "?") for m in json.loads(body).get("manifests", [])]
    hexd = digest.split(":")[1]
    s2, _, body2 = req(f"https://{host}/v2/{repo}/manifests/sha256-{hexd}", host=host, repo=repo)
    if s2 == 200:
        try:
            for m in json.loads(body2).get("manifests", []):
                t = m.get("artifactType") or "?"
                s3, _, b3 = req(f"https://{host}/v2/{repo}/manifests/{m['digest']}", host=host, repo=repo)
                if s3 == 200:
                    md = json.loads(b3)
                    t = md.get("artifactType") or md.get("config", {}).get("mediaType") or t
                    if t.endswith("empty.v1+json") and md.get("layers"):
                        t = md["layers"][0].get("mediaType", t)
                found.append("fallback:" + t.replace("application/", ""))
        except Exception:
            found.append("fallback:tag")
    for suf in ("sig", "att", "sbom"):
        if tag_exists(host, repo, f"sha256-{hexd}.{suf}"):
            found.append("legacy ." + suf)
    return api, sorted(set(found))


rows = [["project", "image", "found", "index digest evidence", "linux/amd64 digest evidence", "BuildKit attestation manifests", "referrers API status"]]
for proj, ref in IMAGES:
    host, rest = ref.split("/", 1); repo, tag = rest.rsplit(":", 1)
    s, hd, body = req(f"https://{host}/v2/{repo}/manifests/{tag}", host=host, repo=repo)
    if s != 200:
        rows.append([proj, ref, f"no ({s})", "", "", "", ""]); print(proj, "missing", s); continue
    top = hd.get("Docker-Content-Digest"); doc = json.loads(body)
    api, ev_top = evidence_for(host, repo, top)
    plat_ev, att = "-", 0
    if "manifests" in doc:
        att = sum(1 for m in doc["manifests"] if m.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest")
        amd = [m for m in doc["manifests"] if m.get("platform", {}).get("os") == "linux" and m.get("platform", {}).get("architecture") == "amd64"]
        if amd:
            _, e = evidence_for(host, repo, amd[0]["digest"]); plat_ev = ", ".join(e) or "none"
    rows.append([proj, ref, "yes", ", ".join(ev_top) or "none", plat_ev, str(att), str(api)])
    print(proj, "|", ev_top, "|", plat_ev, "| att", att, "| api", api)

with open(sys.argv[1], "w", encoding="utf-8") as f:
    f.write("\n".join("\t".join(r) for r in rows) + "\n")
