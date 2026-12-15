"""Save an image index's exact bytes and its Sigstore bundle(s) from the referrers fallback tag.
Usage: python3 fetch_evidence.py ghcr.io/ossf/scorecard:v5.7.0 OUTDIR
Writes OUTDIR/index.json (byte for byte) and OUTDIR/bundle-N.json, and prints digests.
"""
import hashlib, json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(here, "image_evidence.py"), encoding="utf-8").read().split("rows = [[")[0])

ref, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
host, rest = ref.split("/", 1)
repo, tag = rest.rsplit(":", 1)

s, h, body = req(f"https://{host}/v2/{repo}/manifests/{tag}", host=host, repo=repo)
digest = "sha256:" + hashlib.sha256(body).hexdigest()
assert digest == h.get("Docker-Content-Digest"), "index bytes do not match the registry digest"
open(os.path.join(out, "index.json"), "wb").write(body)
print("index", digest, len(body), "bytes")

s, _, fb = req(f"https://{host}/v2/{repo}/manifests/sha256-{digest.split(':')[1]}", host=host, repo=repo)
n = 0
for m in json.loads(fb).get("manifests", []):
    s, _, mb = req(f"https://{host}/v2/{repo}/manifests/{m['digest']}", host=host, repo=repo)
    md = json.loads(mb)
    atype = md.get("artifactType") or md.get("config", {}).get("mediaType")
    if "sigstore.bundle" not in (atype or ""):
        continue
    assert md.get("subject", {}).get("digest") == digest, "referrer subject is not this index"
    layer = md["layers"][0]["digest"]
    s, _, blob = req(f"https://{host}/v2/{repo}/blobs/{layer}", accept="*/*", host=host, repo=repo)
    assert "sha256:" + hashlib.sha256(blob).hexdigest() == layer
    n += 1
    open(os.path.join(out, f"bundle-{n}.json"), "wb").write(blob)
    print("bundle", n, atype, "subject", md["subject"]["digest"])
for p in json.loads(body).get("manifests", []):
    pl = p.get("platform", {})
    print("member", f"{pl.get('os')}/{pl.get('architecture')}", p["digest"])
