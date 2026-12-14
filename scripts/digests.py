"""Print the index digest and the per-platform digests of an image tag.
Usage: python3 digests.py ghcr.io/ossf/scorecard:v5.7.0 [linux/amd64]
With a platform argument, print only that platform's digest; with "index", only the index digest.
"""
import json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(here, "image_evidence.py"), encoding="utf-8").read().split("rows = [[")[0]
exec(src)  # reuse req() and its anonymous-token handling

ref = sys.argv[1]
want = sys.argv[2] if len(sys.argv) > 2 else None
host, rest = ref.split("/", 1)
repo, tag = rest.rsplit(":", 1)
s, h, b = req(f"https://{host}/v2/{repo}/manifests/{tag}", host=host, repo=repo)
doc = json.loads(b)
top = h.get("Docker-Content-Digest")
if want == "index":
    print(top); sys.exit()
rows = [("index", top)]
for m in doc.get("manifests", []):
    p = m.get("platform", {})
    rows.append((f'{p.get("os")}/{p.get("architecture")}', m["digest"]))
for name, d in rows:
    if want is None:
        print(name, d)
    elif name == want:
        print(d)
