#!/usr/bin/env python3
"""Fetch one file from an official Docker Hub image, without a Docker daemon.

Standard library only. Used by scripts/fetch-upstream.sh for upstreams whose
GitHub release downloads are not reachable from every environment (AdGuard
Home, Pi-hole FTL). The image is pinned by its linux/amd64 manifest digest;
the file is taken from the topmost layer that contains it.

Usage: tools/fetch_oci.py IMAGE TAG MANIFEST_DIGEST PATH_IN_IMAGE OUT_FILE
  e.g. tools/fetch_oci.py adguard/adguardhome v0.107.80 sha256:... \
         opt/adguardhome/AdGuardHome tools/upstream/AdGuardHome
Prints the platform manifest digest it used, so a new pin can be recorded.
"""
import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.request

REG = "https://registry-1.docker.io/v2/"
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def get(url, token, accept=ACCEPT):
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token, "Accept": accept})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def main(image, tag, want, path, out):
    tok = json.load(urllib.request.urlopen(
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:%s:pull" % image, timeout=60))["token"]
    idx = json.loads(get(REG + "%s/manifests/%s" % (image, tag), tok))
    digest = None
    for m in idx.get("manifests", []):
        p = m.get("platform", {})
        if p.get("os") == "linux" and p.get("architecture") == "amd64" and not p.get("variant"):
            digest = m["digest"]
    if digest is None:
        sys.exit("no linux/amd64 manifest for %s:%s" % (image, tag))
    print("%s:%s linux/amd64 manifest %s" % (image, tag, digest))
    if want != "-" and want != digest:
        sys.exit("manifest digest mismatch: pinned %s, registry %s" % (want, digest))
    raw = get(REG + "%s/manifests/%s" % (image, digest), tok)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
        sys.exit("manifest content does not match its digest")
    man = json.loads(raw)
    for layer in reversed(man["layers"]):
        blob = get(REG + "%s/blobs/%s" % (image, layer["digest"]), tok, "*/*")
        if "sha256:" + hashlib.sha256(blob).hexdigest() != layer["digest"]:
            sys.exit("layer %s does not match its digest" % layer["digest"])
        with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
            for mem in tf.getmembers():
                if mem.name.lstrip("./") == path and mem.isfile():
                    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
                    with open(out, "wb") as f:
                        f.write(tf.extractfile(mem).read())
                    os.chmod(out, 0o755)
                    print("%s from layer %s -> %s" % (path, layer["digest"], out))
                    return 0
    sys.exit("%s not found in %s:%s" % (path, image, tag))


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
