#!/usr/bin/env python3
"""Unpack a whole official Docker Hub image into a directory, without Docker.

Standard library only. Test-lab use only (tests/hard): the Technitium DNS
Server lab runs from this rootfs in a chroot. The image is pinned by its
linux/amd64 manifest digest; the manifest and every layer are checked
against their sha256 before anything is written.

Usage: tools/fetch_oci_rootfs.py IMAGE MANIFEST_DIGEST OUT_DIR [--size]
  --size  only print the compressed download size and exit.
"""
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import urllib.request

REG = "https://registry-1.docker.io/v2/"
MANIFEST = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"


def get(url, token, accept="*/*"):
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token, "Accept": accept})
    with urllib.request.urlopen(req, timeout=600) as r:
        return r.read()


def safe_join(root, name):
    p = os.path.realpath(os.path.join(root, name))
    if p != root and not p.startswith(root + os.sep):
        sys.exit("refusing path outside the rootfs: %s" % name)
    return p


def main(image, digest, out, size_only=False):
    tok = json.load(urllib.request.urlopen(
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:%s:pull" % image, timeout=60))["token"]
    raw = get(REG + "%s/manifests/%s" % (image, digest), tok, MANIFEST)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
        sys.exit("manifest content does not match its digest")
    man = json.loads(raw)
    total = sum(l["size"] for l in man["layers"])
    print("%s@%s: %d layers, %.1f MB compressed" % (image, digest, len(man["layers"]), total / 1e6))
    if size_only:
        return 0
    os.makedirs(out, exist_ok=True)
    root = os.path.realpath(out)
    cfg = get(REG + "%s/blobs/%s" % (image, man["config"]["digest"]), tok)
    if "sha256:" + hashlib.sha256(cfg).hexdigest() != man["config"]["digest"]:
        sys.exit("config does not match its digest")
    with open(root + ".config.json", "wb") as f:
        f.write(cfg)
    for layer in man["layers"]:
        blob = get(REG + "%s/blobs/%s" % (image, layer["digest"]), tok)
        if "sha256:" + hashlib.sha256(blob).hexdigest() != layer["digest"]:
            sys.exit("layer %s does not match its digest" % layer["digest"])
        with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
            members = []
            for m in tf.getmembers():
                d, base = os.path.split(m.name)
                if base == ".wh..wh..opq":
                    tgt = safe_join(root, d)
                    if os.path.isdir(tgt):
                        for e in os.listdir(tgt):
                            p = os.path.join(tgt, e)
                            shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
                    continue
                if base.startswith(".wh."):
                    tgt = safe_join(root, os.path.join(d, base[4:]))
                    if os.path.isdir(tgt) and not os.path.islink(tgt):
                        shutil.rmtree(tgt)
                    elif os.path.lexists(tgt):
                        os.remove(tgt)
                    continue
                if m.isdev():
                    continue
                members.append(m)
            tf.extractall(root, members=members, filter="tar")
        print("layer %s unpacked" % layer["digest"])
    print("rootfs ready in %s" % root)
    return 0


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--size"]
    if len(args) != 3:
        sys.exit(__doc__)
    sys.exit(main(*args, size_only="--size" in sys.argv))
