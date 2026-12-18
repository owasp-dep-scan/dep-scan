import tarfile, io, json, hashlib, os
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as t:
    for root, dirs, files in os.walk("rootfs"):
        for n in sorted(dirs+files):
            p = os.path.join(root, n)
            ti = t.gettarinfo(p, arcname=os.path.relpath(p, "rootfs"))
            ti.uid = ti.gid = 0; ti.uname = ti.gname = ""; ti.mtime = 0
            if ti.isreg():
                with open(p, "rb") as f: t.addfile(ti, f)
            else: t.addfile(ti)
data = buf.getvalue()
diff = "sha256:" + hashlib.sha256(data).hexdigest()
config = {"architecture":"amd64","os":"linux","config":{"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":["/usr/sbin/nginx","-g","daemon off;"]},"rootfs":{"type":"layers","diff_ids":[diff]},"history":[{"created_by":"fixture"}]}
cj = json.dumps(config).encode(); cname = hashlib.sha256(cj).hexdigest()+".json"
manifest = [{"Config": cname, "RepoTags": ["tls-config-fixture:3.0"], "Layers": ["layer0/layer.tar"]}]
with tarfile.open("tls-config.tar", "w") as t:
    for name, content in (("manifest.json", json.dumps(manifest).encode()), (cname, cj), ("layer0/layer.tar", data)):
        ti = tarfile.TarInfo(name); ti.size = len(content); t.addfile(ti, io.BytesIO(content))
