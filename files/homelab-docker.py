#!/usr/bin/env python3
"""homelab-docker.py: Docker helper that Ansible runs on each guest (check-images.yml, docker-update.yml).

  list                          Docker Compose projects on this host (JSON)
  check                         compare every container's image with its registry; downloads nothing
  dbdump                        dump database containers (postgres, mariadb/mysql, mongo) before an update
  update [--projects a,b] [--images REGEX]
                                pull newer images, recreate only containers whose image changed,
                                wait until they are running/healthy, prune old images
All output is JSON on stdout so Ansible can read it.
"""
import argparse, datetime, glob, gzip, json, os, re, subprocess, sys, time, urllib.error, urllib.request

def sh(cmd, check=True, timeout=900):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(" ".join(cmd[:4]) + ": " + (r.stderr or r.stdout).strip()[-400:])
    return r.stdout

def projects():
    try:
        data = json.loads(sh(["docker", "compose", "ls", "--all", "--format", "json"]) or "[]")
    except Exception:
        return []
    out = []
    for p in data:
        files = [f for f in p.get("ConfigFiles", "").split(",") if f]
        if files:
            out.append({"name": p["Name"], "files": files, "dir": os.path.dirname(files[0]), "status": p.get("Status", "")})
    return out

def containers(project):
    ids = sh(["docker", "ps", "-a", "-q", "--filter", "label=com.docker.compose.project=" + project]).split()
    if not ids:
        return []
    res = []
    for c in json.loads(sh(["docker", "inspect"] + ids)):
        lab = c["Config"].get("Labels") or {}
        st = c["State"]
        res.append({"container": c["Name"].lstrip("/"), "service": lab.get("com.docker.compose.service", ""),
                    "image": c["Config"]["Image"], "image_id": c["Image"], "state": st["Status"],
                    "exit_code": st.get("ExitCode", 0), "health": (st.get("Health") or {}).get("Status", ""),
                    "env": c["Config"].get("Env") or []})
    return res

ACCEPT = ", ".join(["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.docker.distribution.manifest.v2+json", "application/vnd.oci.image.manifest.v1+json"])

def parse_ref(ref):
    ref = ref.split("@")[0]
    name, tag = ref, "latest"
    if ":" in ref.rsplit("/", 1)[-1]:
        name, tag = ref.rsplit(":", 1)
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        reg, repo = parts[0], "/".join(parts[1:])
    else:
        reg, repo = "registry-1.docker.io", name
    if reg == "docker.io":
        reg = "registry-1.docker.io"
    if reg == "registry-1.docker.io" and "/" not in repo:
        repo = "library/" + repo
    return reg, repo, tag

def remote_digest(ref):
    reg, repo, tag = parse_ref(ref)
    url = "https://%s/v2/%s/manifests/%s" % (reg, repo, tag)
    hdr = {"Accept": ACCEPT, "User-Agent": "homelab-docker/1.0"}
    for attempt in range(2):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, method="HEAD", headers=hdr), timeout=20) as r:
                return r.headers.get("Docker-Content-Digest")
        except urllib.error.HTTPError as e:
            if e.code == 401 and attempt == 0:
                m = dict(re.findall(r'(\w+)="([^"]*)"', e.headers.get("WWW-Authenticate", "")))
                if "realm" not in m:
                    raise
                q = "%s?service=%s&scope=repository:%s:pull" % (m["realm"], m.get("service", ""), repo)
                tok = json.loads(urllib.request.urlopen(urllib.request.Request(q, headers={"User-Agent": "homelab-docker/1.0"}), timeout=20).read())
                hdr["Authorization"] = "Bearer " + (tok.get("token") or tok.get("access_token"))
                continue
            raise

def local_digests(image_id):
    digs = json.loads(sh(["docker", "image", "inspect", image_id, "--format", "{{json .RepoDigests}}"]) or "null") or []
    return {d.split("@", 1)[1] for d in digs if "@" in d}

def cmd_check(_):
    out, cache = [], {}
    for p in projects():
        for c in containers(p["name"]):
            item = {k: c[k] for k in ("container", "service", "image", "state")}
            item["project"] = p["name"]
            try:
                local = local_digests(c["image_id"])
                if c["image"] not in cache:
                    cache[c["image"]] = remote_digest(c["image"])
                rd = cache[c["image"]]
                if not local:
                    item["status"], item["note"] = "unknown", "built locally (no registry digest)"
                elif not rd:
                    item["status"], item["note"] = "unknown", "registry gave no digest"
                else:
                    item["status"] = "current" if rd in local else "update"
            except Exception as e:
                item["status"], item["note"] = "error", str(e)[:200]
            out.append(item)
    print(json.dumps(out))

def envmap(c):
    return dict(e.split("=", 1) for e in c["env"] if "=" in e)

def cmd_dbdump(_):
    root = "/var/backups/docker-update"
    os.makedirs(root, mode=0o700, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    done = []
    for p in projects():
        for c in containers(p["name"]):
            if c["state"] != "running":
                continue
            img, env, name = c["image"].lower(), envmap(c), c["container"]
            if re.search(r"(^|/)postgres(:|$)|postgres", img) and "exporter" not in img:
                cmd = ["docker", "exec", name, "pg_dumpall", "-U", env.get("POSTGRES_USER", "postgres")]
                ext = "sql.gz"
            elif re.search(r"mariadb|mysql", img) and "exporter" not in img:
                pw = env.get("MARIADB_ROOT_PASSWORD") or env.get("MYSQL_ROOT_PASSWORD")
                tool = "mariadb-dump" if "mariadb" in img else "mysqldump"
                if not pw:
                    done.append({"container": name, "status": "skipped", "note": "no root password in env"}); continue
                cmd = ["docker", "exec", "-e", "MYSQL_PWD=" + pw, name, tool, "-uroot", "--all-databases", "--single-transaction"]
                ext = "sql.gz"
            elif re.search(r"(^|/)mongo(:|$)|mongo:", img):
                cmd = ["docker", "exec", name, "mongodump", "--archive", "--quiet"]
                u, pw = env.get("MONGO_INITDB_ROOT_USERNAME"), env.get("MONGO_INITDB_ROOT_PASSWORD")
                if u and pw:
                    cmd += ["-u", u, "-p", pw, "--authenticationDatabase", "admin"]
                ext = "archive.gz"
            else:
                continue
            path = "%s/%s-%s.%s" % (root, name, ts, ext)
            r = subprocess.run(cmd, capture_output=True, timeout=1800)
            if r.returncode == 0 and r.stdout:
                with gzip.open(path, "wb") as f:
                    f.write(r.stdout)
                os.chmod(path, 0o600)
                for old in sorted(glob.glob("%s/%s-*" % (root, name)))[:-5]:
                    os.remove(old)
                done.append({"container": name, "status": "ok", "file": path, "bytes": os.path.getsize(path)})
            else:
                done.append({"container": name, "status": "failed", "note": r.stderr.decode(errors="replace").strip()[-200:]})
    print(json.dumps(done))

def healthy(project, timeout=240):
    end, msg = time.time() + timeout, ""
    while time.time() < end:
        bad, waiting = [], []
        for c in containers(project):
            if c["state"] == "exited" and c["exit_code"] == 0:
                continue
            if c["state"] != "running" or c["health"] == "unhealthy":
                bad.append(c["container"] + ":" + c["state"] + (("/" + c["health"]) if c["health"] else ""))
            elif c["health"] == "starting":
                waiting.append(c["container"])
        if not bad and not waiting:
            return True, ""
        msg = ", ".join(bad + [w + ":starting" for w in waiting])
        time.sleep(5)
    return False, msg

def cmd_update(a):
    only = [x for x in (a.projects or "").replace(" ", "").split(",") if x]
    results = []
    for p in projects():
        if only and p["name"] not in only:
            continue
        cs = [c for c in containers(p["name"]) if c["state"] == "running"]
        svcs = sorted({c["service"] for c in cs if c["service"] and (not a.images or re.search(a.images, c["image"]))})
        if not svcs:
            continue
        before = {c["service"]: (c["image"], c["image_id"]) for c in cs}
        res = {"project": p["name"], "services": svcs, "changed": [], "status": "ok"}
        base = ["docker", "compose", "--project-directory", p["dir"], "-p", p["name"]]
        for f in p["files"]:
            base += ["-f", f]
        try:
            sh(base + ["pull", "--quiet", "--ignore-buildable"] + svcs, timeout=1800)
            for s in svcs:
                img, old_id = before[s]
                new_id = sh(["docker", "image", "inspect", img, "--format", "{{.Id}}"]).strip()
                if new_id != old_id:
                    res["changed"].append(s)
            if res["changed"]:
                sh(base + ["up", "-d", "--no-deps"] + res["changed"], timeout=900)
                ok, msg = healthy(p["name"])
                if not ok:
                    res["status"], res["note"] = "unhealthy", msg
        except Exception as e:
            res["status"], res["note"] = "error", str(e)[-300:]
        results.append(res)
    sh(["docker", "image", "prune", "-f"], check=False)
    print(json.dumps(results))

ap = argparse.ArgumentParser()
sub = ap.add_subparsers(dest="cmd", required=True)
sub.add_parser("list"); sub.add_parser("check"); sub.add_parser("dbdump")
u = sub.add_parser("update"); u.add_argument("--projects", default=""); u.add_argument("--images", default="")
args = ap.parse_args()
if args.cmd == "list":
    print(json.dumps([p["name"] for p in projects()]))
else:
    {"check": cmd_check, "dbdump": cmd_dbdump, "update": cmd_update}[args.cmd](args)
