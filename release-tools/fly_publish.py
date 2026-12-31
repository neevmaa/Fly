#!/usr/bin/env python3
"""Publish an explicitly approved, signed Fly source update. No private key on CI."""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile
import urllib.parse
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO = "neevmaa/Fly"
PUBKEY = base64.b64decode("N2f+ZjqqXMztU4GRpYHQZxcpZI8PRk7zK0XhM1UbCLE=")
INDEX = ROOT / "update-feed/index.json"
REQUEST = ROOT / "release-queue/request.json"
PARTS = re.compile(r"release-queue/pieces/[0-9a-f]{64}-[0-9]{4}\.part\Z")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com"}
MAX_ARCHIVE = 768 * 1024**2
MAX_FILE = 512 * 1024**2
MAX_EXPANDED = 3 * 1024**3
PATCH_MAX = 512 * 1024**2

def require(test, message):
    if not test:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)

def verify_index(raw):
    envelope = json.loads(raw)
    payload = base64.b64decode(envelope["payload"], validate=True)
    sig = base64.b64decode(envelope["signature"], validate=True)
    require(len(sig) == 64, "Invalid signature length")
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d/"public.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + PUBKEY)
        (d/"payload").write_bytes(payload)
        (d/"signature").write_bytes(sig)
        openssl = shutil.which("openssl")
        if pathlib.Path("/opt/homebrew/opt/openssl@3/bin/openssl").is_file():
            openssl = "/opt/homebrew/opt/openssl@3/bin/openssl"
        run(openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", str(d/"public.der"),
            "-in", str(d/"payload"), "-sigfile", str(d/"signature"), stdout=subprocess.DEVNULL)
    p = json.loads(payload)
    require(p["schemaVersion"] == 1 and p["bundleIdentifier"] == "neo.fly", "Unexpected index identity")
    for e in [p["base"], *p["updates"]]:
        require(isinstance(e["version"], str) and VERSION.fullmatch(e["version"]), "Bad version")
        require(isinstance(e["build"], int) and e["build"] > 0, "Bad build")
        require(isinstance(e["size"], int) and 0 < e["size"] <= MAX_ARCHIVE, "Bad asset size")
        require(HEX.fullmatch(e["sha256"]) and HEX.fullmatch(e["manifestSHA256"]), "Bad digest")
    sequence = [p["base"], *p["updates"]]
    for a, b in zip(sequence, sequence[1:]):
        require(tuple(map(int, b["version"].split("."))) > tuple(map(int, a["version"].split("."))) and b["build"] > a["build"], "Non-increasing index")
    return p

def get_asset(version, name, dest, digest=None, size=None):
    require(VERSION.fullmatch(version) and re.fullmatch(r"[A-Za-z0-9._-]+", name), "Invalid asset name")
    url = f"https://github.com/{REPO}/releases/download/v{version}/{name}"
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Fly-CI/1"}), timeout=120) as response, dest.open("wb") as out:
        u = urllib.parse.urlsplit(response.geturl())
        require(u.scheme == "https" and u.hostname in HOSTS, "Untrusted redirect")
        h = hashlib.sha256()
        n = 0
        while block := response.read(1024 * 1024):
            n += len(block)
            require(n <= MAX_ARCHIVE, "Asset exceeds maximum size")
            h.update(block)
            out.write(block)
    require(size is None or size == n, "Asset size mismatch")
    require(digest is None or digest == h.hexdigest(), "Asset hash mismatch")

def safe_path(name):
    require(isinstance(name, str) and name and not name.startswith("/") and "\\" not in name and ":" not in name, "Unsafe ZIP path")
    parts = name.split("/")
    require(all(p not in ("", ".", "..", "__MACOSX", ".DS_Store") and not p.startswith(("-", "._")) for p in parts), "Unsafe ZIP path")
    return name

def file_index(z, prefix=""):
    entries, lowered = {}, set()
    total = 0
    for i in z.infolist():
        if i.is_dir():
            safe_path(i.filename.rstrip("/"))
            continue
        require(i.filename.startswith(prefix), "Unexpected archive root")
        name = safe_path(i.filename[len(prefix):])
        require(name.casefold() not in lowered, "Duplicate archive path")
        lowered.add(name.casefold())
        require(not stat.S_ISLNK(i.external_attr >> 16) and i.file_size <= MAX_FILE, "Unsafe entry")
        total += i.file_size
        require(total <= MAX_EXPANDED, "Archive expands too far")
        with z.open(i) as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        entries[name] = (i, digest)
    return entries

def apply_patch(base, patch, result, old, new):
    require(patch.stat().st_size == new["size"] and file_sha(patch) == new["sha256"], "Patch not signed")
    with zipfile.ZipFile(base) as a, zipfile.ZipFile(patch) as b:
        prefix = "Fly/" if "Fly/NativeBuild.json" in a.namelist() else ""
        ae = file_index(a, prefix)
        be = file_index(b)
        require(ae["NativeBuild.json"][1] == old["manifestSHA256"], "Previous project manifest mismatch")
        m = json.loads(b.read("CodedUpdate.json"))
        require(m["schemaVersion"] == 1 and m["manifestPath"] == "NativeBuild.json", "Unexpected patch manifest")
        require(m["baseManifestSHA256"] == old["manifestSHA256"] and m["resultManifestSHA256"] == new["manifestSHA256"], "Patch manifest does not match signed index")
        require(0 < len(m["changes"]) <= 4000, "Invalid change count")
        changed = {}
        expected = {"CodedUpdate.json"}
        total = 0
        for c in m["changes"]:
            name = safe_path(c["path"])
            require(name not in changed, "Duplicate change")
            prior = ae.get(name)
            require((prior[1] if prior else None) == c["previousSHA256"], "Patch precondition failed: " + name)
            if c["sha256"] is not None:
                require(HEX.fullmatch(c["sha256"]) and isinstance(c["size"], int), "Invalid patch entry")
                f = "Files/" + name
                expected.add(f)
                require(f in be and be[f][1] == c["sha256"] and be[f][0].file_size == c["size"], "Patch entry mismatch: " + name)
                total += c["size"]
                require(total <= PATCH_MAX, "Patch expands too far")
            else:
                require(prior is not None and c["size"] is None, "Invalid deletion")
            changed[name] = c
        require(set(be) == expected and "NativeBuild.json" in changed, "Unexpected patch contents")
        keys = (set(ae) - set(changed)) | {n for n, c in changed.items() if c["sha256"] is not None}
        require(len(keys) == len({n.casefold() for n in keys}), "Case collision")
        with zipfile.ZipFile(result, "w", zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as out:
            for name in sorted(keys):
                if name in changed:
                    info = zipfile.ZipInfo(prefix + name)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = ae[name][0].external_attr if name in ae else (0o100644 << 16)
                    source, item = b, be["Files/" + name][0]
                else:
                    source, item = a, ae[name][0]
                    info = copy_info(item)
                with source.open(item) as inp, out.open(info, "w", force_zip64=item.file_size > 2**31) as op:
                    shutil.copyfileobj(inp, op, 1024 * 1024)
        with zipfile.ZipFile(result) as z:
            re = file_index(z, prefix)
            require(set(re) == keys, "Reconstructed path mismatch")
            for name, (_, digest) in re.items():
                require(digest == (changed[name]["sha256"] if name in changed else ae[name][1]), "Reconstructed hash mismatch")
            require(re["NativeBuild.json"][1] == new["manifestSHA256"], "Result manifest mismatch")
            manifest = json.loads(z.read(prefix + "NativeBuild.json"))
            require(manifest["bundleIdentifier"] == "neo.fly" and manifest["version"] == new["version"] and int(manifest["buildNumber"]) == new["build"], "Version mismatch")
    return manifest

def copy_info(item):
    # Preserve executable bits and original timestamp without modifying input ZipInfo.
    import copy
    return copy.copy(item)

def source_name(record):
    return f"Fly-{record['version']}-source.zip"

def patch_name(record):
    return f"patch-{record['sha256']}.zip"

def previous_source(record, index, dest, digest=None, size=None):
    if record == index["base"]:
        get_asset(record["version"], f"base-{record['sha256']}.zip", dest, record["sha256"], record["size"])
    else:
        get_asset(record["version"], source_name(record), dest, digest, size)

def build_ipa(source, manifest, output, working):
    require(os.uname().sysname == "Darwin", "IPA requires macOS")
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-version"], text=True).strip()
    require(sdk == manifest["sdkVersion"], f"Required iOS SDK {manifest['sdkVersion']}; runner has {sdk}")
    code = working / "source"
    with zipfile.ZipFile(source) as z:
        for item in z.infolist():
            safe_path(item.filename.rstrip("/"))
            require(not stat.S_ISLNK(item.external_attr >> 16), "Invalid source link")
        z.extractall(code)
        for item in z.infolist():
            mode = (item.external_attr >> 16) & 0o777
            if mode and not item.is_dir():
                (code / item.filename).chmod(mode)
    root = code / "Fly" if (code / "Fly/NativeBuild.json").is_file() else code
    derived = working / "derived"
    env = {k:v for k,v in os.environ.items() if k not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    run("xcodebuild", "-project", str(root/"Fly.xcodeproj"), "-scheme", "Fly", "-configuration", "Release", "-sdk", "iphoneos",
        "-destination", "generic/platform=iOS", "-derivedDataPath", str(derived), "CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO",
        "CODE_SIGN_IDENTITY=", "-jobs", "2", "build", cwd=root, env=env)
    app = derived / "Build/Products/Release-iphoneos/Fly.app"
    info = plistlib.loads((app / "Info.plist").read_bytes())
    require(info["CFBundleIdentifier"] == "neo.fly" and info["CFBundleShortVersionString"] == manifest["version"]
            and str(info["CFBundleVersion"]) == str(manifest["buildNumber"]), "Built app identity mismatch")
    run("lipo", "-verify_arch", "arm64", str(app / info["CFBundleExecutable"]))
    require((app/"Frameworks").is_dir() and (app/"PlugIns").is_dir(), "Missing nested runtime payload")
    payload = working / "Payload"
    payload.mkdir()
    shutil.copytree(app, payload/"Fly.app", symlinks=True)
    # Keep the platform-produced app bundle unchanged. The IPA is unsigned.
    run("zip", "-qry", str(output.resolve()), "Payload", cwd=working)
    with zipfile.ZipFile(output) as z:
        require("Payload/Fly.app/Info.plist" in z.namelist() and z.testzip() is None, "IPA ZIP validation failed")
    print(f"Verified unsigned IPA: {output.name}, {output.stat().st_size} bytes")

def prepare(mode, working):
    current_raw = INDEX.read_bytes()
    current = verify_index(current_raw)
    last = (current["updates"] or [current["base"]])[-1]
    if mode in {"verify", "verify-ipa"}:
        require(current["updates"], "Live index has no update to verify")
        prev = [current["base"], *current["updates"]][-2]
        patch = working / patch_name(last)
        base = working/"base.zip"
        previous_source(prev, current, base)
        get_asset(last["version"], patch.name, patch, last["sha256"], last["size"])
        result = working/source_name(last)
        manifest = apply_patch(base, patch, result, prev, last)
        # Compare rebuilt source content with what was actually published.
        live = working/"live.zip"
        get_asset(last["version"], source_name(last), live)
        with zipfile.ZipFile(result) as a, zipfile.ZipFile(live) as b:
            pa = "Fly/" if "Fly/NativeBuild.json" in a.namelist() else ""
            pb = "Fly/" if "Fly/NativeBuild.json" in b.namelist() else ""
            require({k:v[1] for k,v in file_index(a,pa).items()} == {k:v[1] for k,v in file_index(b,pb).items()}, "Live source differs")
        live.unlink()
        base.unlink()
        return last, result, patch, manifest, None, None
    request = json.loads(REQUEST.read_bytes())
    require(request["mode"] == "publish", "Not an approved publish request")
    next_raw = json.dumps(request["nextIndex"], separators=(",",":")).encode()
    next_index = verify_index(next_raw)
    if next_index == current:
        print("This signed release is already published; no changes.")
        return None
    require(request["previousIndexSHA256"] == sha(current_raw), "Queue must target exact current index")
    require(next_index["base"] == current["base"] and next_index["updates"][:-1] == current["updates"], "Index must append exactly one update")
    next_record = next_index["updates"][-1]
    # Withdrawn test releases must never reuse their previously distributed build numbers.
    # The verified signed index already enforces strictly increasing release and build numbers.
    require(next_record["build"] > last["build"], "Unexpected build number")
    require(request["channel"] in {"stable","maintenance"}, "Unknown release channel")
    base = working/"base.zip"
    require(HEX.fullmatch(request["baseSourceSHA256"]) and isinstance(request["baseSourceSize"], int), "Invalid base source info")
    previous_source(last, current, base, request["baseSourceSHA256"], request["baseSourceSize"])
    patch = working/patch_name(next_record)
    with patch.open("wb") as out:
        require(0 < len(request["patchParts"]) <= 2048, "Invalid patch part count")
        for part in request["patchParts"]:
            require(PARTS.fullmatch(part), "Unexpected patch part path")
            p = ROOT/part
            require(p.is_file() and not p.is_symlink() and p.stat().st_size <= 1024*1024, "Invalid patch part")
            with p.open("rb") as inp:
                shutil.copyfileobj(inp,out)
            require(out.tell() <= next_record["size"], "Patch too large")
    result = working/source_name(next_record)
    manifest = apply_patch(base, patch, result, last, next_record)
    base.unlink()
    return next_record, result, patch, manifest, request, next_raw

def publish(record, source, patch, ipa, request, next_raw, working):
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main", "Publication only from main")
    # Validate the current branch one more time, and use non-force push.
    run("git","fetch","origin","main",cwd=ROOT)
    latest = subprocess.check_output(["git","show","origin/main:update-feed/index.json"],cwd=ROOT)
    require(sha(latest) == request["previousIndexSHA256"], "Live index changed during build")
    tag = "v"+record["version"]
    notes = working/"notes.md"
    note_text = request.get("releaseNotes","")
    require(isinstance(note_text,str) and len(note_text)<=20000,"Invalid notes")
    notes.write_text(note_text+"\n\nUpdate in Fly using Settings → Update Fly. The source ZIP is the native project.\n"+("\nThe unsigned IPA is built and attached separately by GitHub Actions. Sign it with your own valid certificate and provisioning profile.\n" if request["channel"]=="stable" else ""))
    assets = [str(source),str(patch)]+([str(ipa)] if ipa else [])
    # No release is published before every asset is uploaded. On any failure
    # leave the signed public index unchanged; a draft can be inspected.
    # Recover only a specifically identified, previously approved draft.
    # A transient GitHub publish failure must not create a duplicate or
    # replace assets. Check every stored byte before activating that draft.
    resume = request.get("resumeDraft")
    if resume is not None:
        require(isinstance(resume,dict) and type(resume.get("releaseID")) is int and
                resume["releaseID"] > 0 and re.fullmatch(r"[0-9a-f]{40}",resume.get("targetCommit","")),
                "Invalid draft recovery target")
        endpoint = f"repos/{REPO}/releases/{resume['releaseID']}"
        draft = json.loads(subprocess.check_output(["gh","api",endpoint]))
        require(draft["id"] == resume["releaseID"] and draft["tag_name"] == tag and draft["draft"] is True and
                draft["target_commitish"] == resume["targetCommit"] and draft["name"] == "Fly "+record["version"],
                "Existing draft does not match the approved release")
        expected = {p.name:p for p in (source,patch)}
        require(len(draft["assets"]) == len(expected) and {a["name"] for a in draft["assets"]} == set(expected),
                "Existing draft asset list differs")
        for asset in draft["assets"]:
            name=asset["name"]
            stored=working/("existing-"+name)
            with stored.open("wb") as out:
                run("gh","api",f"repos/{REPO}/releases/assets/{asset['id']}",
                    "-H","Accept: application/octet-stream",stdout=out)
            require(stored.stat().st_size == asset["size"],"Draft asset size differs")
            if name == patch.name:
                require(file_sha(stored) == record["sha256"] and stored.stat().st_size == record["size"],
                        "Draft patch failed signature digest")
            else:
                with zipfile.ZipFile(source) as a, zipfile.ZipFile(stored) as b:
                    pa = "Fly/" if "Fly/NativeBuild.json" in a.namelist() else ""
                    pb = "Fly/" if "Fly/NativeBuild.json" in b.namelist() else ""
                    require({k:v[1] for k,v in file_index(a,pa).items()} ==
                            {k:v[1] for k,v in file_index(b,pb).items()},"Draft source differs")
                # Keep the original verified draft bytes, including ZIP
                # metadata, for the normal post-publication download check.
                stored.replace(source)
        run("gh","api","--method","PATCH",endpoint,"-F","draft=false","-f","make_latest=false",
            "--jq",".html_url")
    else:
        cmd = ["gh","release","create",tag,*assets,"--repo",REPO,"--target",os.environ["GITHUB_SHA"],"--draft","--title","Fly "+record["version"],"--notes-file",str(notes)]
        if request["channel"]=="maintenance": cmd+=["--prerelease","--latest=false"]
        run(*cmd)
        run("gh","release","edit",tag,"--repo",REPO,"--draft=false", "--latest=false" if request["channel"]=="maintenance" or request.get("makeLatest") is False else "--latest=true")
    for path in [source,patch]+([ipa] if ipa else []):
        get_asset(record["version"],path.name,working/"verify.zip",file_sha(path),path.stat().st_size)
        (working/"verify.zip").unlink()
    run("git","switch","--detach","origin/main",cwd=ROOT)
    INDEX.write_bytes(next_raw)
    run("git","add","update-feed/index.json",cwd=ROOT)
    run("git","-c","user.name=Fly release automation","-c","user.email=41898282+github-actions[bot]@users.noreply.github.com","commit","-m","Publish signed Fly "+record["version"]+" update index",cwd=ROOT)
    run("git","push","origin","HEAD:main",cwd=ROOT)
    print("Published and verified",tag)

def live_release_target():
    request = json.loads(REQUEST.read_bytes())
    require(request["mode"] == "publish" and request["channel"] == "stable",
            "Only an approved stable release may receive an IPA")
    approved = verify_index(json.dumps(request["nextIndex"], separators=(",",":")).encode())
    # Do not depend on the old checkout's index. A maintenance release may
    # already be live by the time the Mac runner gets scheduled.
    url = "https://raw.githubusercontent.com/neevmaa/Fly/main/update-feed/index.json"
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent":"Fly-CI/1"}), timeout=60) as response:
        require(urllib.parse.urlsplit(response.geturl()).hostname == "raw.githubusercontent.com",
                "Unexpected live feed host")
        current_raw = response.read(1024*1024 + 1)
    require(len(current_raw) <= 1024*1024, "Live index exceeds limit")
    current = verify_index(current_raw)
    require(current["base"] == approved["base"] and
            current["updates"][:len(approved["updates"])] == approved["updates"],
            "Approved release is not active in the signed feed")
    return request, approved, approved["updates"][-1]

def build_release_ipa(working):
    request, approved, record = live_release_target()
    previous = [approved["base"], *approved["updates"]][-2]
    base = working/"base.zip"
    previous_source(previous, approved, base, request["baseSourceSHA256"], request["baseSourceSize"])
    patch = working/patch_name(record)
    get_asset(record["version"], patch.name, patch, record["sha256"], record["size"])
    rebuilt = working/"rebuilt.zip"
    manifest = apply_patch(base, patch, rebuilt, previous, record)
    source = working/source_name(record)
    get_asset(record["version"], source.name, source)
    with zipfile.ZipFile(rebuilt) as a, zipfile.ZipFile(source) as b:
        pa = "Fly/" if "Fly/NativeBuild.json" in a.namelist() else ""
        pb = "Fly/" if "Fly/NativeBuild.json" in b.namelist() else ""
        require({k:v[1] for k,v in file_index(a,pa).items()} ==
                {k:v[1] for k,v in file_index(b,pb).items()}, "Published source differs from signed update")
    for p in (base, rebuilt, patch):
        p.unlink()
    ipa = working/("Fly-"+record["version"]+"-unsigned.ipa")
    build_ipa(source, manifest, ipa, working)
    (working/"ipa-receipt.json").write_text(json.dumps({"record":record,"sha256":file_sha(ipa),
                                                        "size":ipa.stat().st_size}))

def attach_release_ipa(working):
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and
            os.environ.get("GITHUB_REF") == "refs/heads/main", "IPA upload only from main")
    _, _, record = live_release_target()
    receipt = json.loads((working/"ipa-receipt.json").read_bytes())
    require(receipt["record"] == record, "IPA receipt version changed")
    ipa = working/("Fly-"+record["version"]+"-unsigned.ipa")
    require(file_sha(ipa) == receipt["sha256"] and ipa.stat().st_size == receipt["size"],
            "Prepared IPA changed")
    tag = "v"+record["version"]
    # No clobber: a previous successful upload is never silently overwritten.
    run("gh", "release", "upload", tag, str(ipa), "--repo", REPO)
    get_asset(record["version"], ipa.name, working/"verify-ipa.zip", receipt["sha256"], receipt["size"])
    print("Attached and verified unsigned IPA:", tag)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("mode",choices=["verify","verify-ipa","prepare","publish","build-release-ipa","attach-release-ipa"])
    ap.add_argument("--work",type=pathlib.Path,required=True)
    args=ap.parse_args()
    args.work=args.work.resolve()
    args.work.mkdir(parents=True,exist_ok=True)
    if args.mode=="build-release-ipa":
        build_release_ipa(args.work)
        return
    if args.mode=="attach-release-ipa":
        attach_release_ipa(args.work)
        return
    if args.mode=="publish":
        # Preparation/build step intentionally runs without GH_TOKEN. Recheck
        # signed index and every staged output before using the job token.
        state=json.loads((args.work/"prepared.json").read_text())
        request=json.loads(REQUEST.read_text())
        next_raw=json.dumps(request["nextIndex"],separators=(",",":")).encode()
        record=verify_index(next_raw)["updates"][-1]
        require(record==state["record"],"Prepared release mismatch")
        require(sha(INDEX.read_bytes())==request["previousIndexSHA256"],"Index changed before publication")
        files={name:args.work/name for name in state["hashes"]}
        for name,path in files.items():
            require(path.parent==args.work and file_sha(path)==state["hashes"][name],"Prepared file changed")
        source=files[source_name(record)];patch=files[patch_name(record)]
        ipa=files.get("Fly-"+record["version"]+"-unsigned.ipa")
        require(ipa is None, "The source release must not depend on the IPA build")
        publish(record,source,patch,ipa,request,next_raw,args.work)
        return
    result=prepare(args.mode,args.work)
    if result is None:
        (args.work/"already-published").touch()
        return
    record,source,patch,manifest,request,next_raw=result
    ipa=None
    if args.mode=="verify-ipa":
        ipa=args.work/("Fly-"+record["version"]+"-unsigned.ipa")
        build_ipa(source,manifest,ipa,args.work)
    if request:
        names=[source,patch]+([ipa] if ipa else [])
        (args.work/"prepared.json").write_text(json.dumps({"record":record,"hashes":{p.name:file_sha(p) for p in names}}))
    print("Verified signed project update:",record["version"])

if __name__=="__main__":
    main()
