"""Fake macOS commands for the offline tests. Every call appends [name, *argv] as one JSON line to
$FAKE_LOG and returns canned output (git and openssl run the real tool). State lives in $FAKE_STATE. Behaviour
switches (all optional): FAKE_FAIL (comma-separated: `<tool>:<n>` fails the n-th call of a tool; or a named key),
FAKE_NOTARY_STATUS, FAKE_NOTARY_ID, FAKE_NOTARY_RC, FAKE_SHA1, FAKE_CERT_PEM, FAKE_TEAM,
FAKE_DETACH_FAILS, FAKE_KEYCHAIN_KEY, FAKE_UNAME_M, FAKE_ARCH_X86, FAKE_GH_DIR, FAKE_CORE_REPO, FAKE_CORE_SHA,
FAKE_PARTS_EXTRA."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
E = os.environ


def log(argv: list) -> None:
    path = E.get("FAKE_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(argv, ensure_ascii=False) + "\n")


def state(name: str) -> str:
    d = E.get("FAKE_STATE") or "/tmp"
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, name)


def fails(key: str) -> bool:
    return key in (E.get("FAKE_FAIL") or "").split(",")


def opt(args: list, flag: str) -> str | None:
    for i, a in enumerate(args):
        if a == flag and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(flag + "="):
            return a.split("=", 1)[1]
    return None


# --------------------------------------------------------------------- codesign
# Signatures travel with the code, so copies (ditto, zips, the dmg) keep them, and they are content-sensitive:
# - a single file (a dylib, a standalone executable, the dmg) gets a trailer TRAILER + JSON + "\n" appended;
# - a bundle gets Contents/_CodeSignature/CodeResources (JSON) whose `seal` covers every file of the bundle. Its
#   main executable (CFBundleExecutable) carries the bundle's signature: `codesign -d` and `--verify` on that path
#   report the bundle, as the real codesign does.
# Signing a bundle refuses unsigned nested code (sign inside out); any change after signing breaks --verify.
# The CDHash is the SHA-1 of the signature record.
TRAILER = b"\n#FAKE-CODESIGN "
MACHO_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
                b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
BUNDLE_SUFFIXES = (".app", ".framework", ".bundle", ".appex", ".xpc")


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _split(data: bytes) -> tuple:
    """(content, record or None) of a file that may carry a fake signature trailer."""
    i = data.rfind(TRAILER)
    if i < 0 or not data.endswith(b"\n"):
        return data, None
    try:
        return data[:i], json.loads(data[i + len(TRAILER):-1].decode("utf-8"))
    except ValueError:
        return data, None


def _is_bundle(path: str) -> bool:
    return os.path.isdir(path) and not os.path.islink(path) and path.rstrip("/").endswith(BUNDLE_SUFFIXES)


def _info(bundle: str) -> dict:
    import plistlib
    try:
        with open(os.path.join(bundle, "Contents", "Info.plist"), "rb") as f:
            return plistlib.load(f)
    except Exception:
        return {}


def _main_exe(bundle: str) -> str | None:
    name = _info(bundle).get("CFBundleExecutable")
    return os.path.join(bundle, "Contents", "MacOS", name) if isinstance(name, str) else None


def _enclosing_bundle(path: str) -> str | None:
    """The bundle whose main executable `path` is, if any."""
    parts = os.path.abspath(path).split(os.sep)
    if len(parts) >= 4 and parts[-2] == "MacOS" and parts[-3] == "Contents":
        bundle = os.sep.join(parts[:-3])
        if _is_bundle(bundle) and _main_exe(bundle) == os.sep.join(parts):
            return bundle
    return None


def _signature_file(bundle: str) -> str:
    return os.path.join(bundle, "Contents", "_CodeSignature", "CodeResources")


def _seal(bundle: str) -> str:
    """SHA-256 over every entry of the bundle except its own signature folder."""
    h = hashlib.sha256()
    skip = os.path.join(bundle, "Contents", "_CodeSignature")
    for dirpath, dirnames, filenames in os.walk(bundle):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            full = os.path.join(dirpath, name)
            if full == skip or full.startswith(skip + os.sep):
                continue
            rel = os.path.relpath(full, bundle)
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                h.update(b"L" + rel.encode() + b"\0" + os.readlink(full).encode() + b"\0")
            elif stat.S_ISREG(st.st_mode):
                h.update(b"F" + rel.encode() + b"\0" + hashlib.sha256(_read(full)).digest())
            else:
                h.update(b"D" + rel.encode() + b"\0")
    return h.hexdigest()


def _record(path: str) -> tuple:
    """(record, kind, signed object) of the signature `path` shows, or (None, why, path)."""
    if _is_bundle(path):
        sig = _signature_file(path)
        if not os.path.isfile(sig):
            return None, "code object is not signed at all", path
        try:
            return json.loads(_read(sig).decode("utf-8")), "bundle", path
        except ValueError:
            return None, "invalid signature (code or signature have been modified)", path
    if not os.path.isfile(path):
        return None, "No such file or directory", path
    bundle = _enclosing_bundle(path)
    if bundle is not None and os.path.isfile(_signature_file(bundle)):
        return _record(bundle)
    _, rec = _split(_read(path))
    if rec is None:
        return None, "code object is not signed at all", path
    return rec, "file", path


def _valid(path: str) -> str | None:
    """None if the code at `path` (and, for a bundle, everything it seals) is unchanged since signing."""
    rec, kind, obj = _record(path)
    if rec is None:
        return kind
    if kind == "bundle":
        if rec.get("seal") != _seal(obj):
            return "a sealed resource is missing or invalid"
        exe = _main_exe(obj)
        if exe is None or not os.path.isfile(exe) or _split(_read(exe))[1] is not None:
            return "the main executable is missing or not signed with its bundle"
        return None
    content, _ = _split(_read(obj))
    return None if rec.get("digest") == hashlib.sha256(content).hexdigest() else \
        "invalid signature (code or signature have been modified)"


def _nested_code(bundle: str) -> list:
    """Code inside a bundle that must be signed before it: Mach-O files (not the main executable) and bundles."""
    exe = _main_exe(bundle)
    out = []
    for dirpath, dirnames, filenames in os.walk(os.path.join(bundle, "Contents")):
        for name in sorted(dirnames):
            if name.endswith(BUNDLE_SUFFIXES):
                out.append(os.path.join(dirpath, name))
        dirnames[:] = sorted(d for d in dirnames if not d.endswith(BUNDLE_SUFFIXES) and d != "_CodeSignature")
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if full == exe or os.path.islink(full):
                continue
            with open(full, "rb") as f:
                if f.read(4) in MACHO_MAGICS:
                    out.append(full)
    return out


def cdhash_of(rec: dict) -> str:
    return hashlib.sha1(json.dumps(rec, sort_keys=True).encode()).hexdigest()


def _sign(args: list, path: str) -> int:
    if fails("codesign-sign") or fails("codesign-sign:" + os.path.basename(path.rstrip("/"))):
        sys.stderr.write("%s: fake signing failure\n" % path)
        return 1
    ent_file = opt(args, "--entitlements")
    rec = {"identity": opt(args, "--sign") or opt(args, "-s"), "team": "9SR8N3UD5Y",
           "runtime": opt(args, "--options") == "runtime", "timestamp": "--timestamp" in args,
           "entitlements": base64.b64encode(_read(ent_file)).decode() if ent_file else None}
    if _is_bundle(path):
        for inner in _nested_code(path):
            if _valid(inner) is not None:
                sys.stderr.write("%s: code object is not signed at all\nIn subcomponent: %s\n" % (path, inner))
                return 1
        exe = _main_exe(path)
        if exe is None or not os.path.isfile(exe):
            sys.stderr.write("%s: bundle format unrecognized, invalid, or unsuitable\n" % path)
            return 1
        content, _ = _split(_read(exe))
        with open(exe, "wb") as f:  # the bundle's signature replaces the executable's own
            f.write(content)
        rec.update(kind="bundle", identifier=_info(path).get("CFBundleIdentifier"))
        sig = _signature_file(path)
        os.makedirs(os.path.dirname(sig), exist_ok=True)
        if os.path.exists(sig):
            os.unlink(sig)
        rec["seal"] = _seal(path)
        with open(sig, "w", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True))
    elif os.path.isfile(path):
        content, _ = _split(_read(path))
        rec.update(kind="file", identifier=os.path.basename(path), digest=hashlib.sha256(content).hexdigest())
        mode = stat.S_IMODE(os.stat(path).st_mode)
        with open(path, "wb") as f:
            f.write(content + TRAILER + json.dumps(rec, sort_keys=True).encode() + b"\n")
        os.chmod(path, mode)
    else:
        sys.stderr.write("%s: No such file or directory\n" % path)
        return 1
    with open(state("signed"), "a") as f:
        f.write(path + "\n")
    return 0


def codesign(args: list) -> int:
    path = args[-1] if args else ""
    if "--sign" in args or "-s" in args:
        return _sign(args, path)
    if "--verify" in args or "-v" in args:
        if fails("codesign-verify"):
            return 1
        why = _valid(path)
        if why is not None:
            sys.stderr.write("%s: %s\n" % (path, why))
            return 1
        return 0
    if any(a.startswith("--extract-certificates") for a in args):
        prefix = opt(args, "--extract-certificates")
        pem = E.get("FAKE_CERT_PEM")
        if prefix and pem:
            subprocess.run(["openssl", "x509", "-in", pem, "-outform", "DER", "-out", prefix + "0"], check=True)
        return 0
    if "-d" in args or "-dvvv" in args:
        rec, kind, obj = _record(path)
        if rec is None:
            sys.stderr.write("%s: %s\n" % (path, kind))
            return 1
        if "--entitlements" in args:
            if rec.get("entitlements"):
                sys.stdout.buffer.write(base64.b64decode(rec["entitlements"]))
            return 0
        if "-dvvv" in args:
            runtime = rec.get("runtime") and not fails("no-runtime")
            team = E.get("FAKE_TEAM") or rec.get("team")  # FAKE_TEAM: show a signature by another team
            sys.stderr.write(
                "Executable=%s\nIdentifier=%s\nFormat=%s\nCodeDirectory v=20500 size=1000 %s hashes=20+7 "
                "location=embedded\nCDHash=%s\nAuthority=Developer ID Application: MicroZ LLC (%s)\n"
                "Authority=Developer ID Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=%s\n"
                % (_main_exe(obj) if kind == "bundle" else obj, rec.get("identifier"),
                   "app bundle with Mach-O universal (x86_64 arm64)" if kind == "bundle" else "Mach-O universal",
                   "flags=0x10000(runtime)" if runtime else "flags=0x0(none)", cdhash_of(rec), team, team))
        return 0
    return 0


# --------------------------------------------------------------------- security
def security(args: list) -> int:
    sub = args[0] if args else ""
    if sub == "create-keychain":
        open(args[-1], "w").close()
        return 0
    if sub == "list-keychains":
        path = state("search-list")
        if "-s" in args:
            with open(path, "w") as f:
                f.write("\n".join(args[args.index("-s") + 1:]))
            return 0
        items = open(path).read().split("\n") if os.path.exists(path) else ["/Users/runner/Library/Keychains/login.keychain-db"]
        for item in items:
            if item:
                sys.stdout.write('    "%s"\n' % item)
        return 0
    if sub == "import":
        if fails("security-import") or not os.path.exists(args[1]):
            sys.stderr.write("security: SecKeychainItemImport: MAC verification failed\n")
            return 1
        return 0
    if sub == "find-identity":
        name = "Developer ID Application: MicroZ LLC (9SR8N3UD5Y)"
        sha1 = E.get("FAKE_SHA1", "0" * 40)
        sys.stdout.write('  1) %s "%s"\n     1 valid identities found\n' % (sha1, name))
        return 0
    if sub == "find-certificate":
        with open(E["FAKE_CERT_PEM"], "rb") as f:
            sys.stdout.buffer.write(f.read())
        return 0
    if sub == "find-generic-password":  # the manifest key in the login keychain (FAKE_KEYCHAIN_KEY)
        if "FAKE_KEYCHAIN_KEY" not in E:
            sys.stderr.write("security: SecKeychainSearchCopyNext: The specified item could not be found.\n")
            return 44
        sys.stdout.write(E["FAKE_KEYCHAIN_KEY"] + "\n" if "-w" in args else 'class: "genp"\n')
        return 0
    if sub == "delete-keychain":
        if os.path.exists(args[-1]):
            os.unlink(args[-1])
            return 0
        return 50
    return 0  # set-keychain-settings, unlock-keychain, set-key-partition-list, add-trusted-cert


# --------------------------------------------------------------------- xcrun
def xcrun(args: list) -> int:
    tool = args[0] if args else ""
    rest = args[1:]
    if tool == "notarytool":
        if rest[:1] == ["submit"]:
            print(json.dumps({"id": E.get("FAKE_NOTARY_ID", "00000000-0000-4000-8000-00000000000a"),
                              "status": E.get("FAKE_NOTARY_STATUS", "Accepted"), "message": "Processing complete"}))
            return int(E.get("FAKE_NOTARY_RC", "0"))
        return 0
    if tool == "stapler":
        return 65 if fails("stapler") else 0
    return 0  # SetFile


# --------------------------------------------------------------------- hdiutil
def hdiutil(args: list) -> int:
    sub = args[0]
    if sub == "create":
        src, out = opt(args, "-srcfolder"), args[-1]
        with tarfile.open(out, "w") as tf:
            tf.add(src, arcname=".")
        return 0
    if sub == "attach":
        mnt, img = opt(args, "-mountpoint"), args[-1]
        os.makedirs(mnt, exist_ok=True)
        with tarfile.open(img) as tf:
            for m in tf.getmembers():
                if m.name in (".", "./") or m.name.startswith("/") or ".." in m.name.split("/"):
                    continue
                if hasattr(tarfile, "tar_filter"):
                    tf.extract(m, mnt, filter="tar")
                else:
                    tf.extract(m, mnt)
        return 0
    if sub == "detach":
        mnt = [a for a in args[1:] if not a.startswith("-")][-1]
        budget = int(E.get("FAKE_DETACH_FAILS", "0"))
        counter = state("detach-count")
        used = int(open(counter).read()) if os.path.exists(counter) else 0
        if used < budget and "-force" not in args:
            with open(counter, "w") as f:
                f.write(str(used + 1))
            sys.stderr.write("hdiutil: couldn't unmount: Resource busy\n")
            return 16
        shutil.rmtree(mnt, ignore_errors=True)
        return 0
    if sub == "convert":
        out = opt(args, "-o")
        skip = {out, opt(args, "-format")}
        src = [a for a in args[1:] if not a.startswith("-") and a not in skip][0]
        shutil.copyfile(src, out)
        return 0
    return 0  # verify


def spctl(args: list) -> int:
    if fails("spctl"):
        sys.stderr.write("%s: rejected\n" % args[-1])
        return 3
    sys.stderr.write("%s: accepted\nsource=Notarized Developer ID\n" % args[-1])
    return 0


# --------------------------------------------------------------------- ditto
def _zip_dir(src: str, dst: str, keep_parent: bool) -> None:
    base = os.path.dirname(src.rstrip("/")) if keep_parent else src
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(src):
            dirnames.sort()
            for name in sorted(dirnames + filenames):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, base)
                st = os.lstat(full)
                if stat.S_ISLNK(st.st_mode):
                    info = zipfile.ZipInfo(rel)
                    info.external_attr = (stat.S_IFLNK | 0o755) << 16
                    zf.writestr(info, os.readlink(full))
                elif stat.S_ISDIR(st.st_mode):
                    info = zipfile.ZipInfo(rel + "/")
                    info.external_attr = (stat.S_IFDIR | 0o755) << 16
                    zf.writestr(info, b"")
                else:
                    info = zipfile.ZipInfo(rel)
                    info.external_attr = (stat.S_IFREG | (st.st_mode & 0o777)) << 16
                    with open(full, "rb") as f:
                        zf.writestr(info, f.read())


def _unzip(src: str, dst: str) -> None:
    os.makedirs(dst, exist_ok=True)
    with zipfile.ZipFile(src) as zf:
        for info in zf.infolist():
            if info.filename.startswith("/") or ".." in info.filename.split("/"):
                raise SystemExit("unsafe zip entry")
            mode = info.external_attr >> 16
            target = os.path.join(dst, info.filename)
            if info.filename.endswith("/"):
                os.makedirs(target, exist_ok=True)
            elif stat.S_ISLNK(mode):
                os.makedirs(os.path.dirname(target), exist_ok=True)
                os.symlink(zf.read(info).decode(), target)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as f:
                    f.write(zf.read(info))
                os.chmod(target, (mode & 0o777) or 0o644)


def ditto(args: list) -> int:
    paths = [a for a in args if not a.startswith("-")]
    if "--zlibCompressionLevel" in args:
        paths.remove(opt(args, "--zlibCompressionLevel"))
    src, dst = paths[-2], paths[-1]
    if "-c" in args and "-k" in args:
        _zip_dir(src, dst, "--keepParent" in args)
    elif "-x" in args and "-k" in args:
        _unzip(src, dst)
    elif os.path.isdir(src):
        shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
    else:
        shutil.copy2(src, dst)
    return 0


# --------------------------------------------------------------------- others
def uname(args: list) -> int:
    if args == ["-m"] and E.get("FAKE_UNAME_M"):
        print(E["FAKE_UNAME_M"])
        return 0
    real = "/usr/bin/uname" if os.path.exists("/usr/bin/uname") else "/bin/uname"
    return subprocess.call([real] + args)


def arch(args: list) -> int:
    if args and args[0] == "-x86_64":
        if E.get("FAKE_ARCH_X86") != "1":
            return 1
        return subprocess.call(args[1:])
    return 1


def lipo(args: list) -> int:
    print("x86_64 arm64")
    return 0


def make(args: list) -> int:
    if E.get("FAKE_MAKE_SAYS"):  # on both streams; FAKE_FAIL=make-says then fails this call
        print(E["FAKE_MAKE_SAYS"])
        sys.stdout.flush()
        sys.stderr.write(E["FAKE_MAKE_SAYS"] + "\n")
        if fails("make-says"):
            return 1
    if args[:1] == ["deps"]:
        return 0
    if args[:1] == ["release-parts"]:
        parts_dir = [a.split("=", 1)[1] for a in args if a.startswith("PARTS_DIR=")][0]
        sys.path.insert(0, ROOT)
        import tests  # noqa: F401  (puts scripts/ on sys.path)
        from tests import builders
        os.makedirs(parts_dir, exist_ok=True)
        builders.make_parts_tree(parts_dir, builders.parts_pins())
        if E.get("FAKE_PARTS_EXTRA"):
            open(os.path.join(parts_dir, E["FAKE_PARTS_EXTRA"]), "w").close()
        return 0
    return 2


def swift(args: list) -> int:
    if args == ["--version"]:
        print("swift-driver version: 1.120 Apple Swift version 6.3 (fake)\nTarget: arm64-apple-macosx15.0")
        return 0
    if args[:2] == ["package", "resolve"]:
        dest = os.path.join(".build", "checkouts", "AllInOneIME-Core")
        if not os.path.isdir(dest):
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            subprocess.run(["git", "clone", "-q", E["FAKE_CORE_REPO"], dest], check=True)
        subprocess.run(["git", "-C", dest, "checkout", "-q", "--detach", E["FAKE_CORE_SHA"]], check=True)
        return 0
    return 2


def xcodebuild(args: list) -> int:
    print("Xcode 27.1\nBuild version 27A100")
    return 0


def gh(args: list) -> int:
    """`gh api` for setup/owner-setup.sh: canned JSON from $FAKE_GH_DIR/api/<path with _ for />.json.
    `gh secret set` logs the value it reads on stdin as ["gh-stdin", value]."""
    d = E.get("FAKE_GH_DIR", "")
    if args[:2] == ["secret", "set"]:
        log(["gh-stdin", sys.stdin.read()])
        return 0
    if args[:1] == ["api"]:
        path = args[-1]  # callers put the path last
        method = opt(args, "--method") or "GET"
        if method != "GET":
            if "--input" in args and opt(args, "--input") == "-":
                log(["gh-stdin", sys.stdin.read()])
            sys.stdout.write("{}\n")
            return 0
        key = path.replace("/", "_")
        full = os.path.join(d, "api", key + ".json")
        if os.path.exists(full):
            with open(full) as f:
                text = f.read()
            jq = opt(args, "--jq")
            if jq:  # only `.key` is needed by the callers
                text = str(json.loads(text)[jq.lstrip(".")]) + "\n"
            sys.stdout.write(text)
            return 0
        sys.stderr.write("gh: Not Found (HTTP 404)\n")
        return 1
    return 0


COMMANDS = {"codesign": codesign, "security": security, "xcrun": xcrun, "hdiutil": hdiutil, "spctl": spctl,
            "ditto": ditto, "uname": uname, "arch": arch, "lipo": lipo, "make": make,
            "swift": swift, "xcodebuild": xcodebuild, "gh": gh}


def injected(name: str) -> bool:
    """Rule 4.9: FAKE_FAIL=<tool>:<n> makes the n-th call of that tool (counted in $FAKE_STATE) exit 1. Each
    injected failure is recorded in $FAKE_STATE/injected, so a test knows the call was reached."""
    path = state("count-" + name)
    n = int(open(path).read()) + 1 if os.path.exists(path) else 1
    with open(path, "w") as f:
        f.write(str(n))
    key = "%s:%d" % (name, n)
    if key not in (E.get("FAKE_FAIL") or "").split(","):
        return False
    with open(state("injected"), "a", encoding="utf-8") as f:
        f.write(key + "\n")
    return True


def real(name: str, args: list) -> int:
    """git and openssl are the real tools (only counted, so that a call can be made to fail). They run without the
    fake world's DEVELOPER_DIR: on macOS /usr/bin/git is an xcrun shim that would refuse the test's folder."""
    here = os.path.dirname(os.path.abspath(__file__))
    env = {k: v for k, v in E.items() if k != "DEVELOPER_DIR"}
    for d in E.get("PATH", "").split(os.pathsep):
        exe = os.path.join(d, name)
        if d and os.path.abspath(d) != here and os.access(exe, os.X_OK):
            sys.stdout.flush()
            os.execve(exe, [name] + args, env)
    sys.stderr.write("%s: not found\n" % name)
    return 127


SECRET_ENV = ("DEVID_P12_BASE64", "DEVID_P12_PASSWORD", "NOTARY_KEY_P8_BASE64", "UPDATE_MANIFEST_KEY",
              "RELEASE_APP_PRIVATE_KEY")


def main() -> int:
    name, args = sys.argv[1], sys.argv[2:]
    log([name] + args)
    seen = [k for k in SECRET_ENV if k in E]
    if seen:  # which tool saw which secret variable (names only; tests require none)
        with open(state("secret-env"), "a", encoding="utf-8") as f:
            f.write("%s: %s\n" % (name, " ".join(seen)))
    if injected(name):
        sys.stderr.write("%s: fake injected failure\n" % name)
        return 1
    if name in ("git", "openssl"):
        return real(name, args)
    fn = COMMANDS.get(name)
    return fn(args) if fn else 0  # SetFile: log only


if __name__ == "__main__":
    sys.exit(main())
